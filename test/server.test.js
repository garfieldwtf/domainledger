const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { createApplication, daysUntilExpiry, normalizeDomain, parseExpiry } = require("../server");

test("normalizes valid domains and rejects malformed names", () => {
  assert.equal(normalizeDomain("  ExAmPle.COM. "), "example.com");
  assert.equal(normalizeDomain("bücher.example"), "xn--bcher-kva.example");
  assert.throws(() => normalizeDomain("https://example.com"), /valid domain/);
  assert.throws(() => normalizeDomain("not a domain"), /valid domain/);
});

test("accepts only real ISO calendar dates", () => {
  assert.equal(parseExpiry("2028-02-29"), "2028-02-29");
  assert.throws(() => parseExpiry("2027-02-29"), /valid expiry date/);
});

test("counts remaining days by UTC calendar date", () => {
  assert.equal(daysUntilExpiry("2026-12-08", new Date("2026-12-07T23:59:00Z")), 1);
  assert.equal(daysUntilExpiry("2026-12-07", new Date("2026-12-07T00:01:00Z")), 0);
  assert.equal(daysUntilExpiry("2026-12-06", new Date("2026-12-07T12:00:00Z")), -1);
});

test("requires a configured, sufficiently long admin password", () => {
  assert.throws(() => createApplication({ dataDir: "/tmp/unused-domain-ledger-test" }), /APP_PASSWORD/);
  assert.throws(() => createApplication({ authPassword: "short" }), /APP_PASSWORD/);
});

test("domain API persists edits and does not expose notification credentials", async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "domain-ledger-"));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));
  const app = createApplication({
    dataDir,
    checkIntervalMs: 60_000,
    authUsername: "test-admin",
    authPassword: "test-passphrase-long-enough",
  });
  await app.start();
  await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => app.server.close((error) => error ? reject(error) : resolve())));
  const baseUrl = `http://127.0.0.1:${app.server.address().port}`;
  const origin = baseUrl;
  const unauthenticated = await fetch(`${baseUrl}/api/state`);
  assert.equal(unauthenticated.status, 401);

  const rejectedLogin = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin },
    body: JSON.stringify({ username: "test-admin", password: "wrong-password" }),
  });
  assert.equal(rejectedLogin.status, 401);

  const loginResponse = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin },
    body: JSON.stringify({ username: "test-admin", password: "test-passphrase-long-enough" }),
  });
  assert.equal(loginResponse.status, 200);
  const setCookie = loginResponse.headers.get("set-cookie");
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /SameSite=Strict/);
  const cookie = setCookie.split(";")[0];
  const authHeaders = { cookie, origin };

  const createdResponse = await fetch(`${baseUrl}/api/domains`, {
    method: "POST",
    headers: { "content-type": "application/json", ...authHeaders },
    body: JSON.stringify({ name: "Example.com", expiryDate: "2027-05-01", price: 18.99 }),
  });
  assert.equal(createdResponse.status, 201);
  const created = await createdResponse.json();
  assert.equal(created.name, "example.com");

  const incompleteSettings = await fetch(`${baseUrl}/api/settings`, {
    method: "PUT",
    headers: { "content-type": "application/json", ...authHeaders },
    body: JSON.stringify({
      reminders: [30], currency: "USD",
      email: { enabled: true }, telegram: {},
    }),
  });
  assert.equal(incompleteSettings.status, 400);

  const updatedResponse = await fetch(`${baseUrl}/api/domains/${created.id}`, {
    method: "PUT",
    headers: { "content-type": "application/json", ...authHeaders },
    body: JSON.stringify({ name: "example.com", expiryDate: "2028-05-01", price: 22.5 }),
  });
  assert.equal(updatedResponse.status, 200);

  const settingsResponse = await fetch(`${baseUrl}/api/settings`, {
    method: "PUT",
    headers: { "content-type": "application/json", ...authHeaders },
    body: JSON.stringify({
      reminders: [30, 0], currency: "EUR",
      email: { enabled: true, host: "smtp.example.net", port: 587, user: "me", password: "secret", from: "me@example.net", to: "me@example.net" },
      telegram: { enabled: true, botToken: "bot-secret", chatId: "123" },
    }),
  });
  assert.equal(settingsResponse.status, 200);
  const publicSettings = await settingsResponse.json();
  assert.equal(publicSettings.email.passwordConfigured, true);
  assert.equal(publicSettings.email.configured, true);
  assert.equal(publicSettings.telegram.botTokenConfigured, true);
  assert.equal(JSON.stringify(publicSettings).includes("secret"), false);

  const stored = JSON.parse(await fs.readFile(path.join(dataDir, "tracker.json"), "utf8"));
  assert.equal(stored.domains[0].expiryDate, "2028-05-01");
  assert.equal(stored.settings.telegram.botToken, "bot-secret");

  const csrfRejected = await fetch(`${baseUrl}/api/domains`, {
    method: "POST",
    headers: { "content-type": "application/json", cookie, origin: "https://attacker.example" },
    body: JSON.stringify({ name: "csrf.example", expiryDate: "2027-05-01", price: 1 }),
  });
  assert.equal(csrfRejected.status, 403);

  const logoutResponse = await fetch(`${baseUrl}/api/auth/logout`, {
    method: "POST",
    headers: { cookie, origin },
    body: "{}",
  });
  assert.equal(logoutResponse.status, 200);
  const loggedOut = await fetch(`${baseUrl}/api/state`, { headers: { cookie } });
  assert.equal(loggedOut.status, 401);
});
