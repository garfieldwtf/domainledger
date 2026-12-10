const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { createApplication, daysUntilExpiry, formatPriceWithSecondary, isPublicIpAddress, normalizeDomain, parseExpiry, parseLiveExchangeRate, registrarApiProviderFor, registrarRenewalUrl, roundExchangeRate, secondaryCurrencyConfig } = require("../server");
const Database = require("better-sqlite3");

function readStoredData(dataDir) {
  const database = new Database(path.join(dataDir, "tracker.db"), { readonly: true });
  try {
    const settings = {};
    for (const row of database.prepare("SELECT key, value FROM settings").all()) {
      settings[row.key] = row.value === null ? null : JSON.parse(row.value);
    }
    const groupIdsByDomain = new Map();
    for (const row of database.prepare("SELECT domain_id, group_id FROM domain_groups").all()) {
      if (!groupIdsByDomain.has(row.domain_id)) groupIdsByDomain.set(row.domain_id, []);
      groupIdsByDomain.get(row.domain_id).push(row.group_id);
    }
    const domains = database.prepare("SELECT * FROM domains").all().map((row) => ({
      ...row,
      groupIds: groupIdsByDomain.get(row.id) || [],
    }));
    return { settings, domains };
  } finally {
    database.close();
  }
}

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

test("allows only public IP ranges for SSL certificate checks", () => {
  for (const address of ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"]) {
    assert.equal(isPublicIpAddress(address), true, address);
  }
  for (const address of [
    "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254",
    "100.64.0.1", "192.88.99.1", "224.0.0.1", "::1", "fc00::1", "fe80::1",
    "::ffff:127.0.0.1", "2001:db8::1", "2001:20::1", "2002:7f00::1", "3fff::1",
  ]) {
    assert.equal(isPublicIpAddress(address), false, address);
  }
});

test("formats a second currency with conversion when configured", () => {
  assert.deepEqual(
    secondaryCurrencyConfig({ currency: "USD", secondaryCurrency: "MYR", exchangeRate: 4.2 }),
    { secondaryCurrency: "MYR", exchangeRate: 4.2, exchangeRateUpdatedAt: null, exchangeRateSource: null },
  );
  assert.deepEqual(
    secondaryCurrencyConfig({ currency: "USD", secondaryCurrency: "USD", exchangeRate: 4.2 }),
    { secondaryCurrency: "", exchangeRate: null, exchangeRateUpdatedAt: null, exchangeRateSource: null },
  );
  assert.deepEqual(
    secondaryCurrencyConfig({ currency: "USD", secondaryCurrency: "MYR", exchangeRate: 0 }),
    { secondaryCurrency: "", exchangeRate: null, exchangeRateUpdatedAt: null, exchangeRateSource: null },
  );
  const converted = formatPriceWithSecondary(10, { currency: "USD", secondaryCurrency: "MYR", exchangeRate: 4.2 });
  assert.match(converted, /\$10\.00/);
  assert.match(converted, /42\.00/);
  assert.equal(formatPriceWithSecondary(10, { currency: "USD" }), new Intl.NumberFormat("en", { style: "currency", currency: "USD" }).format(10));
  assert.deepEqual(
    parseLiveExchangeRate({ rates: { MYR: 4.134725 }, time_last_update_utc: "Thu, 10 Dec 2026 00:02:32 +0000" }, "USD", "MYR"),
    { exchangeRate: 4.134725, exchangeRateUpdatedAt: "2026-12-10T00:02:32.000Z", base: "USD" },
  );
  assert.equal(parseLiveExchangeRate({ rates: {} }, "USD", "MYR"), null);
  assert.equal(roundExchangeRate(4.13472549), 4.134725);
  assert.equal(roundExchangeRate(4.1347255), 4.134726);
  assert.equal(roundExchangeRate(0.0000014), 0.000001);
  assert.deepEqual(
    parseLiveExchangeRate({ rates: { MYR: 4.13472549 } }, "USD", "MYR").exchangeRate,
    4.134725,
  );
});

test("requires a configured, sufficiently long admin password", () => {
  assert.throws(() => createApplication({ dataDir: "/tmp/unused-domain-ledger-test" }), /APP_PASSWORD/);
  assert.throws(() => createApplication({ authPassword: "short" }), /APP_PASSWORD/);
  assert.throws(() => createApplication({ authPassword: "1234567" }), /at least 8 characters/);
  assert.doesNotThrow(() => createApplication({ authPassword: "12345678", dataDir: "/tmp/unused-domain-ledger-test" }));
});

test("fetches the latest exchange rate from the internet when none is set", async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "domain-ledger-live-fx-"));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));
  let fetchCalls = 0;
  const app = createApplication({
    dataDir,
    checkIntervalMs: 60_000,
    authUsername: "test-admin",
    authPassword: "test-passphrase-long-enough",
    exchangeRateFetcher: async (base, target) => {
      fetchCalls += 1;
      assert.equal(base, "USD");
      assert.equal(target, "MYR");
      return { exchangeRate: 4.134725, exchangeRateUpdatedAt: "2026-12-10T00:02:32.000Z", exchangeRateSource: "open.er-api.com" };
    },
  });
  await app.start();
  await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => app.server.close((error) => error ? reject(error) : resolve())));
  const baseUrl = `http://127.0.0.1:${app.server.address().port}`;
  const loginResponse = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: baseUrl },
    body: JSON.stringify({ username: "test-admin", password: "test-passphrase-long-enough" }),
  });
  assert.equal(loginResponse.status, 200);
  const cookie = loginResponse.headers.get("set-cookie").split(";")[0];
  const authHeaders = { cookie, origin: baseUrl };

  const settingsResponse = await fetch(`${baseUrl}/api/settings`, {
    method: "PUT",
    headers: { "content-type": "application/json", ...authHeaders },
    body: JSON.stringify({
      reminders: [30], currency: "USD", secondaryCurrency: "MYR", exchangeRate: "",
      email: {}, telegram: {},
    }),
  });
  assert.equal(settingsResponse.status, 200);
  const publicSettings = await settingsResponse.json();
  assert.equal(publicSettings.secondaryCurrency, "MYR");
  assert.equal(publicSettings.exchangeRate, 4.134725);
  assert.equal(publicSettings.exchangeRateSource, "open.er-api.com");
  assert.ok(fetchCalls >= 1);

  const refreshResponse = await fetch(`${baseUrl}/api/exchange-rate/refresh`, {
    method: "POST",
    headers: { "content-type": "application/json", ...authHeaders },
    body: "{}",
  });
  assert.equal(refreshResponse.status, 200);
  const refreshed = await refreshResponse.json();
  assert.equal(refreshed.exchangeRate, 4.134725);
  assert.equal(refreshed.secondaryCurrency, "MYR");

  const stored = readStoredData(dataDir);
  assert.equal(stored.settings.exchangeRate, 4.134725);
  assert.equal(stored.settings.exchangeRateUpdatedAt, "2026-12-10T00:02:32.000Z");
});

test("migrates a legacy tracker.json store into SQLite on first start", async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "domain-ledger-migrate-"));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));
  await fs.writeFile(path.join(dataDir, "tracker.json"), JSON.stringify({
    domains: [{
      id: "legacy-domain", name: "legacy.example", expiryDate: "2027-01-01", price: 12,
      notes: "keep me", createdAt: "2026-01-01T00:00:00.000Z", registrar: "Porkbun",
      autoRenew: true, renewalHistory: [],
    }],
    groups: [{ id: "legacy-group", name: "Legacy", createdAt: "2026-01-01T00:00:00.000Z" }],
    users: [],
    settings: { currency: "EUR", theme: "ocean" },
    history: [],
    auditLog: [],
  }));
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
  const login = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: baseUrl },
    body: JSON.stringify({ username: "test-admin", password: "test-passphrase-long-enough" }),
  });
  assert.equal(login.status, 200);
  const cookie = login.headers.get("set-cookie").split(";")[0];
  const state = await (await fetch(`${baseUrl}/api/state`, { headers: { cookie } })).json();
  assert.equal(state.domains.length, 1);
  assert.equal(state.domains[0].name, "legacy.example");
  assert.equal(state.domains[0].notes, "keep me");
  assert.equal(state.domains[0].autoRenew, true);
  assert.equal(state.currency, "EUR");
  assert.equal(state.theme, "ocean");
  const stored = readStoredData(dataDir);
  assert.equal(stored.domains[0].name, "legacy.example");
  assert.equal(stored.settings.currency, "EUR");
});

test("supports domain metadata, reminders, CSV, renewals, audit, and full backups", async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "domain-ledger-features-"));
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
  const loginResponse = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: baseUrl },
    body: JSON.stringify({ username: "test-admin", password: "test-passphrase-long-enough" }),
  });
  assert.equal(loginResponse.status, 200);
  let cookie = loginResponse.headers.get("set-cookie").split(";")[0];
  const headers = () => ({ cookie, origin: baseUrl });
  async function call(pathname, method = "GET", body) {
    const response = await fetch(`${baseUrl}${pathname}`, {
      method,
      headers: { ...headers(), ...(body === undefined ? {} : { "content-type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const result = response.headers.get("content-type")?.includes("application/json")
      ? await response.json()
      : await response.text();
    return { response, body: result };
  }

  const created = await call("/api/domains", "POST", {
    name: "feature.example",
    expiryDate: "2027-05-01",
    price: 18.99,
    registrar: "Example Registrar",
    renewalUrl: "https://registrar.example/renew",
    autoRenew: false,
    responsible: "Ops",
    reminderDays: [15, 3, 0],
    notificationChannels: ["email"],
    sslMonitoringEnabled: false,
  });
  assert.equal(created.response.status, 201);
  assert.deepEqual(created.body.effectiveReminderDays, [15, 3, 0]);
  assert.deepEqual(created.body.effectiveNotificationChannels, ["email"]);
  const domainId = created.body.id;

  const renewal = await call(`/api/domains/${domainId}/renewals`, "POST", {
    renewedOn: "2026-06-01", newExpiryDate: "2028-05-01", cost: 21.5, note: "Annual renewal",
  });
  assert.equal(renewal.response.status, 201);
  assert.equal(renewal.body.previousExpiryDate, "2027-05-01");
  let state = await call("/api/state");
  assert.equal(state.body.domains[0].expiryDate, "2028-05-01");
  assert.equal(state.body.domains[0].renewalHistory.length, 1);

  const bulk = await call("/api/domains/bulk", "PATCH", {
    ids: [domainId], autoRenew: true, registrar: "Updated Registrar",
  });
  assert.equal(bulk.response.status, 200);
  assert.equal(bulk.body.updated, 1);
  state = await call("/api/state");
  assert.equal(state.body.domains[0].autoRenew, true);
  assert.equal(state.body.domains[0].registrar, "Updated Registrar");

  const exported = await fetch(`${baseUrl}/api/domains/export.csv`, { headers: headers() });
  assert.equal(exported.status, 200);
  assert.match(exported.headers.get("content-type"), /text\/csv/);
  const exportedCsv = await exported.text();
  assert.match(exportedCsv, /feature\.example/);
  assert.match(exportedCsv, /registrationExpiryMonitoringEnabled/);

  const imported = await fetch(`${baseUrl}/api/domains/import.csv`, {
    method: "POST",
    headers: { ...headers(), "content-type": "text/csv" },
    body: "name,expiryDate,price\ncsv.example,2028-01-01,7.25\nfeature.example,2028-01-01,4\ninvalid.example,not-a-date,1",
  });
  assert.equal(imported.status, 200);
  assert.deepEqual(await imported.json(), {
    imported: 1,
    duplicates: 1,
    errors: [{ row: 4, name: "invalid.example", error: "Enter an expiry date." }],
  });

  const audit = await call("/api/audit");
  assert.ok(audit.body.some((entry) => entry.action === "recorded renewal" && entry.domain === "feature.example"));
  assert.ok(audit.body.some((entry) => entry.action === "bulk updated domain"));

  const backup = await fetch(`${baseUrl}/api/backup`, { headers: headers() });
  assert.equal(backup.status, 200);
  const backupPayload = await backup.json();
  assert.equal(backupPayload.data.domains.length, 2);
  assert.ok(backupPayload.data.users[0].passwordHash);
  const deleted = await call(`/api/domains/${domainId}`, "DELETE");
  assert.equal(deleted.response.status, 200);
  const restored = await call("/api/backup/restore", "POST", backupPayload);
  assert.equal(restored.response.status, 200);
  cookie = restored.response.headers.get("set-cookie").split(";")[0];
  state = await call("/api/state");
  assert.deepEqual(state.body.domains.map((domain) => domain.name).sort(), ["csv.example", "feature.example"]);
  assert.equal(state.body.domains.find((domain) => domain.name === "feature.example").renewalHistory.length, 1);
});

test("checks registration expiry with RDAP and WHOIS and requires approval before changing the saved expiry", async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "domain-ledger-rdap-"));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));
  const rdapRequests = [];
  const whoisRequests = [];
  const app = createApplication({
    dataDir,
    checkIntervalMs: 60_000,
    authUsername: "test-admin",
    authPassword: "test-passphrase-long-enough",
    rdapJsonFetcher: async (url) => {
      rdapRequests.push(url);
      if (url === "https://data.iana.org/rdap/dns.json") {
        return { services: [
          [["example"], ["https://rdap.example/"]],
          [["org"], ["https://rdap.org.example/"]],
        ] };
      }
      if (url === "https://rdap.example/domain/lookup.example") {
        return { events: [{ eventAction: "expiration", eventDate: "2028-09-10T00:00:00Z" }] };
      }
      if (url === "https://rdap.org.example/domain/lookup.org") {
        return { events: [{ eventAction: "registration", eventDate: "2025-01-01T00:00:00Z" }] };
      }
      if (url === "https://rdap.nic.us/domain/lookup.us") {
        return { events: [{ eventAction: "expiration", eventDate: "2028-10-11T00:00:00Z" }] };
      }
      return { events: [{ eventAction: "registration", eventDate: "2025-01-01T00:00:00Z" }] };
    },
    whoisTextFetcher: async (hostname, query) => {
      whoisRequests.push({ hostname, query });
      if (hostname === "whois.iana.org" && query === "net") {
        return "domain: net\nwhois: whois.verisign-grs.com\n";
      }
      if (hostname === "whois.verisign-grs.com" && query === "lookup.net") {
        return "Domain Name: LOOKUP.NET\nRegistry Expiry Date: 2028-11-12T23:59:59Z\n";
      }
      if (hostname === "whois.iana.org" && query === "org") {
        return "domain: org\nwhois: whois.publicinterestregistry.org\n";
      }
      if (hostname === "whois.publicinterestregistry.org" && query === "lookup.org") {
        return "Domain Name: LOOKUP.ORG\nExpiration Date: 13-Feb-2029\n";
      }
      if (hostname === "whois.iana.org" && query === "biz") {
        return "domain: biz\nwhois: 127.0.0.1\n";
      }
      return "No match for this query.\n";
    },
  });
  await app.start();
  await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => app.server.close((error) => error ? reject(error) : resolve())));
  const baseUrl = `http://127.0.0.1:${app.server.address().port}`;
  const login = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: baseUrl },
    body: JSON.stringify({ username: "test-admin", password: "test-passphrase-long-enough" }),
  });
  assert.equal(login.status, 200);
  const cookie = login.headers.get("set-cookie").split(";")[0];
  async function call(pathname, method = "GET", body) {
    const response = await fetch(`${baseUrl}${pathname}`, {
      method,
      headers: {
        cookie,
        origin: baseUrl,
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return { response, body: await response.json() };
  }

  const created = await call("/api/domains", "POST", {
    name: "lookup.example", expiryDate: "2027-01-01", price: 12, registrationExpiryMonitoringEnabled: false,
  });
  assert.equal(created.response.status, 201);
  const checked = await call(`/api/domains/${created.body.id}/check-registration-expiry`, "POST", {});
  assert.equal(checked.response.status, 200);
  assert.equal(checked.body.expiryDate, "2028-09-10");
  assert.equal(checked.body.source, "rdap.example");
  assert.equal(checked.body.protocol, "rdap");
  assert.equal(checked.body.domain.expiryDate, "2027-01-01");
  assert.deepEqual(rdapRequests, [
    "https://data.iana.org/rdap/dns.json",
    "https://rdap.example/domain/lookup.example",
  ]);

  const usDomain = await call("/api/domains", "POST", {
    name: "lookup.us", expiryDate: "2027-01-01", price: 12, registrationExpiryMonitoringEnabled: false,
  });
  assert.equal(usDomain.response.status, 201);
  const usChecked = await call(`/api/domains/${usDomain.body.id}/check-registration-expiry`, "POST", {});
  assert.equal(usChecked.response.status, 200);
  assert.equal(usChecked.body.expiryDate, "2028-10-11");
  assert.equal(usChecked.body.source, "rdap.nic.us");
  assert.equal(rdapRequests.at(-1), "https://rdap.nic.us/domain/lookup.us");

  const netDomain = await call("/api/domains", "POST", {
    name: "lookup.net", expiryDate: "2027-01-01", price: 12, registrationExpiryMonitoringEnabled: false,
  });
  assert.equal(netDomain.response.status, 201);
  const netChecked = await call(`/api/domains/${netDomain.body.id}/check-registration-expiry`, "POST", {});
  assert.equal(netChecked.response.status, 200, JSON.stringify(netChecked.body));
  assert.equal(netChecked.body.expiryDate, "2028-11-12");
  assert.equal(netChecked.body.source, "whois.verisign-grs.com");
  assert.equal(netChecked.body.protocol, "whois");
  assert.deepEqual(whoisRequests.slice(0, 2), [
    { hostname: "whois.iana.org", query: "net" },
    { hostname: "whois.verisign-grs.com", query: "lookup.net" },
  ]);

  const orgDomain = await call("/api/domains", "POST", {
    name: "lookup.org", expiryDate: "2027-01-01", price: 12, registrationExpiryMonitoringEnabled: false,
  });
  assert.equal(orgDomain.response.status, 201);
  const orgChecked = await call(`/api/domains/${orgDomain.body.id}/check-registration-expiry`, "POST", {});
  assert.equal(orgChecked.response.status, 200);
  assert.equal(orgChecked.body.expiryDate, "2029-02-13");
  assert.equal(orgChecked.body.protocol, "whois");

  const unsafeDomain = await call("/api/domains", "POST", {
    name: "lookup.biz", expiryDate: "2027-01-01", price: 12, registrationExpiryMonitoringEnabled: false,
  });
  const unsafeChecked = await call(`/api/domains/${unsafeDomain.body.id}/check-registration-expiry`, "POST", {});
  assert.equal(unsafeChecked.response.status, 422);
  assert.match(unsafeChecked.body.error, /valid WHOIS server/);
  assert.equal(whoisRequests.some(({ hostname }) => hostname === "127.0.0.1"), false);

  const unsupported = await call("/api/domains", "POST", {
    name: "unsupported.invalid", expiryDate: "2027-01-01", price: 4,
  });
  assert.equal(unsupported.response.status, 201);
  const unsupportedCheck = await call(`/api/domains/${unsupported.body.id}/check-registration-expiry`, "POST", {});
  assert.equal(unsupportedCheck.response.status, 422);
  assert.match(unsupportedCheck.body.error, /No RDAP service is listed/);
  const failedLookupState = await call("/api/state");
  assert.match(
    failedLookupState.body.domains.find((domain) => domain.id === unsupported.body.id).registrationExpiryCheckError,
    /No RDAP service is listed/,
  );

  const applied = await call(`/api/domains/${created.body.id}/apply-registration-expiry`, "POST", {});
  assert.equal(applied.response.status, 200);
  assert.equal(applied.body.expiryDate, "2028-09-10");
  const audit = await call("/api/audit");
  assert.ok(audit.body.some((entry) => entry.action === "applied RDAP expiry"));

  const enabled = await call(`/api/domains/${created.body.id}`, "PUT", {
    name: "lookup.example", expiryDate: "2028-09-10", price: 12, registrationExpiryMonitoringEnabled: true,
  });
  assert.equal(enabled.response.status, 200);
  let state;
  for (let attempt = 0; attempt < 20; attempt += 1) {
    state = await call("/api/state");
    if (state.body.domains.find((domain) => domain.id === created.body.id).registrationExpiryDate) break;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  const updatedDomain = state.body.domains.find((domain) => domain.id === created.body.id);
  assert.equal(updatedDomain.registrationExpiryMonitoringEnabled, true);
  assert.equal(updatedDomain.registrationExpiryDate, "2028-09-10");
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

  const badSecondary = await fetch(`${baseUrl}/api/settings`, {
    method: "PUT",
    headers: { "content-type": "application/json", ...authHeaders },
    body: JSON.stringify({
      reminders: [30], currency: "USD", secondaryCurrency: "MYR", exchangeRate: -1,
      email: {}, telegram: {},
    }),
  });
  assert.equal(badSecondary.status, 400);

  const settingsResponse = await fetch(`${baseUrl}/api/settings`, {
    method: "PUT",
    headers: { "content-type": "application/json", ...authHeaders },
    body: JSON.stringify({
      reminders: [30, 0], currency: "EUR", secondaryCurrency: "MYR", exchangeRate: 4.134725, theme: "ocean",
      email: { enabled: true, host: "smtp.example.net", port: 587, user: "me", password: "secret", from: "me@example.net", to: "me@example.net" },
      telegram: { enabled: true, botToken: "bot-secret", chatId: "123" },
    }),
  });
  assert.equal(settingsResponse.status, 200);
  const publicSettings = await settingsResponse.json();
  assert.equal(publicSettings.email.passwordConfigured, true);
  assert.equal(publicSettings.email.configured, true);
  assert.equal(publicSettings.telegram.botTokenConfigured, true);
  assert.equal(publicSettings.secondaryCurrency, "MYR");
  assert.equal(publicSettings.exchangeRate, 4.134725);
  assert.equal(publicSettings.theme, "ocean");
  assert.equal(JSON.stringify(publicSettings).includes("secret"), false);

  const stateResponse = await fetch(`${baseUrl}/api/state`, { headers: { cookie } });
  assert.equal(stateResponse.status, 200);
  const stateBody = await stateResponse.json();
  assert.equal(stateBody.currency, "EUR");
  assert.equal(stateBody.secondaryCurrency, "MYR");
  assert.equal(stateBody.exchangeRate, 4.134725);
  assert.equal(stateBody.theme, "ocean");

  const stored = readStoredData(dataDir);
  assert.equal(stored.domains[0].expiry_date, "2028-05-01");
  assert.equal(stored.settings.telegram.botToken, "bot-secret");
  assert.equal(stored.settings.secondaryCurrency, "MYR");
  assert.equal(stored.settings.exchangeRate, 4.134725);
  assert.equal(stored.settings.theme, "ocean");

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

test("migrates existing domains and enforces group-scoped user roles", async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "domain-ledger-acl-"));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));
  await fs.writeFile(path.join(dataDir, "tracker.json"), JSON.stringify({
    domains: [{ id: "legacy-domain", name: "legacy.example", expiryDate: "2027-01-01", price: 12, notes: "", createdAt: "2026-01-01T00:00:00.000Z" }],
    settings: {},
    history: [],
  }));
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
  async function login(username, password) {
    const response = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: baseUrl },
      body: JSON.stringify({ username, password }),
    });
    assert.equal(response.status, 200);
    return response.headers.get("set-cookie").split(";")[0];
  }
  async function call(cookie, pathname, method = "GET", body) {
    const response = await fetch(`${baseUrl}${pathname}`, {
      method,
      headers: {
        cookie,
        origin: baseUrl,
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return { response, body: await response.json() };
  }

  const adminCookie = await login("test-admin", "test-passphrase-long-enough");
  let result = await call(adminCookie, "/api/state");
  assert.equal(result.body.domains[0].name, "legacy.example");
  assert.deepEqual(result.body.domains[0].groupIds, []);
  assert.equal(result.body.domains[0].sslMonitoringEnabled, false);
  assert.equal(result.body.domains[0].registrationExpiryMonitoringEnabled, false);
  assert.deepEqual(result.body.domains[0].effectiveReminderDays, [30, 15, 10, 5, 3, 1, 0]);

  let created = await call(adminCookie, "/api/groups", "POST", { name: "Operations" });
  assert.equal(created.response.status, 201);
  const operationsId = created.body.id;
  created = await call(adminCookie, "/api/groups", "POST", { name: "Confidential" });
  assert.equal(created.response.status, 201);
  const confidentialId = created.body.id;

  created = await call(adminCookie, "/api/domains", "POST", {
    name: "shared.example", expiryDate: "2027-05-01", price: 18.99, groupIds: [operationsId, confidentialId],
  });
  assert.equal(created.response.status, 201);
  const sharedDomainId = created.body.id;
  created = await call(adminCookie, "/api/domains", "POST", {
    name: "confidential.example", expiryDate: "2027-06-01", price: 9, groupIds: [confidentialId],
  });
  assert.equal(created.response.status, 201);
  const confidentialDomainId = created.body.id;

  created = await call(adminCookie, "/api/users", "POST", {
    username: "group-manager", password: "manager-passphrase-long", groupRoles: {
      [operationsId]: "manager", [confidentialId]: "member",
    },
  });
  assert.equal(created.response.status, 201);
  const managerId = created.body.id;
  created = await call(adminCookie, "/api/users", "POST", {
    username: "group-member", password: "member-passphrase-long", groupRoles: {
      [operationsId]: "member",
    },
  });
  assert.equal(created.response.status, 201);

  const managerCookie = await login("group-manager", "manager-passphrase-long");
  result = await call(managerCookie, "/api/state");
  assert.deepEqual(result.body.domains.map((domain) => domain.name).sort(), ["confidential.example", "shared.example"]);
  assert.equal(result.body.settings, null);
  assert.equal(result.body.domains.find((domain) => domain.name === "confidential.example").canManage, false);
  const managerEdit = await call(managerCookie, `/api/domains/${sharedDomainId}`, "PUT", {
    name: "shared.example", expiryDate: "2028-05-01", price: 22, notes: "", groupIds: [operationsId],
  });
  assert.equal(managerEdit.response.status, 200);
  const saved = readStoredData(dataDir);
  assert.deepEqual(saved.domains.find((domain) => domain.id === sharedDomainId).groupIds.sort(), [operationsId, confidentialId].sort());
  const outOfScopeEdit = await call(managerCookie, `/api/domains/${confidentialDomainId}`, "PUT", {
    name: "confidential.example", expiryDate: "2028-06-01", price: 9, groupIds: [confidentialId],
  });
  assert.equal(outOfScopeEdit.response.status, 403);
  const usersDenied = await call(managerCookie, "/api/users");
  assert.equal(usersDenied.response.status, 403);

  const memberCookie = await login("group-member", "member-passphrase-long");
  result = await call(memberCookie, "/api/state");
  assert.deepEqual(result.body.domains.map((domain) => domain.name), ["shared.example"]);
  const memberAudit = await call(memberCookie, "/api/audit");
  assert.equal(memberAudit.response.status, 200);
  assert.equal(memberAudit.body.some((entry) => entry.domain === "confidential.example"), false);
  assert.equal(memberAudit.body.some((entry) => entry.domain === "shared.example"), true);
  const memberEdit = await call(memberCookie, `/api/domains/${sharedDomainId}`, "PUT", {
    name: "shared.example", expiryDate: "2028-05-01", price: 22, groupIds: [operationsId],
  });
  assert.equal(memberEdit.response.status, 403);
  const memberCreate = await call(memberCookie, "/api/domains", "POST", {
    name: "new.example", expiryDate: "2028-05-01", price: 1, groupIds: [operationsId],
  });
  assert.equal(memberCreate.response.status, 403);
  const memberPasswordChange = await call(memberCookie, "/api/auth/password", "PUT", {
    currentPassword: "member-passphrase-long",
    newPassword: "member-passphrase-renewed",
  });
  assert.equal(memberPasswordChange.response.status, 200);
  const updatedMemberCookie = memberPasswordChange.response.headers.get("set-cookie").split(";")[0];
  assert.equal((await call(memberCookie, "/api/state")).response.status, 401);
  assert.equal((await call(updatedMemberCookie, "/api/state")).response.status, 200);

  const managerCreate = await call(managerCookie, "/api/domains", "POST", {
    name: "manager-created.example", expiryDate: "2028-07-01", price: 3, groupIds: [operationsId],
  });
  assert.equal(managerCreate.response.status, 201);

  const disabled = await call(adminCookie, `/api/users/${managerId}`, "PUT", {
    enabled: false, groupRoles: { [operationsId]: "manager", [confidentialId]: "member" },
  });
  assert.equal(disabled.response.status, 200);
  const disabledSession = await call(managerCookie, "/api/state");
  assert.equal(disabledSession.response.status, 401);

  // Two account roles only: Admin (full access) and User (group manager/member).
  // A second admin can be created, and the last admin cannot be demoted,
  // disabled, or removed.
  const mainStatus = await call(adminCookie, "/api/auth/status");
  assert.equal(mainStatus.body.user.role, "admin");
  assert.equal(mainStatus.body.user.canManageUsers, true);
  assert.equal(mainStatus.body.user.canManageSettings, true);

  created = await call(adminCookie, "/api/users", "POST", {
    username: "second-admin", password: "second-admin-passphrase", role: "admin",
  });
  assert.equal(created.response.status, 201);
  assert.equal(created.body.role, "admin");
  assert.equal(created.body.canManageUsers, true);
  const secondAdminId = created.body.id;

  const secondAdminCookie = await login("second-admin", "second-admin-passphrase");
  result = await call(secondAdminCookie, "/api/state");
  assert.equal(result.response.status, 200);
  assert.notEqual(result.body.settings, null);
  assert.ok(result.body.domains.length >= 3);
  assert.equal((await call(secondAdminCookie, "/api/users")).response.status, 200);

  const demoted = await call(adminCookie, `/api/users/${secondAdminId}`, "PUT", {
    enabled: true, role: "user", groupRoles: { [operationsId]: "member" },
  });
  assert.equal(demoted.response.status, 200);
  assert.equal(demoted.body.role, "user");
  const promoted = await call(adminCookie, `/api/users/${secondAdminId}`, "PUT", {
    enabled: true, role: "admin", groupRoles: {},
  });
  assert.equal(promoted.response.status, 200);
  assert.equal(promoted.body.role, "admin");

  const allUsers = await call(adminCookie, "/api/users");
  const bootstrapAdminId = allUsers.body.find((item) => item.username === "test-admin").id;
  assert.equal((await call(adminCookie, `/api/users/${bootstrapAdminId}`, "PUT", {
    enabled: true, role: "user", groupRoles: {},
  })).response.status, 403);
  assert.equal((await call(adminCookie, `/api/users/${bootstrapAdminId}`, "PUT", {
    enabled: false, role: "admin", groupRoles: {},
  })).response.status, 403);
  assert.equal((await call(adminCookie, `/api/users/${bootstrapAdminId}`, "DELETE")).response.status, 403);
});

test("maps known registrars to renewal URLs and API providers", () => {
  assert.equal(registrarRenewalUrl("Porkbun"), "https://porkbun.com/account/domains");
  assert.equal(registrarRenewalUrl("  namecheap "), "https://www.namecheap.com/myaccount/");
  assert.equal(registrarRenewalUrl("Unknown Registrar"), "");
  assert.equal(registrarApiProviderFor("Porkbun")?.providerId, "porkbun");
  assert.equal(registrarApiProviderFor("Spaceship")?.providerId, "spaceship");
  assert.equal(registrarApiProviderFor("Cloudflare Registrar")?.providerId, "cloudflare");
  assert.equal(registrarApiProviderFor("GoDaddy"), null);
});

test("auto-fills the renewal URL from the registrar and checks expiry via the registrar API", async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "domain-ledger-registrar-api-"));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));
  const seenRequests = [];
  const app = createApplication({
    dataDir,
    checkIntervalMs: 60_000,
    authUsername: "test-admin",
    authPassword: "test-passphrase-long-enough",
    registrarApiFetcher: async (url, options) => {
      seenRequests.push({ url, options });
      const payload = url.includes("checkDomain")
        ? { status: "SUCCESS", response: { avail: "no", additional: { renewal: { price: "11.50" } } } }
        : { status: "SUCCESS", domains: [{ domain: "api.example", expiryDate: "2028-03-04", autoRenew: true }] };
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify(payload),
      };
    },
  });
  await app.start();
  await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => app.server.close((error) => error ? reject(error) : resolve())));
  const baseUrl = `http://127.0.0.1:${app.server.address().port}`;
  const loginResponse = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: baseUrl },
    body: JSON.stringify({ username: "test-admin", password: "test-passphrase-long-enough" }),
  });
  assert.equal(loginResponse.status, 200);
  const cookie = loginResponse.headers.get("set-cookie").split(";")[0];
  async function call(pathname, method = "GET", body) {
    const response = await fetch(`${baseUrl}${pathname}`, {
      method,
      headers: { cookie, origin: baseUrl, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const result = response.headers.get("content-type")?.includes("application/json")
      ? await response.json()
      : await response.text();
    return { response, body: result };
  }

  const created = await call("/api/domains", "POST", {
    name: "api.example",
    expiryDate: "2027-03-04",
    price: 12,
    registrar: "Porkbun",
    autoRenew: false,
    sslMonitoringEnabled: false,
  });
  assert.equal(created.response.status, 201);
  assert.equal(created.body.renewalUrl, "https://porkbun.com/account/domains");
  const domainId = created.body.id;

  const custom = await call("/api/domains", "POST", {
    name: "custom.example",
    expiryDate: "2027-03-04",
    price: 12,
    registrar: "Porkbun",
    renewalUrl: "https://example.com/my-renew-page",
    sslMonitoringEnabled: false,
  });
  assert.equal(custom.response.status, 201);
  assert.equal(custom.body.renewalUrl, "https://example.com/my-renew-page");

  const unconfigured = await call(`/api/domains/${domainId}/check-registrar-api`, "POST", {});
  assert.equal(unconfigured.response.status, 422);
  assert.match(unconfigured.body.error, /Porkbun API credentials/);

  const settings = await call("/api/settings", "PUT", {
    reminders: [30],
    currency: "USD",
    email: {},
    telegram: {},
    registrarApi: {
      accounts: {
        porkbun: { apiKey: "pk-test-key", apiSecret: "pk-test-secret" },
      },
    },
  });
  assert.equal(settings.response.status, 200);
  assert.equal(settings.body.registrarApi.accounts.porkbun.apiKeyConfigured, true);
  assert.equal(settings.body.registrarApi.accounts.porkbun.apiSecretConfigured, true);
  assert.equal(settings.body.registrarApi.accounts.porkbun.configured, true);
  assert.equal(settings.body.registrarApi.accounts.porkbun.apiKey, undefined);

  const checked = await call(`/api/domains/${domainId}/check-registrar-api`, "POST", {});
  assert.equal(checked.response.status, 200);
  assert.equal(checked.body.expiryDate, "2028-03-04");
  assert.equal(checked.body.autoRenew, true);
  assert.equal(checked.body.renewalPrice, 11.5);
  assert.equal(checked.body.priceCurrency, "USD");
  assert.equal(checked.body.domain.expiryDate, "2027-03-04");
  assert.equal(checked.body.domain.autoRenew, false);
  assert.equal(checked.body.domain.registrarApiRenewalPrice, 11.5);
  assert.equal(seenRequests.length, 2);
  assert.match(seenRequests[0].url, /api\.porkbun\.com/);
  assert.match(seenRequests[0].options.body, /pk-test-key/);
  assert.match(seenRequests[1].url, /checkDomain/);

  const applied = await call(`/api/domains/${domainId}/apply-registrar-api`, "POST", {});
  assert.equal(applied.response.status, 200);
  assert.equal(applied.body.expiryDate, "2028-03-04");
  assert.equal(applied.body.autoRenew, true);
  assert.equal(applied.body.price, 11.5);

  const stored = readStoredData(dataDir);
  assert.equal(stored.settings.registrarApi.accounts.porkbun.apiKey, "pk-test-key");
  assert.equal(stored.domains.find((item) => item.id === domainId).registrar_api_expiry_date, "2028-03-04");
});

test("checks expiry via the Spaceship API with key and secret headers", async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "domain-ledger-spaceship-"));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));
  const seenRequests = [];
  const app = createApplication({
    dataDir,
    checkIntervalMs: 60_000,
    authUsername: "test-admin",
    authPassword: "test-passphrase-long-enough",
    registrarApiFetcher: async (url, options) => {
      seenRequests.push({ url, options });
      const payload = url.endsWith("/pricing")
        ? {
          domain: "ship.example",
          priceClass: "standard",
          prices: {
            renew: [{
              period: { value: 1, unit: "y" },
              priceInDefaultCurrency: {
                finalPrice: { amount: "9.99", currency: "USD" },
                regularPrice: { amount: "9.99", currency: "USD" },
              },
            }],
          },
        }
        : {
          name: "ship.example",
          autoRenew: true,
          expirationDate: "2028-06-15T00:00:00.000Z",
          lifecycleStatus: "registered",
        };
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify(payload),
      };
    },
  });
  await app.start();
  await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => app.server.close((error) => error ? reject(error) : resolve())));
  const baseUrl = `http://127.0.0.1:${app.server.address().port}`;
  const loginResponse = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: baseUrl },
    body: JSON.stringify({ username: "test-admin", password: "test-passphrase-long-enough" }),
  });
  assert.equal(loginResponse.status, 200);
  const cookie = loginResponse.headers.get("set-cookie").split(";")[0];
  async function call(pathname, method = "GET", body) {
    const response = await fetch(`${baseUrl}${pathname}`, {
      method,
      headers: { cookie, origin: baseUrl, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const result = response.headers.get("content-type")?.includes("application/json")
      ? await response.json()
      : await response.text();
    return { response, body: result };
  }

  const created = await call("/api/domains", "POST", {
    name: "ship.example",
    expiryDate: "2027-06-15",
    price: 10,
    registrar: "Spaceship",
    autoRenew: false,
    sslMonitoringEnabled: false,
  });
  assert.equal(created.response.status, 201);
  assert.equal(created.body.renewalUrl, "https://www.spaceship.com/application/domain-list-application/");
  const domainId = created.body.id;

  const settings = await call("/api/settings", "PUT", {
    reminders: [30],
    currency: "USD",
    email: {},
    telegram: {},
    registrarApi: {
      accounts: {
        spaceship: { apiKey: "sp-test-key", apiSecret: "sp-test-secret" },
      },
    },
  });
  assert.equal(settings.response.status, 200);
  assert.equal(settings.body.registrarApi.accounts.spaceship.apiKeyConfigured, true);
  assert.equal(settings.body.registrarApi.accounts.spaceship.apiSecretConfigured, true);
  assert.equal(settings.body.registrarApi.accounts.spaceship.configured, true);
  assert.equal(settings.body.registrarApi.accounts.spaceship.apiKey, undefined);
  assert.equal(settings.body.registrarApi.accounts.spaceship.apiSecret, undefined);

  const checked = await call(`/api/domains/${domainId}/check-registrar-api`, "POST", {});
  assert.equal(checked.response.status, 200);
  assert.equal(checked.body.expiryDate, "2028-06-15");
  assert.equal(checked.body.autoRenew, true);
  assert.equal(checked.body.renewalPrice, 9.99);
  assert.equal(checked.body.domain.expiryDate, "2027-06-15");
  assert.equal(seenRequests.length, 2);
  assert.equal(seenRequests[0].url, "https://spaceship.dev/api/v1/domains/ship.example");
  assert.equal(seenRequests[0].options.headers["x-api-key"], "sp-test-key");
  assert.equal(seenRequests[0].options.headers["x-api-secret"], "sp-test-secret");
  assert.equal(seenRequests[1].url, "https://spaceship.dev/api/v1/domains/ship.example/pricing");

  const applied = await call(`/api/domains/${domainId}/apply-registrar-api`, "POST", {});
  assert.equal(applied.response.status, 200);
  assert.equal(applied.body.expiryDate, "2028-06-15");
  assert.equal(applied.body.autoRenew, true);
  assert.equal(applied.body.price, 9.99);
});

test("checks expiry, pricing, and renewal via the InternetBS API", async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "domain-ledger-internetbs-"));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));
  const seenRequests = [];
  const app = createApplication({
    dataDir,
    checkIntervalMs: 60_000,
    authUsername: "test-admin",
    authPassword: "test-passphrase-long-enough",
    registrarApiFetcher: async (url, options) => {
      seenRequests.push({ url, options });
      let payload;
      if (url.endsWith("Domain/Info")) {
        payload = { status: "SUCCESS", domain: "ibs.example", paiduntil: "2028/09/10", domainstatus: "ACTIVE" };
      } else if (url.endsWith("Account/PriceList/Get")) {
        payload = {
          status: "SUCCESS",
          product_0_tld: "com", product_0_renewal: "10.25", product_0_currency: "USD",
          product_1_tld: "example", product_1_renewal: "8.50", product_1_currency: "USD",
        };
      } else if (url.endsWith("Domain/Renew")) {
        payload = { status: "SUCCESS", product: [{ newexpiration: "2029-09-10" }] };
      } else {
        payload = { status: "FAILURE", message: "unknown command" };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify(payload) };
    },
  });
  await app.start();
  await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => app.server.close((error) => error ? reject(error) : resolve())));
  const baseUrl = `http://127.0.0.1:${app.server.address().port}`;
  const loginResponse = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: baseUrl },
    body: JSON.stringify({ username: "test-admin", password: "test-passphrase-long-enough" }),
  });
  assert.equal(loginResponse.status, 200);
  const cookie = loginResponse.headers.get("set-cookie").split(";")[0];
  async function call(pathname, method = "GET", body) {
    const response = await fetch(`${baseUrl}${pathname}`, {
      method,
      headers: { cookie, origin: baseUrl, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const result = response.headers.get("content-type")?.includes("application/json")
      ? await response.json()
      : await response.text();
    return { response, body: result };
  }

  const created = await call("/api/domains", "POST", {
    name: "ibs.example",
    expiryDate: "2027-09-10",
    price: 10,
    registrar: "InternetBS",
    sslMonitoringEnabled: false,
  });
  assert.equal(created.response.status, 201);
  const domainId = created.body.id;

  const settings = await call("/api/settings", "PUT", {
    reminders: [30],
    currency: "USD",
    email: {},
    telegram: {},
    registrarApi: {
      accounts: {
        internetbs: { apiKey: "ibs-test-key", apiSecret: "ibs-test-password" },
      },
    },
  });
  assert.equal(settings.response.status, 200);
  assert.equal(settings.body.registrarApi.accounts.internetbs.apiKeyConfigured, true);
  assert.equal(settings.body.registrarApi.accounts.internetbs.apiSecretConfigured, true);
  assert.equal(settings.body.registrarApi.accounts.internetbs.configured, true);
  assert.equal(settings.body.registrarApi.accounts.internetbs.apiKey, undefined);
  assert.equal(settings.body.registrarApi.accounts.internetbs.apiSecret, undefined);

  const checked = await call(`/api/domains/${domainId}/check-registrar-api`, "POST", {});
  assert.equal(checked.response.status, 200);
  assert.equal(checked.body.expiryDate, "2028-09-10");
  assert.equal(checked.body.renewalPrice, 8.5);
  assert.equal(checked.body.priceCurrency, "USD");
  assert.equal(seenRequests.length, 2);
  assert.equal(seenRequests[0].url, "https://api.internet.bs/Domain/Info");
  assert.match(seenRequests[0].options.body, /ApiKey=ibs-test-key/);
  assert.match(seenRequests[0].options.body, /Domain=ibs\.example/);
  assert.equal(seenRequests[1].url, "https://api.internet.bs/Account/PriceList/Get");

  const applied = await call(`/api/domains/${domainId}/apply-registrar-api`, "POST", {});
  assert.equal(applied.response.status, 200);
  assert.equal(applied.body.expiryDate, "2028-09-10");
  assert.equal(applied.body.price, 8.5);

  const renewed = await call(`/api/domains/${domainId}/registrar-api-renew`, "POST", { years: 1 });
  assert.equal(renewed.response.status, 200);
  assert.equal(renewed.body.newExpiryDate, "2029-09-10");
  assert.equal(renewed.body.domain.expiryDate, "2029-09-10");
  assert.equal(renewed.body.domain.renewalHistory.length, 1);
  assert.match(renewed.body.domain.renewalHistory[0].note, /InternetBS API/);
  const renewRequest = seenRequests.find((item) => item.url.endsWith("Domain/Renew"));
  assert.match(renewRequest.options.body, /Period=1Y/);
  assert.match(renewRequest.options.body, /currentexpiration=2028-09-10/);

  const toggle = await call(`/api/domains/${domainId}/registrar-api-autorenew`, "POST", { enabled: true });
  assert.equal(toggle.response.status, 422);
  assert.match(toggle.body.error, /does not offer an auto-renew toggle/);
});

test("toggles auto-renew and renews via the Porkbun API", async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "domain-ledger-porkbun-actions-"));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));
  const seenRequests = [];
  const app = createApplication({
    dataDir,
    checkIntervalMs: 60_000,
    authUsername: "test-admin",
    authPassword: "test-passphrase-long-enough",
    registrarApiFetcher: async (url, options) => {
      seenRequests.push({ url, options });
      let payload;
      if (url.includes("checkDomain")) {
        payload = { status: "SUCCESS", response: { avail: "no", additional: { renewal: { price: "11.50" } } } };
      } else if (url.includes("domain/renew/")) {
        payload = { status: "SUCCESS", domain: "pb.example", expirationDate: "2028-05-01", cost: 1150, orderId: 42 };
      } else if (url.includes("updateAutoRenew")) {
        payload = { status: "SUCCESS", results: { "pb.example": { status: "SUCCESS", message: "ok" } } };
      } else {
        payload = { status: "SUCCESS", domains: [{ domain: "pb.example", expiryDate: "2027-05-01", autoRenew: false }] };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify(payload) };
    },
  });
  await app.start();
  await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => app.server.close((error) => error ? reject(error) : resolve())));
  const baseUrl = `http://127.0.0.1:${app.server.address().port}`;
  const loginResponse = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: baseUrl },
    body: JSON.stringify({ username: "test-admin", password: "test-passphrase-long-enough" }),
  });
  assert.equal(loginResponse.status, 200);
  const cookie = loginResponse.headers.get("set-cookie").split(";")[0];
  async function call(pathname, method = "GET", body) {
    const response = await fetch(`${baseUrl}${pathname}`, {
      method,
      headers: { cookie, origin: baseUrl, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const result = response.headers.get("content-type")?.includes("application/json")
      ? await response.json()
      : await response.text();
    return { response, body: result };
  }

  const created = await call("/api/domains", "POST", {
    name: "pb.example",
    expiryDate: "2027-05-01",
    price: 11.5,
    registrar: "Porkbun",
    autoRenew: false,
    sslMonitoringEnabled: false,
  });
  assert.equal(created.response.status, 201);
  const domainId = created.body.id;

  await call("/api/settings", "PUT", {
    reminders: [30],
    currency: "USD",
    email: {},
    telegram: {},
    registrarApi: {
      accounts: {
        porkbun: { apiKey: "pk-test-key", apiSecret: "pk-test-secret" },
      },
    },
  });

  const toggled = await call(`/api/domains/${domainId}/registrar-api-autorenew`, "POST", { enabled: true });
  assert.equal(toggled.response.status, 200);
  assert.equal(toggled.body.autoRenew, true);
  assert.equal(toggled.body.domain.autoRenew, true);
  const toggleRequest = seenRequests.find((item) => item.url.includes("updateAutoRenew"));
  assert.match(toggleRequest.options.body, /"status":"on"/);

  const renewed = await call(`/api/domains/${domainId}/registrar-api-renew`, "POST", { years: 1 });
  assert.equal(renewed.response.status, 200);
  assert.equal(renewed.body.newExpiryDate, "2028-05-01");
  assert.equal(renewed.body.cost, 11.5);
  assert.equal(renewed.body.domain.expiryDate, "2028-05-01");
  assert.equal(renewed.body.domain.renewalHistory.length, 1);
  assert.equal(renewed.body.domain.renewalHistory[0].previousExpiryDate, "2027-05-01");
  const renewRequest = seenRequests.find((item) => item.url.includes("domain/renew/"));
  assert.match(renewRequest.options.body, /"cost":1150/);

  const badYears = await call(`/api/domains/${domainId}/registrar-api-renew`, "POST", { years: 99 });
  assert.equal(badYears.response.status, 400);
});

test("syncs expiry, auto-renew, and renewal price for all API-backed domains", async (t) => {
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "domain-ledger-sync-"));
  t.after(() => fs.rm(dataDir, { recursive: true, force: true }));
  const app = createApplication({
    dataDir,
    checkIntervalMs: 60_000,
    authUsername: "test-admin",
    authPassword: "test-passphrase-long-enough",
    registrarApiFetcher: async (url) => {
      let payload;
      if (url.includes("checkDomain")) {
        payload = { status: "SUCCESS", response: { avail: "no", additional: { renewal: { price: "13.25" } } } };
      } else if (url.includes("listAll")) {
        payload = { status: "SUCCESS", domains: [{ domain: "sync.example", expiryDate: "2028-01-20", autoRenew: true }] };
      } else {
        payload = { status: "SUCCESS", domains: [] };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify(payload) };
    },
  });
  await app.start();
  await new Promise((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => app.server.close((error) => error ? reject(error) : resolve())));
  const baseUrl = `http://127.0.0.1:${app.server.address().port}`;
  const loginResponse = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: baseUrl },
    body: JSON.stringify({ username: "test-admin", password: "test-passphrase-long-enough" }),
  });
  assert.equal(loginResponse.status, 200);
  const cookie = loginResponse.headers.get("set-cookie").split(";")[0];
  async function call(pathname, method = "GET", body) {
    const response = await fetch(`${baseUrl}${pathname}`, {
      method,
      headers: { cookie, origin: baseUrl, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const result = response.headers.get("content-type")?.includes("application/json")
      ? await response.json()
      : await response.text();
    return { response, body: result };
  }

  const syncedDomain = await call("/api/domains", "POST", {
    name: "sync.example",
    expiryDate: "2027-01-20",
    price: 10,
    registrar: "Porkbun",
    autoRenew: false,
    sslMonitoringEnabled: false,
  });
  assert.equal(syncedDomain.response.status, 201);
  const manualDomain = await call("/api/domains", "POST", {
    name: "manual.example",
    expiryDate: "2027-02-01",
    price: 9,
    registrar: "GoDaddy",
    sslMonitoringEnabled: false,
  });
  assert.equal(manualDomain.response.status, 201);
  const noRegistrarDomain = await call("/api/domains", "POST", {
    name: "noreg.example",
    expiryDate: "2027-03-01",
    price: 5,
    sslMonitoringEnabled: false,
  });
  assert.equal(noRegistrarDomain.response.status, 201);

  await call("/api/settings", "PUT", {
    reminders: [30],
    currency: "USD",
    email: {},
    telegram: {},
    registrarApi: {
      accounts: {
        porkbun: { apiKey: "pk-test-key", apiSecret: "pk-test-secret" },
      },
    },
  });

  const sync = await call("/api/domains/sync-registrar-api", "POST", {});
  assert.equal(sync.response.status, 200);
  assert.equal(sync.body.synced, 1);
  assert.equal(sync.body.pricesUpdated, 1);
  assert.equal(sync.body.expiriesUpdated, 1);
  assert.equal(sync.body.skipped, 1);
  assert.equal(sync.body.skippedNoRegistrar, 1);
  assert.equal(sync.body.failed, 0);

  const single = await call(`/api/domains/${syncedDomain.body.id}/sync-registrar-api`, "POST", {});
  assert.equal(single.response.status, 200);
  assert.deepEqual(single.body.changed, []);
  assert.equal(single.body.renewalPrice, 13.25);

  const noRegistrarSync = await call(`/api/domains/${noRegistrarDomain.body.id}/sync-registrar-api`, "POST", {});
  assert.equal(noRegistrarSync.response.status, 422);
  assert.match(noRegistrarSync.body.error, /Set a registrar/);

  const state = await call("/api/state");
  const updated = state.body.domains.find((item) => item.name === "sync.example");
  assert.equal(updated.expiryDate, "2028-01-20");
  assert.equal(updated.autoRenew, true);
  assert.equal(updated.price, 13.25);
  const untouched = state.body.domains.find((item) => item.name === "manual.example");
  assert.equal(untouched.price, 9);
  assert.equal(untouched.expiryDate, "2027-02-01");
});
