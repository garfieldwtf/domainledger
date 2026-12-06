const fs = require("node:fs/promises");
const http = require("node:http");
const path = require("node:path");
const { promisify } = require("node:util");
const { randomBytes, randomUUID, scrypt, timingSafeEqual } = require("node:crypto");
const { domainToASCII } = require("node:url");
const nodemailer = require("nodemailer");

const ROOT = __dirname;
const DEFAULT_REMINDERS = [30, 15, 10, 5, 3, 1, 0];
const scryptAsync = promisify(scrypt);
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 5;
const MIME_TYPES = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
};

function defaultData() {
  return {
    domains: [],
    settings: {
      reminders: DEFAULT_REMINDERS,
      currency: "USD",
      email: {
        enabled: false,
        host: "",
        port: 587,
        secure: false,
        user: "",
        password: "",
        from: "",
        to: "",
      },
      telegram: {
        enabled: false,
        botToken: "",
        chatId: "",
      },
    },
    history: [],
  };
}

function normalizeDomain(value) {
  if (typeof value !== "string") throw new Error("Enter a domain name.");
  const domain = domainToASCII(value.trim().replace(/\.$/, "").toLowerCase());
  if (
    !domain ||
    domain.length > 253 ||
    domain.split(".").length < 2 ||
    domain.split(".").some((label) => !/^(?!-)[a-z0-9-]{1,63}(?<!-)$/.test(label))
  ) {
    throw new Error("Enter a valid domain name, such as example.com.");
  }
  return domain;
}

function parseExpiry(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    throw new Error("Enter an expiry date.");
  }
  const date = new Date(`${value}T00:00:00.000Z`);
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== value) {
    throw new Error("Enter a valid expiry date.");
  }
  return value;
}

function daysUntilExpiry(expiryDate, now = new Date()) {
  const expiry = Date.parse(`${expiryDate}T00:00:00.000Z`);
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return Math.round((expiry - today) / 86_400_000);
}

function validatePrice(value) {
  const price = Number(value);
  if (!Number.isFinite(price) || price < 0 || price > 1_000_000_000) {
    throw new Error("Enter a renewal price of 0 or more.");
  }
  return Math.round(price * 100) / 100;
}

function safeSettings(settings) {
  const { email, telegram, ...rest } = settings;
  return {
    ...rest,
    email: {
      enabled: email.enabled,
      host: email.host,
      port: email.port,
      secure: email.secure,
      user: email.user,
      from: email.from,
      to: email.to,
      passwordConfigured: Boolean(email.password),
      configured: Boolean(email.host && email.from && email.to && (!email.user || email.password)),
    },
    telegram: {
      enabled: telegram.enabled,
      chatId: telegram.chatId,
      botTokenConfigured: Boolean(telegram.botToken),
      configured: Boolean(telegram.botToken && telegram.chatId),
    },
  };
}

function createApplication({
  dataDir = path.join(ROOT, "data"),
  checkIntervalMs = 60 * 60 * 1000,
  authUsername = process.env.APP_USERNAME || "admin",
  authPassword = process.env.APP_PASSWORD,
} = {}) {
  if (typeof authPassword !== "string" || authPassword.length < 14) {
    throw new Error("Set APP_PASSWORD to a passphrase of at least 14 characters before starting.");
  }
  if (!authUsername || authUsername.length > 128) {
    throw new Error("APP_USERNAME must contain 1 to 128 characters.");
  }
  const dataPath = path.join(dataDir, "tracker.json");
  const passwordSalt = randomBytes(16);
  const sessions = new Map();
  const loginAttempts = new Map();
  const loginInFlight = new Set();
  let data;
  let saveChain = Promise.resolve();
  let passwordHash;

  function getCookie(request, name) {
    const cookieHeader = request.headers.cookie || "";
    for (const cookie of cookieHeader.split(";")) {
      const separator = cookie.indexOf("=");
      if (separator > 0 && cookie.slice(0, separator).trim() === name) {
        return cookie.slice(separator + 1).trim();
      }
    }
    return "";
  }

  function getSession(request) {
    const token = getCookie(request, "domain_ledger_session");
    const expiresAt = sessions.get(token);
    if (!expiresAt) return false;
    if (expiresAt <= Date.now()) {
      sessions.delete(token);
      return false;
    }
    return true;
  }

  function isSameOrigin(request) {
    const origin = request.headers.origin;
    const host = request.headers.host;
    if (!origin || !host) return false;
    try {
      const forwardedProto = String(request.headers["x-forwarded-proto"] || "")
        .split(",")[0]
        .trim();
      const protocol = forwardedProto || (request.socket.encrypted ? "https" : "http");
      return new URL(origin).origin === `${protocol}://${host}`;
    } catch {
      return false;
    }
  }

  function setSessionCookie(response, request, token, maxAge) {
    const secure = request.socket.encrypted || String(request.headers["x-forwarded-proto"] || "")
      .split(",")[0]
      .trim() === "https";
    response.setHeader(
      "set-cookie",
      `domain_ledger_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure ? "; Secure" : ""}`,
    );
  }

  function checkLoginRateLimit(ip) {
    const now = Date.now();
    let attempts = loginAttempts.get(ip);
    if (!attempts || attempts.resetAt <= now) {
      attempts = { count: 0, resetAt: now + LOGIN_WINDOW_MS };
      loginAttempts.set(ip, attempts);
    }
    if (attempts.count >= MAX_LOGIN_ATTEMPTS || loginInFlight.has(ip)) return false;
    attempts.count += 1;
    loginInFlight.add(ip);
    return true;
  }

  async function handleLogin(request, response) {
    if (!isSameOrigin(request)) return sendJson(response, 403, { error: "Request origin was rejected." });
    const ip = request.socket.remoteAddress || "unknown";
    if (!checkLoginRateLimit(ip)) {
      response.setHeader("retry-after", "900");
      return sendJson(response, 429, { error: "Too many sign-in attempts. Try again in 15 minutes." });
    }
    try {
      const input = await readJson(request);
      if (typeof input.username !== "string" || typeof input.password !== "string" || input.password.length > 1024) {
        return sendJson(response, 400, { error: "Enter your username and password." });
      }
      const candidate = await scryptAsync(input.password, passwordSalt, passwordHash.length);
      const validPassword = timingSafeEqual(candidate, passwordHash);
      if (input.username !== authUsername || !validPassword) {
        return sendJson(response, 401, { error: "Incorrect username or password." });
      }
      loginAttempts.delete(ip);
      for (const [session, expiresAt] of sessions) {
        if (expiresAt <= Date.now()) sessions.delete(session);
      }
      const token = randomBytes(32).toString("base64url");
      sessions.set(token, Date.now() + SESSION_TTL_MS);
      setSessionCookie(response, request, token, Math.floor(SESSION_TTL_MS / 1000));
      return sendJson(response, 200, { authenticated: true });
    } finally {
      loginInFlight.delete(ip);
    }
  }

  function sendJson(response, status, value) {
    response.writeHead(status, {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "strict-origin-when-cross-origin",
      "content-security-policy": "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    });
    response.end(JSON.stringify(value));
  }

  async function loadData() {
    await fs.mkdir(dataDir, { recursive: true, mode: 0o700 });
    try {
      data = { ...defaultData(), ...JSON.parse(await fs.readFile(dataPath, "utf8")) };
      data.settings = {
        ...defaultData().settings,
        ...data.settings,
        email: { ...defaultData().settings.email, ...data.settings?.email },
        telegram: { ...defaultData().settings.telegram, ...data.settings?.telegram },
      };
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      data = defaultData();
      await saveData();
    }
  }

  function saveData() {
    saveChain = saveChain.then(async () => {
      const temporaryPath = `${dataPath}.tmp`;
      await fs.writeFile(temporaryPath, JSON.stringify(data, null, 2), { mode: 0o600 });
      await fs.rename(temporaryPath, dataPath);
    });
    return saveChain;
  }

  function recordHistory(entry) {
    data.history.unshift({ id: randomUUID(), at: new Date().toISOString(), ...entry });
    data.history = data.history.slice(0, 100);
  }

  async function sendEmail(domain, days) {
    const config = data.settings.email;
    if (!config.enabled || !config.host || !config.from || !config.to) return false;
    if (config.user && !config.password) return false;

    const transporter = nodemailer.createTransport({
      host: config.host,
      port: config.port,
      secure: config.secure,
      auth: config.user ? { user: config.user, pass: config.password } : undefined,
    });
    const renewalPrice = new Intl.NumberFormat("en", {
      style: "currency",
      currency: data.settings.currency,
    }).format(domain.price);
    const subject = `${domain.name} expires in ${days} day${days === 1 ? "" : "s"}`;
    await transporter.sendMail({
      from: config.from,
      to: config.to,
      subject,
      text: `${domain.name} expires on ${domain.expiryDate}.\nRenewal cost: ${renewalPrice}.\n`,
    });
    return true;
  }

  async function sendTelegram(domain, days) {
    const config = data.settings.telegram;
    if (!config.enabled || !config.botToken || !config.chatId) return false;
    const renewalPrice = new Intl.NumberFormat("en", {
      style: "currency",
      currency: data.settings.currency,
    }).format(domain.price);
    const message = [
      `⏳ Domain renewal reminder`,
      `${domain.name} expires in ${days} day${days === 1 ? "" : "s"} (${domain.expiryDate}).`,
      `Renewal cost: ${renewalPrice}.`,
    ].join("\n");
    const response = await fetch(`https://api.telegram.org/bot${config.botToken}/sendMessage`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ chat_id: config.chatId, text: message }),
      signal: AbortSignal.timeout(10_000),
    });
    const result = await response.json();
    if (!response.ok || !result.ok) {
      throw new Error(result.description || `Telegram returned HTTP ${response.status}.`);
    }
    return true;
  }

  async function notifyDomain(domain, days, channels = ["email", "telegram"]) {
    const tasks = channels.map(async (channel) => {
      const key = `${domain.id}:${domain.expiryDate}:${days}:${channel}`;
      if (data.history.some((entry) => entry.key === key && entry.status === "sent")) return;
      try {
        const sent =
          channel === "email" ? await sendEmail(domain, days) : await sendTelegram(domain, days);
        if (!sent) return;
        recordHistory({
          key,
          domain: domain.name,
          channel,
          days,
          status: "sent",
          message: `Sent ${channel} reminder.`,
        });
        await saveData();
      } catch (error) {
        recordHistory({
          key,
          domain: domain.name,
          channel,
          days,
          status: "failed",
          message: error.message,
        });
        await saveData();
      }
    });
    await Promise.all(tasks);
  }

  async function checkNotifications() {
    const today = new Date();
    for (const domain of data.domains) {
      const days = daysUntilExpiry(domain.expiryDate, today);
      if (data.settings.reminders.includes(days)) await notifyDomain(domain, days);
    }
  }

  async function readJson(request) {
    let body = "";
    for await (const chunk of request) {
      body += chunk;
      if (body.length > 1_000_000) throw new Error("Request body is too large.");
    }
    try {
      return JSON.parse(body || "{}");
    } catch {
      throw new Error("Request body must be valid JSON.");
    }
  }

  async function updateSettings(input) {
    if (!Array.isArray(input.reminders)) throw new Error("Choose at least one reminder date.");
    const reminders = [...new Set(input.reminders.map(Number))].sort((a, b) => b - a);
    if (!reminders.length || reminders.some((day) => !DEFAULT_REMINDERS.includes(day))) {
      throw new Error("Choose from the available reminder dates.");
    }
    const currency = String(input.currency || "").toUpperCase();
    if (!/^[A-Z]{3}$/.test(currency)) throw new Error("Enter a valid 3-letter currency code.");
    const email = input.email || {};
    const telegram = input.telegram || {};
    const port = Number(email.port || 587);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("Enter a valid SMTP port.");
    }
    const next = {
      reminders,
      currency,
      email: {
        ...data.settings.email,
        enabled: Boolean(email.enabled),
        host: String(email.host || "").trim(),
        port,
        secure: Boolean(email.secure),
        user: String(email.user || "").trim(),
        password: email.password || data.settings.email.password,
        from: String(email.from || "").trim(),
        to: String(email.to || "").trim(),
      },
      telegram: {
        ...data.settings.telegram,
        enabled: Boolean(telegram.enabled),
        botToken: telegram.botToken || data.settings.telegram.botToken,
        chatId: String(telegram.chatId || "").trim(),
      },
    };
    if (typeof next.email.password !== "string" || typeof next.telegram.botToken !== "string") {
      throw new Error("Email password and Telegram token must be text.");
    }
    if (next.email.password.length > 2000 || next.telegram.botToken.length > 500) {
      throw new Error("A notification credential is too long.");
    }
    if (next.email.enabled && (!next.email.host || !next.email.from || !next.email.to)) {
      throw new Error("Complete the SMTP host, from address, and recipient before enabling email.");
    }
    if (next.email.enabled && next.email.user && !next.email.password) {
      throw new Error("Enter the SMTP password before enabling email authentication.");
    }
    if (next.telegram.enabled && (!next.telegram.botToken || !next.telegram.chatId)) {
      throw new Error("Enter the Telegram bot token and chat ID before enabling Telegram.");
    }
    data.settings = next;
    await saveData();
    return safeSettings(data.settings);
  }

  async function handleApi(request, response, pathname) {
    if (request.method === "GET" && pathname === "/api/state") {
      return sendJson(response, 200, {
        domains: data.domains,
        settings: safeSettings(data.settings),
        history: data.history,
      });
    }
    if (request.method === "POST" && pathname === "/api/domains") {
      const input = await readJson(request);
      const domain = {
        id: randomUUID(),
        name: normalizeDomain(input.name),
        expiryDate: parseExpiry(input.expiryDate),
        price: validatePrice(input.price),
        notes: String(input.notes || "").trim().slice(0, 500),
        createdAt: new Date().toISOString(),
      };
      if (data.domains.some((item) => item.name === domain.name)) {
        return sendJson(response, 409, { error: "That domain is already on your list." });
      }
      data.domains.push(domain);
      await saveData();
      return sendJson(response, 201, domain);
    }
    const domainMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)$/i);
    if (domainMatch && request.method === "PUT") {
      const input = await readJson(request);
      const domain = data.domains.find((item) => item.id === domainMatch[1]);
      if (!domain) return sendJson(response, 404, { error: "Domain not found." });
      const name = normalizeDomain(input.name);
      if (data.domains.some((item) => item.id !== domain.id && item.name === name)) {
        return sendJson(response, 409, { error: "That domain is already on your list." });
      }
      Object.assign(domain, {
        name,
        expiryDate: parseExpiry(input.expiryDate),
        price: validatePrice(input.price),
        notes: String(input.notes || "").trim().slice(0, 500),
      });
      await saveData();
      return sendJson(response, 200, domain);
    }
    if (domainMatch && request.method === "DELETE") {
      const index = data.domains.findIndex((item) => item.id === domainMatch[1]);
      if (index < 0) return sendJson(response, 404, { error: "Domain not found." });
      data.domains.splice(index, 1);
      await saveData();
      return sendJson(response, 200, { ok: true });
    }
    if (request.method === "PUT" && pathname === "/api/settings") {
      const settings = await updateSettings(await readJson(request));
      return sendJson(response, 200, settings);
    }
    if (request.method === "POST" && pathname === "/api/test-notification") {
      const input = await readJson(request);
      const channel = input.channel;
      if (channel !== "email" && channel !== "telegram") {
        return sendJson(response, 400, { error: "Choose email or Telegram." });
      }
      const sample = {
        id: "test",
        name: "example.com",
        expiryDate: new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10),
        price: 18.99,
      };
      try {
        const sent = channel === "email" ? await sendEmail(sample, 30) : await sendTelegram(sample, 30);
        if (!sent) return sendJson(response, 400, { error: `Finish configuring ${channel} first.` });
        return sendJson(response, 200, { ok: true });
      } catch (error) {
        return sendJson(response, 502, { error: error.message });
      }
    }
    return sendJson(response, 404, { error: "Not found." });
  }

  const server = http.createServer(async (request, response) => {
    try {
      const url = new URL(request.url, "http://localhost");
      if (url.pathname.startsWith("/api/")) {
        if (request.method === "GET" && url.pathname === "/api/auth/status") {
          return sendJson(response, 200, { authenticated: getSession(request) });
        }
        if (request.method === "POST" && url.pathname === "/api/auth/login") {
          await handleLogin(request, response);
          return;
        }
        if (request.method === "POST" && url.pathname === "/api/auth/logout") {
          if (!isSameOrigin(request)) return sendJson(response, 403, { error: "Request origin was rejected." });
          sessions.delete(getCookie(request, "domain_ledger_session"));
          setSessionCookie(response, request, "", 0);
          return sendJson(response, 200, { authenticated: false });
        }
        if (!["GET", "HEAD"].includes(request.method) && !isSameOrigin(request)) {
          return sendJson(response, 403, { error: "Request origin was rejected." });
        }
        if (!getSession(request)) return sendJson(response, 401, { error: "Sign in to continue." });
        await handleApi(request, response, url.pathname);
        return;
      }
      if (request.method !== "GET" && request.method !== "HEAD") {
        response.writeHead(405, { Allow: "GET, HEAD" });
        response.end();
        return;
      }
      const requestedPath = url.pathname === "/" ? "/index.html" : decodeURIComponent(url.pathname);
      const filePath = path.resolve(ROOT, "public", `.${requestedPath}`);
      if (!filePath.startsWith(`${path.resolve(ROOT, "public")}${path.sep}`)) {
        response.writeHead(403);
        response.end();
        return;
      }
      const content = await fs.readFile(filePath);
      response.writeHead(200, {
        "content-type": MIME_TYPES[path.extname(filePath)] || "application/octet-stream",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "content-security-policy": "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
      });
      response.end(request.method === "HEAD" ? undefined : content);
    } catch (error) {
      const status = error.code === "ENOENT" ? 404 : 400;
      if (!response.headersSent) sendJson(response, status, { error: error.message });
      else response.destroy();
    }
  });

  return {
    server,
    async start() {
      passwordHash = await scryptAsync(authPassword, passwordSalt, 64);
      await loadData();
      await checkNotifications();
      const timer = setInterval(() => {
        checkNotifications().catch((error) => console.error("Notification check failed:", error));
      }, checkIntervalMs);
      timer.unref();
      return server;
    },
  };
}

if (require.main === module) {
  if (typeof process.loadEnvFile === "function") {
    try {
      process.loadEnvFile(path.join(ROOT, ".env"));
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
  }
  try {
    const app = createApplication();
    app.start().then(() => {
      const host = process.env.HOST || "127.0.0.1";
      const port = Number(process.env.PORT || 3000);
      app.server.listen(port, host, () => {
        console.log(`Domain tracker listening on http://${host}:${port}`);
      });
    }).catch((error) => {
      console.error("Could not start domain tracker:", error);
      process.exitCode = 1;
    });
  } catch (error) {
    console.error("Could not start domain tracker:", error.message);
    process.exitCode = 1;
  }
}

module.exports = { createApplication, daysUntilExpiry, normalizeDomain, parseExpiry };
