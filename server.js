const fs = require("node:fs/promises");
const dns = require("node:dns/promises");
const http = require("node:http");
const https = require("node:https");
const net = require("node:net");
const path = require("node:path");
const { promisify } = require("node:util");
const { randomBytes, randomUUID, scrypt, timingSafeEqual } = require("node:crypto");
const { domainToASCII } = require("node:url");
const tls = require("node:tls");
const nodemailer = require("nodemailer");

const ROOT = __dirname;
const DEFAULT_REMINDERS = [30, 15, 10, 5, 3, 1, 0];
const DEFAULT_CHANNELS = ["email", "telegram"];
const scryptAsync = promisify(scrypt);
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 5;
const SSL_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000;
const REGISTRATION_EXPIRY_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000;
const RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json";
const RDAP_TLD_FALLBACKS = Object.freeze({ us: "https://rdap.nic.us/" });
const MAX_AUDIT_ENTRIES = 1000;
const USERNAME_PATTERN = /^[a-z0-9][a-z0-9._-]{2,31}$/;
const GROUP_NAME_MAX_LENGTH = 50;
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
    groups: [],
    users: [],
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
    auditLog: [],
  };
}

function normalizeUsername(value) {
  if (typeof value !== "string") throw new Error("Enter a username.");
  const username = value.trim().toLowerCase();
  if (!USERNAME_PATTERN.test(username)) {
    throw new Error("Usernames must be 3–32 characters: letters, numbers, dot, underscore, or hyphen.");
  }
  return username;
}

function normalizeGroupName(value) {
  const name = typeof value === "string" ? value.trim() : "";
  if (!name || name.length > GROUP_NAME_MAX_LENGTH) {
    throw new Error(`Group names must be 1–${GROUP_NAME_MAX_LENGTH} characters.`);
  }
  return name;
}

async function createPasswordRecord(password) {
  if (typeof password !== "string" || password.length < 14 || password.length > 1024) {
    throw new Error("Passwords must be between 14 and 1024 characters.");
  }
  const salt = randomBytes(16);
  const hash = await scryptAsync(password, salt, 64);
  return { passwordSalt: salt.toString("base64"), passwordHash: hash.toString("base64") };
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

function validateReminderDays(value, allowEmpty = true) {
  if (!Array.isArray(value)) throw new Error("Reminder days must be a list.");
  const days = [...new Set(value.map(Number))].sort((a, b) => b - a);
  if ((!allowEmpty && !days.length) || days.some((day) => !DEFAULT_REMINDERS.includes(day))) {
    throw new Error("Choose from the available reminder dates.");
  }
  return days;
}

function validateNotificationChannels(value, allowEmpty = true) {
  if (!Array.isArray(value)) throw new Error("Notification channels must be a list.");
  const channels = [...new Set(value)];
  if ((!allowEmpty && !channels.length) || channels.some((channel) => !DEFAULT_CHANNELS.includes(channel))) {
    throw new Error("Choose email and/or Telegram.");
  }
  return channels;
}

function normalizeRenewalUrl(value) {
  const candidate = typeof value === "string" ? value.trim() : "";
  if (!candidate) return "";
  if (candidate.length > 2000) throw new Error("Renewal URL must be 2000 characters or fewer.");
  let url;
  try {
    url = new URL(candidate);
  } catch {
    throw new Error("Enter a valid renewal URL.");
  }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
    throw new Error("Renewal URL must use HTTP or HTTPS and cannot contain credentials.");
  }
  return url.toString();
}

function isPublicIpAddress(address) {
  const family = net.isIP(address);
  if (family === 4) {
    const [a, b, c] = address.split(".").map(Number);
    if (
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0 && c === 0) ||
      (a === 192 && b === 0 && c === 2) ||
      (a === 192 && b === 88 && c === 99) ||
      (a === 198 && (b === 18 || b === 19)) ||
      (a === 198 && b === 51 && c === 100) ||
      (a === 203 && b === 0 && c === 113)
    ) return false;
    return true;
  }
  if (family !== 6) return false;
  const normalized = address.toLowerCase();
  const [first = "0", second = "0"] = normalized.split(":");
  const firstWord = Number.parseInt(first || "0", 16);
  const secondWord = Number.parseInt(second || "0", 16);
  if (firstWord < 0x2000 || firstWord > 0x3fff) return false;
  if (firstWord === 0x2001 && (secondWord <= 0x01ff || secondWord === 0x0db8)) return false;
  if (firstWord === 0x2002 || firstWord === 0x3fff) return false;
  return true;
}

function requestPublicHttpsJson(value, maxBytes = 1_000_000) {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.username || url.password || (url.port && url.port !== "443") || net.isIP(url.hostname)) {
    throw new Error("RDAP lookups require a public HTTPS server.");
  }
  return new Promise((resolve, reject) => {
    const request = https.get(url, {
      headers: { accept: "application/rdap+json, application/json" },
      lookup(hostname, options, callback) {
        dns.lookup(hostname, { all: true, verbatim: true }).then((addresses) => {
          if (!addresses.length || addresses.some(({ address }) => !isPublicIpAddress(address))) {
            callback(new Error("RDAP server must resolve only to public IP addresses."));
            return;
          }
          if (options.all) callback(null, [addresses[0]]);
          else callback(null, addresses[0].address, addresses[0].family);
        }, callback);
      },
    }, (response) => {
      if (response.statusCode !== 200) {
        response.resume();
        reject(new Error(`RDAP server returned HTTP ${response.statusCode || "unknown"}.`));
        return;
      }
      const chunks = [];
      let bytes = 0;
      response.on("data", (chunk) => {
        bytes += chunk.length;
        if (bytes > maxBytes) {
          request.destroy(new Error("RDAP response is too large."));
          return;
        }
        chunks.push(chunk);
      });
      response.on("end", () => {
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
        } catch {
          reject(new Error("RDAP server returned invalid JSON."));
        }
      });
    });
    request.setTimeout(8000, () => request.destroy(new Error("RDAP request timed out.")));
    request.on("error", reject);
  });
}

function requestPublicWhois(hostname, query, maxBytes = 250_000) {
  const serverName = domainToASCII(String(hostname).trim().toLowerCase().replace(/\.$/, ""));
  if (
    !serverName ||
    serverName.length > 253 ||
    net.isIP(serverName) ||
    serverName.split(".").some((label) => !/^(?!-)[a-z0-9-]{1,63}(?<!-)$/.test(label))
  ) {
    throw new Error("The WHOIS server name is invalid.");
  }
  if (typeof query !== "string" || !/^[a-z0-9.-]{1,253}$/i.test(query)) {
    throw new Error("The WHOIS query is invalid.");
  }
  return dns.lookup(serverName, { all: true, verbatim: true }).then((addresses) => {
    if (!addresses.length || addresses.some(({ address }) => !isPublicIpAddress(address))) {
      throw new Error("WHOIS servers must resolve only to public IP addresses.");
    }
    return new Promise((resolve, reject) => {
      const socket = net.connect({
        host: addresses[0].address,
        family: addresses[0].family,
        port: 43,
      });
      const chunks = [];
      let bytes = 0;
      socket.setTimeout(8000, () => socket.destroy(new Error("WHOIS request timed out.")));
      socket.on("connect", () => socket.end(`${query}\r\n`));
      socket.on("data", (chunk) => {
        bytes += chunk.length;
        if (bytes > maxBytes) {
          socket.destroy(new Error("WHOIS response is too large."));
          return;
        }
        chunks.push(chunk);
      });
      socket.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      socket.on("error", reject);
    });
  });
}

function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = "";
  let quoted = false;
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index];
    if (quoted) {
      if (character === '"' && text[index + 1] === '"') {
        field += '"';
        index += 1;
      } else if (character === '"') {
        quoted = false;
      } else {
        field += character;
      }
    } else if (character === '"' && field === "") {
      quoted = true;
    } else if (character === ",") {
      row.push(field);
      field = "";
    } else if (character === "\n" || character === "\r") {
      if (character === "\r" && text[index + 1] === "\n") index += 1;
      row.push(field);
      if (row.some((value) => value !== "")) rows.push(row);
      row = [];
      field = "";
    } else {
      field += character;
    }
  }
  if (quoted) throw new Error("CSV contains an unclosed quoted field.");
  row.push(field);
  if (row.some((value) => value !== "")) rows.push(row);
  if (!rows.length) throw new Error("CSV file is empty.");
  const headers = rows.shift().map((header) => header.trim());
  if (new Set(headers).size !== headers.length || headers.some((header) => !header)) {
    throw new Error("CSV must have unique, non-empty column names.");
  }
  return rows.map((values) => Object.fromEntries(headers.map((header, index) => [header, values[index] || ""])));
}

function encodeCsvField(value) {
  const text = value == null ? "" : String(value);
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

function normalizeDomainRecord(domain, validGroupIds) {
  if (!domain || typeof domain !== "object" || Array.isArray(domain)) {
    throw new Error("Stored domain record is invalid.");
  }
  const renewalHistory = Array.isArray(domain.renewalHistory)
    ? domain.renewalHistory.map((renewal) => ({
      id: String(renewal.id || randomUUID()),
      renewedOn: parseExpiry(renewal.renewedOn),
      previousExpiryDate: parseExpiry(renewal.previousExpiryDate),
      newExpiryDate: parseExpiry(renewal.newExpiryDate),
      cost: validatePrice(renewal.cost),
      note: String(renewal.note || "").slice(0, 500),
      recordedBy: String(renewal.recordedBy || "Unknown").slice(0, 64),
      createdAt: typeof renewal.createdAt === "string" ? renewal.createdAt : new Date().toISOString(),
    }))
    : [];
  const reminderDays = domain.reminderDays == null ? null : validateReminderDays(domain.reminderDays);
  const notificationChannels = domain.notificationChannels == null
    ? null
    : validateNotificationChannels(domain.notificationChannels);
  return {
    ...domain,
    name: normalizeDomain(domain.name),
    expiryDate: parseExpiry(domain.expiryDate),
    price: validatePrice(domain.price),
    notes: String(domain.notes || "").slice(0, 500),
    registrar: String(domain.registrar || "").trim().slice(0, 120),
    renewalUrl: normalizeRenewalUrl(domain.renewalUrl),
    autoRenew: typeof domain.autoRenew === "boolean" ? domain.autoRenew : null,
    responsible: String(domain.responsible || "").trim().slice(0, 120),
    groupIds: Array.isArray(domain.groupIds) ? domain.groupIds.filter((id) => validGroupIds.has(id)) : [],
    reminderDays,
    notificationChannels,
    sslMonitoringEnabled: domain.sslMonitoringEnabled === true,
    sslExpiryDate: domain.sslExpiryDate ? parseExpiry(domain.sslExpiryDate) : null,
    sslLastCheckedAt: typeof domain.sslLastCheckedAt === "string" && Number.isFinite(Date.parse(domain.sslLastCheckedAt))
      ? domain.sslLastCheckedAt
      : null,
    sslLastError: String(domain.sslLastError || "").slice(0, 300),
    registrationExpiryMonitoringEnabled: domain.registrationExpiryMonitoringEnabled === true,
    registrationExpiryDate: domain.registrationExpiryDate ? parseExpiry(domain.registrationExpiryDate) : null,
    registrationExpiryCheckedAt: typeof domain.registrationExpiryCheckedAt === "string" && Number.isFinite(Date.parse(domain.registrationExpiryCheckedAt))
      ? domain.registrationExpiryCheckedAt
      : null,
    registrationExpirySource: String(domain.registrationExpirySource || "").slice(0, 253),
    registrationExpiryProtocol: ["rdap", "whois"].includes(domain.registrationExpiryProtocol) ? domain.registrationExpiryProtocol : "",
    registrationExpiryCheckError: String(domain.registrationExpiryCheckError || "").slice(0, 300),
    renewalHistory,
  };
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
  rdapJsonFetcher = requestPublicHttpsJson,
  whoisTextFetcher = requestPublicWhois,
  authUsername = process.env.APP_USERNAME || "admin",
  authPassword = process.env.APP_PASSWORD,
} = {}) {
  if (typeof authPassword !== "string" || authPassword.length < 14) {
    throw new Error("Set APP_PASSWORD to a passphrase of at least 14 characters before starting.");
  }
  if (!authUsername || authUsername.length > 128) {
    throw new Error("APP_USERNAME must contain 1 to 128 characters.");
  }
  const bootstrapUsername = normalizeUsername(authUsername);
  const dataPath = path.join(dataDir, "tracker.json");
  const bootstrapPasswordSalt = randomBytes(16);
  const sessions = new Map();
  const loginAttempts = new Map();
  const loginInFlight = new Set();
  const sslChecksInFlight = new Set();
  const registrationChecksInFlight = new Map();
  const whoisServerCache = new Map();
  let rdapBootstrap = null;
  let rdapBootstrapExpiresAt = 0;
  let data;
  let saveChain = Promise.resolve();
  let bootstrapPasswordHash;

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
    const session = sessions.get(token);
    if (!session) return null;
    if (session.expiresAt <= Date.now()) {
      sessions.delete(token);
      return null;
    }
    const user = data.users.find((item) => item.id === session.userId);
    if (!user || !user.enabled) {
      sessions.delete(token);
      return null;
    }
    return user;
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
      const username = input.username.trim().toLowerCase();
      const user = data.users.find((item) => item.username === username);
      const salt = user ? Buffer.from(user.passwordSalt, "base64") : bootstrapPasswordSalt;
      const expectedHash = user ? Buffer.from(user.passwordHash, "base64") : bootstrapPasswordHash;
      const candidate = await scryptAsync(input.password, salt, expectedHash.length);
      const validPassword = timingSafeEqual(candidate, expectedHash);
      if (!user || !user.enabled || !validPassword) {
        return sendJson(response, 401, { error: "Incorrect username or password." });
      }
      loginAttempts.delete(ip);
      for (const [sessionToken, session] of sessions) {
        if (session.expiresAt <= Date.now()) sessions.delete(sessionToken);
      }
      const token = randomBytes(32).toString("base64url");
      sessions.set(token, { userId: user.id, expiresAt: Date.now() + SESSION_TTL_MS });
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
    let needsSave = false;
    try {
      data = { ...defaultData(), ...JSON.parse(await fs.readFile(dataPath, "utf8")) };
      data.settings = {
        ...defaultData().settings,
        ...data.settings,
        email: { ...defaultData().settings.email, ...data.settings?.email },
        telegram: { ...defaultData().settings.telegram, ...data.settings?.telegram },
      };
      if (!Array.isArray(data.domains)) throw new Error("Stored domain list is invalid.");
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      data = defaultData();
      needsSave = true;
    }

    if (!Array.isArray(data.groups)) {
      data.groups = [];
      needsSave = true;
    }
    if (!Array.isArray(data.users)) {
      data.users = [];
      needsSave = true;
    }
    if (!Array.isArray(data.history)) {
      data.history = [];
      needsSave = true;
    }
    if (!Array.isArray(data.auditLog)) {
      data.auditLog = [];
      needsSave = true;
    }
    const validGroupIds = new Set(data.groups.map((group) => group.id));
    data.domains = data.domains.map((domain) => {
      const normalized = normalizeDomainRecord(domain, validGroupIds);
      if (JSON.stringify(normalized) !== JSON.stringify(domain)) needsSave = true;
      return normalized;
    });

    const seenUsernames = new Set();
    data.users = data.users.map((user) => {
      const username = normalizeUsername(user.username);
      if (seenUsernames.has(username)) throw new Error(`Duplicate account username: ${username}.`);
      seenUsernames.add(username);
      const groupRoles = Object.fromEntries(
        Object.entries(user.groupRoles || {}).filter(([groupId, role]) =>
          validGroupIds.has(groupId) && ["manager", "member"].includes(role),
        ),
      );
      if (username !== user.username || !user.groupRoles || Object.keys(groupRoles).length !== Object.keys(user.groupRoles || {}).length) {
        needsSave = true;
      }
      return {
        ...user,
        username,
        role: user.role === "admin" ? "admin" : "user",
        enabled: user.enabled !== false,
        groupRoles,
      };
    });

    const admins = data.users.filter((user) => user.role === "admin");
    if (admins.length > 1) {
      for (const user of admins.slice(1)) user.role = "user";
      needsSave = true;
    }
    let admin = data.users.find((user) => user.role === "admin");
    if (!admin || !admin.passwordSalt || !admin.passwordHash) {
      const credentials = await createPasswordRecord(authPassword);
      if (admin) {
        Object.assign(admin, credentials);
      } else {
        admin = {
          id: randomUUID(),
          username: bootstrapUsername,
          role: "admin",
          enabled: true,
          groupRoles: {},
          createdAt: new Date().toISOString(),
          ...credentials,
        };
        data.users.push(admin);
      }
      needsSave = true;
    }
    if (needsSave) await saveData();
  }

  function saveData() {
    saveChain = saveChain.then(async () => {
      const temporaryPath = `${dataPath}.tmp`;
      await fs.writeFile(temporaryPath, JSON.stringify(data, null, 2), { mode: 0o600 });
      await fs.rename(temporaryPath, dataPath);
    });
    return saveChain;
  }

  function isAdmin(user) {
    return user.role === "admin";
  }

  function manageableGroupIds(user) {
    if (isAdmin(user)) return new Set(data.groups.map((group) => group.id));
    return new Set(
      Object.entries(user.groupRoles || {})
        .filter(([, role]) => role === "manager")
        .map(([groupId]) => groupId),
    );
  }

  function canViewDomain(user, domain) {
    return isAdmin(user) || domain.groupIds.some((groupId) => Object.hasOwn(user.groupRoles || {}, groupId));
  }

  function canManageDomain(user, domain) {
    if (isAdmin(user)) return true;
    const allowed = manageableGroupIds(user);
    return domain.groupIds.some((groupId) => allowed.has(groupId));
  }

  function publicUser(user) {
    return {
      id: user.id,
      username: user.username,
      role: user.role,
      groupRoles: user.groupRoles,
      enabled: user.enabled,
      canManageDomains: isAdmin(user) || Object.values(user.groupRoles || {}).includes("manager"),
      canManageUsers: isAdmin(user),
    };
  }

  function visibleGroups(user) {
    return data.groups
      .filter((group) => isAdmin(user) || Object.hasOwn(user.groupRoles || {}, group.id))
      .map((group) => ({
        ...group,
        role: isAdmin(user) ? "admin" : user.groupRoles[group.id],
      }));
  }

  function publicDomain(domain, user) {
    const visibleGroupIds = isAdmin(user)
      ? domain.groupIds
      : domain.groupIds.filter((groupId) => Object.hasOwn(user.groupRoles || {}, groupId));
    return {
      ...domain,
      groupIds: visibleGroupIds,
      groupNames: visibleGroupIds.map((id) => data.groups.find((group) => group.id === id)?.name).filter(Boolean),
      effectiveReminderDays: reminderDaysFor(domain),
      effectiveNotificationChannels: notificationChannelsFor(domain),
      canManage: canManageDomain(user, domain),
    };
  }

  function validateGroupRoles(value) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new Error("Choose a role for each selected group.");
    }
    const roles = {};
    for (const [groupId, role] of Object.entries(value)) {
      if (!validGroupIds().has(groupId)) throw new Error("A selected group no longer exists.");
      if (role !== "manager" && role !== "member") throw new Error("Choose manager or member for each group.");
      roles[groupId] = role;
    }
    return roles;
  }

  function validGroupIds() {
    return new Set(data.groups.map((group) => group.id));
  }

  function validateDomainGroups(value, user, existingDomain = null) {
    if (!Array.isArray(value)) throw new Error("Select at least one group.");
    const selected = [...new Set(value)];
    const validGroups = validGroupIds();
    if (selected.some((groupId) => !validGroups.has(groupId))) {
      throw new Error("A selected group no longer exists.");
    }
    const manageable = manageableGroupIds(user);
    if (!isAdmin(user) && selected.some((groupId) => !manageable.has(groupId))) {
      throw new Error("You can assign domains only to groups you manage.");
    }
    const preserved = isAdmin(user)
      ? []
      : (existingDomain?.groupIds || []).filter((groupId) => !manageable.has(groupId));
    const groupIds = [...new Set([...preserved, ...selected])];
    if (!isAdmin(user) && !groupIds.some((groupId) => manageable.has(groupId))) {
      throw new Error("Assign the domain to at least one group you manage.");
    }
    return groupIds;
  }

  function normalizeDomainFields(input, existingDomain = null) {
    const autoRenew = input.autoRenew === undefined ? existingDomain?.autoRenew ?? null : input.autoRenew;
    if (autoRenew !== null && typeof autoRenew !== "boolean") {
      throw new Error("Auto-renew must be enabled, disabled, or unknown.");
    }
    const sslMonitoringEnabled = input.sslMonitoringEnabled === undefined
      ? Boolean(existingDomain?.sslMonitoringEnabled)
      : input.sslMonitoringEnabled;
    if (typeof sslMonitoringEnabled !== "boolean") throw new Error("Choose whether SSL monitoring is enabled.");
    const registrationExpiryMonitoringEnabled = input.registrationExpiryMonitoringEnabled === undefined
      ? Boolean(existingDomain?.registrationExpiryMonitoringEnabled)
      : input.registrationExpiryMonitoringEnabled;
    if (typeof registrationExpiryMonitoringEnabled !== "boolean") {
      throw new Error("Choose whether registration expiry monitoring is enabled.");
    }
    const reminderDays = input.reminderDays === undefined
      ? existingDomain?.reminderDays ?? null
      : input.reminderDays === null ? null : validateReminderDays(input.reminderDays);
    const notificationChannels = input.notificationChannels === undefined
      ? existingDomain?.notificationChannels ?? null
      : input.notificationChannels === null ? null : validateNotificationChannels(input.notificationChannels);
    const registrar = String(input.registrar ?? existingDomain?.registrar ?? "").trim();
    const responsible = String(input.responsible ?? existingDomain?.responsible ?? "").trim();
    if (registrar.length > 120 || responsible.length > 120) {
      throw new Error("Registrar and contact fields must be 120 characters or fewer.");
    }
    return {
      name: normalizeDomain(input.name ?? existingDomain?.name),
      expiryDate: parseExpiry(input.expiryDate ?? existingDomain?.expiryDate),
      price: validatePrice(input.price ?? existingDomain?.price),
      notes: String(input.notes ?? existingDomain?.notes ?? "").trim().slice(0, 500),
      registrar,
      renewalUrl: normalizeRenewalUrl(input.renewalUrl ?? existingDomain?.renewalUrl),
      autoRenew,
      responsible,
      reminderDays,
      notificationChannels,
      sslMonitoringEnabled,
      registrationExpiryMonitoringEnabled,
    };
  }

  function recordHistory(entry) {
    data.history.unshift({ id: randomUUID(), at: new Date().toISOString(), ...entry });
    data.history = data.history.slice(0, 100);
  }

  function recordAudit(user, action, domain = null, details = []) {
    data.auditLog.unshift({
      id: randomUUID(),
      at: new Date().toISOString(),
      actorId: user.id,
      actor: user.username,
      action,
      domainId: domain?.id || null,
      domain: domain?.name || null,
      details: details.filter(Boolean).slice(0, 12),
    });
    data.auditLog = data.auditLog.slice(0, MAX_AUDIT_ENTRIES);
  }

  function reminderDaysFor(domain) {
    return domain.reminderDays ?? data.settings.reminders;
  }

  function notificationChannelsFor(domain) {
    return domain.notificationChannels ?? DEFAULT_CHANNELS;
  }

  async function sendEmail(domain, days, kind = "domain") {
    const config = data.settings.email;
    if (!config.enabled || !config.host || !config.from || !config.to) return false;
    if (config.user && !config.password) return false;

    const expiryDate = kind === "ssl" ? domain.sslExpiryDate : domain.expiryDate;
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
    const subject = kind === "ssl"
      ? `SSL certificate for ${domain.name} expires in ${days} day${days === 1 ? "" : "s"}`
      : `${domain.name} expires in ${days} day${days === 1 ? "" : "s"}`;
    await transporter.sendMail({
      from: config.from,
      to: config.to,
      subject,
      text: kind === "ssl"
        ? `The SSL certificate for ${domain.name} expires on ${expiryDate}.\nDomain renewal cost: ${renewalPrice}.\n`
        : `${domain.name} expires on ${expiryDate}.\nRenewal cost: ${renewalPrice}.\n`,
    });
    return true;
  }

  async function sendTelegram(domain, days, kind = "domain") {
    const config = data.settings.telegram;
    if (!config.enabled || !config.botToken || !config.chatId) return false;
    const expiryDate = kind === "ssl" ? domain.sslExpiryDate : domain.expiryDate;
    const renewalPrice = new Intl.NumberFormat("en", {
      style: "currency",
      currency: data.settings.currency,
    }).format(domain.price);
    const message = [
      kind === "ssl" ? "🔒 SSL certificate expiry reminder" : "⏳ Domain renewal reminder",
      kind === "ssl"
        ? `The SSL certificate for ${domain.name} expires in ${days} day${days === 1 ? "" : "s"} (${expiryDate}).`
        : `${domain.name} expires in ${days} day${days === 1 ? "" : "s"} (${expiryDate}).`,
      `${kind === "ssl" ? "Domain renewal cost" : "Renewal cost"}: ${renewalPrice}.`,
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

  async function notifyDomain(domain, days, channels = DEFAULT_CHANNELS, kind = "domain") {
    const expiryDate = kind === "ssl" ? domain.sslExpiryDate : domain.expiryDate;
    const tasks = channels.map(async (channel) => {
      const key = `${domain.id}:${kind}:${expiryDate}:${days}:${channel}`;
      if (data.history.some((entry) => entry.key === key && entry.status === "sent")) return;
      try {
        const sent =
          channel === "email"
            ? await sendEmail(domain, days, kind)
            : await sendTelegram(domain, days, kind);
        if (!sent) return;
        recordHistory({
          key,
          domainId: domain.id,
          domain: domain.name,
          channel,
          days,
          type: kind,
          status: "sent",
          message: `Sent ${channel} ${kind === "ssl" ? "SSL expiry" : "domain expiry"} reminder.`,
        });
        await saveData();
      } catch (error) {
        recordHistory({
          key,
          domainId: domain.id,
          domain: domain.name,
          channel,
          days,
          type: kind,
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
      if (reminderDaysFor(domain).includes(days)) {
        await notifyDomain(domain, days, notificationChannelsFor(domain));
      }
    }
  }

  function getCertificateExpiry(domainName, address) {
    return new Promise((resolve, reject) => {
      const socket = tls.connect({
        host: address,
        port: 443,
        servername: domainName,
        rejectUnauthorized: false,
        timeout: 8000,
      });
      let settled = false;
      const finish = (error, expiryDate) => {
        if (settled) return;
        settled = true;
        socket.destroy();
        if (error) reject(error);
        else resolve(expiryDate);
      };
      socket.once("secureConnect", () => {
        const certificate = socket.getPeerCertificate();
        const expiry = Date.parse(certificate.valid_to || "");
        if (!Number.isFinite(expiry)) return finish(new Error("The server did not provide a certificate expiry date."));
        finish(null, new Date(expiry).toISOString().slice(0, 10));
      });
      socket.once("timeout", () => finish(new Error("The SSL check timed out.")));
      socket.once("error", (error) => finish(new Error(`Could not check the SSL certificate: ${error.message}`)));
    });
  }

  async function checkSslCertificates(now = new Date()) {
    for (const domain of data.domains) {
      if (!domain.sslMonitoringEnabled || sslChecksInFlight.has(domain.id)) continue;
      const lastChecked = domain.sslLastCheckedAt ? Date.parse(domain.sslLastCheckedAt) : 0;
      if (lastChecked > now.getTime() - SSL_CHECK_INTERVAL_MS) continue;
      sslChecksInFlight.add(domain.id);
      try {
        const addresses = await dns.lookup(domain.name, { all: true, verbatim: true });
        if (!addresses.length || addresses.some(({ address }) => !isPublicIpAddress(address))) {
          throw new Error("SSL checks are restricted to domains resolving only to public IP addresses.");
        }
        let expiryDate;
        let lastError;
        for (const { address } of addresses) {
          try {
            expiryDate = await getCertificateExpiry(domain.name, address);
            break;
          } catch (error) {
            lastError = error;
          }
        }
        if (!expiryDate) throw lastError || new Error("Could not retrieve the SSL certificate.");
        domain.sslExpiryDate = expiryDate;
        domain.sslLastError = "";
        const days = daysUntilExpiry(expiryDate, now);
        if (reminderDaysFor(domain).includes(days)) {
          await notifyDomain(domain, days, notificationChannelsFor(domain), "ssl");
        }
      } catch (error) {
        domain.sslLastError = String(error.message || "SSL check failed.").slice(0, 300);
      } finally {
        domain.sslLastCheckedAt = new Date().toISOString();
        sslChecksInFlight.delete(domain.id);
        await saveData();
      }
    }
  }

  async function getRdapBootstrap() {
    if (rdapBootstrap && rdapBootstrapExpiresAt > Date.now()) return rdapBootstrap;
    const bootstrap = await rdapJsonFetcher(RDAP_BOOTSTRAP_URL);
    if (!bootstrap || !Array.isArray(bootstrap.services)) {
      throw new Error("IANA returned an invalid RDAP service list.");
    }
    rdapBootstrap = bootstrap;
    rdapBootstrapExpiresAt = Date.now() + REGISTRATION_EXPIRY_CHECK_INTERVAL_MS;
    return rdapBootstrap;
  }

  async function getWhoisServer(tld) {
    const cached = whoisServerCache.get(tld);
    if (cached && cached.expiresAt > Date.now()) return cached.hostname;
    const response = await whoisTextFetcher("whois.iana.org", tld);
    const referredHost = typeof response === "string" ? response.match(/^whois:\s*(\S+)/im)?.[1] : null;
    const hostname = referredHost
      ? domainToASCII(referredHost.toLowerCase().replace(/\.$/, ""))
      : "";
    if (
      !hostname ||
      hostname.length > 253 ||
      net.isIP(hostname) ||
      hostname.split(".").some((label) => !/^(?!-)[a-z0-9-]{1,63}(?<!-)$/.test(label))
    ) {
      throw new Error(`IANA does not list a valid WHOIS server for .${tld}.`);
    }
    whoisServerCache.set(tld, {
      hostname,
      expiresAt: Date.now() + REGISTRATION_EXPIRY_CHECK_INTERVAL_MS,
    });
    return hostname;
  }

  async function rdapEndpointForDomain(domainName) {
    const tld = domainName.split(".").at(-1);
    const bootstrap = await getRdapBootstrap();
    const service = bootstrap.services.find((item) =>
      Array.isArray(item) && Array.isArray(item[0]) &&
      item[0].some((candidate) => String(candidate).toLowerCase() === tld) && Array.isArray(item[1]),
    );
    const endpoints = service?.[1] || (Object.hasOwn(RDAP_TLD_FALLBACKS, tld) ? [RDAP_TLD_FALLBACKS[tld]] : null);
    if (!endpoints) throw new Error(`No RDAP service is listed for .${tld}.`);
    const endpoint = endpoints.find((candidate) => {
      if (typeof candidate !== "string") return false;
      try {
        return new URL(candidate).protocol === "https:";
      } catch {
        return false;
      }
    });
    if (!endpoint) throw new Error(`No secure RDAP service is available for .${tld}.`);
    const base = new URL(endpoint);
    if (base.username || base.password || (base.port && base.port !== "443") || net.isIP(base.hostname)) {
      throw new Error("The RDAP service list contains an invalid server URL.");
    }
    base.pathname = `${base.pathname.replace(/\/?$/, "/")}domain/${encodeURIComponent(domainName)}`;
    base.search = "";
    base.hash = "";
    return base;
  }

  function expiryFromRdapResponse(response) {
    if (!response || !Array.isArray(response.events)) {
      throw new Error("RDAP response does not include domain expiry events.");
    }
    const dates = response.events
      .filter((event) => ["expiration", "expiry", "domain expiration"].includes(String(event.eventAction || "").toLowerCase()))
      .map((event) => {
        const date = typeof event.eventDate === "string" ? event.eventDate.match(/^\d{4}-\d{2}-\d{2}/)?.[0] : null;
        if (!date) return null;
        try {
          return parseExpiry(date);
        } catch {
          return null;
        }
      })
      .filter(Boolean)
      .sort();
    if (!dates.length) throw new Error("RDAP response does not include a valid domain expiry date.");
    return dates.at(-1);
  }

  function expiryFromWhoisResponse(response) {
    if (typeof response !== "string" || !response.trim()) {
      throw new Error("WHOIS response is empty.");
    }
    const months = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
    function parseWhoisDate(value) {
      let match = value.match(/\b(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?=$|[\sT])/i);
      if (match) {
        return validExpiryParts(match[1], match[2], match[3]);
      }
      match = value.match(/\b(\d{4})(\d{2})(\d{2})\b/);
      if (match) {
        return validExpiryParts(match[1], match[2], match[3]);
      }
      match = value.match(/\b(\d{1,2})[\s-]+([a-z]{3,9})[\s,-]+(\d{4})\b/i) ||
        value.match(/\b([a-z]{3,9})[\s-]+(\d{1,2}),?[\s-]+(\d{4})\b/i);
      if (!match) return null;
      const monthName = match[1].match(/^[a-z]+$/i) ? match[1] : match[2];
      const month = months.findIndex((name) => name.startsWith(monthName.toLowerCase())) + 1;
      const day = monthName === match[1] ? match[2] : match[1];
      return month ? validExpiryParts(match[3], month, day) : null;
    }
    function validExpiryParts(year, month, day) {
      const normalized = `${year}-${String(Number(month)).padStart(2, "0")}-${String(Number(day)).padStart(2, "0")}`;
      try {
        return parseExpiry(normalized);
      } catch {
        return null;
      }
    }
    const dates = response.split(/\r?\n/).flatMap((line) => {
      const field = line.match(/^\s*([^:]+)\s*:\s*(.*?)\s*$/);
      if (!field) return [];
      const name = field[1].trim().toLowerCase();
      if (!/(expir|expiry|paid.?till)/.test(name)) return [];
      const date = parseWhoisDate(field[2]);
      if (!date) return [];
      const priority = /registry/.test(name) ? 0
        : /domain/.test(name) || /^(expiration|expiry)( date)?$/.test(name) ? 1
          : /registrar/.test(name) ? 2
            : /paid.?till/.test(name) ? 3 : 4;
      return [{ date, priority }];
    }).sort((left, right) => left.priority - right.priority || right.date.localeCompare(left.date));
    if (!dates.length) throw new Error("WHOIS response does not include a valid domain expiry date.");
    return dates[0].date;
  }

  async function lookupRegistrationExpiry(domainName) {
    let rdapError;
    try {
      const endpoint = await rdapEndpointForDomain(domainName);
      const response = await rdapJsonFetcher(endpoint.toString());
      return {
        expiryDate: expiryFromRdapResponse(response),
        source: endpoint.hostname,
        protocol: "rdap",
      };
    } catch (error) {
      rdapError = error;
    }
    try {
      const tld = domainName.split(".").at(-1);
      const whoisServer = await getWhoisServer(tld);
      const response = await whoisTextFetcher(whoisServer, domainName);
      return {
        expiryDate: expiryFromWhoisResponse(response),
        source: whoisServer,
        protocol: "whois",
      };
    } catch (whoisError) {
      throw new Error(`RDAP lookup failed: ${rdapError.message} WHOIS fallback failed: ${whoisError.message}`);
    }
  }

  async function checkRegistrationExpiry(domain, { force = false, now = new Date() } = {}) {
    const inFlight = registrationChecksInFlight.get(domain.id);
    if (inFlight) return inFlight;
    const checkedAt = domain.registrationExpiryCheckedAt ? Date.parse(domain.registrationExpiryCheckedAt) : 0;
    if (!force && checkedAt > now.getTime() - REGISTRATION_EXPIRY_CHECK_INTERVAL_MS) {
      return { skipped: true, expiryDate: domain.registrationExpiryDate };
    }
    const checkedDomainName = domain.name;
    const operation = (async () => {
      try {
        const result = await lookupRegistrationExpiry(checkedDomainName);
        if (domain.name !== checkedDomainName) {
          throw new Error("Domain name changed during the lookup; run another check.");
        }
        domain.registrationExpiryDate = result.expiryDate;
        domain.registrationExpirySource = result.source;
        domain.registrationExpiryProtocol = result.protocol;
        domain.registrationExpiryCheckError = "";
        domain.registrationExpiryCheckedAt = new Date().toISOString();
        await saveData();
        return result;
      } catch (error) {
        if (domain.name !== checkedDomainName) {
          domain.registrationExpiryDate = null;
          domain.registrationExpiryCheckedAt = null;
          domain.registrationExpirySource = "";
          domain.registrationExpiryProtocol = "";
          domain.registrationExpiryCheckError = "Domain name changed during the lookup; run another check.";
          await saveData();
          throw new Error(domain.registrationExpiryCheckError);
        }
        domain.registrationExpiryCheckError = String(error.message || "Registration expiry lookup failed.").slice(0, 300);
        domain.registrationExpiryCheckedAt = new Date().toISOString();
        await saveData();
        throw error;
      } finally {
        registrationChecksInFlight.delete(domain.id);
      }
    })();
    registrationChecksInFlight.set(domain.id, operation);
    return operation;
  }

  async function checkRegistrationExpiries(now = new Date()) {
    for (const domain of data.domains) {
      if (!domain.registrationExpiryMonitoringEnabled) continue;
      try {
        await checkRegistrationExpiry(domain, { now });
      } catch (error) {
        console.error(`Registration expiry check failed for ${domain.name}:`, error.message);
      }
    }
  }

  async function readJson(request, maxBytes = 1_000_000) {
    let body = "";
    for await (const chunk of request) {
      body += chunk;
      if (Buffer.byteLength(body) > maxBytes) throw new Error("Request body is too large.");
    }
    try {
      return JSON.parse(body || "{}");
    } catch {
      throw new Error("Request body must be valid JSON.");
    }
  }

  async function readText(request, maxBytes = 2_000_000) {
    const chunks = [];
    let length = 0;
    for await (const chunk of request) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      length += buffer.length;
      if (length > maxBytes) throw new Error("Request body is too large.");
      chunks.push(buffer);
    }
    return Buffer.concat(chunks).toString("utf8");
  }

  function normalizeSettings(input, existingSettings = data.settings) {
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
        ...existingSettings.email,
        enabled: Boolean(email.enabled),
        host: String(email.host || "").trim(),
        port,
        secure: Boolean(email.secure),
        user: String(email.user || "").trim(),
        password: email.password || existingSettings.email.password,
        from: String(email.from || "").trim(),
        to: String(email.to || "").trim(),
      },
      telegram: {
        ...existingSettings.telegram,
        enabled: Boolean(telegram.enabled),
        botToken: telegram.botToken || existingSettings.telegram.botToken,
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
    return next;
  }

  async function updateSettings(input) {
    data.settings = normalizeSettings(input);
    await saveData();
    return safeSettings(data.settings);
  }

  function normalizeBackup(payload, user) {
    if (!payload || payload.version !== 1 || !payload.data || typeof payload.data !== "object") {
      throw new Error("This is not a supported Domain Ledger backup.");
    }
    const snapshot = payload.data;
    if (!Array.isArray(snapshot.groups) || !Array.isArray(snapshot.users) ||
        !Array.isArray(snapshot.domains) || !Array.isArray(snapshot.history) ||
        !Array.isArray(snapshot.auditLog) || !snapshot.settings) {
      throw new Error("Backup is missing required account, domain, settings, or history data.");
    }

    const groups = snapshot.groups.map((group) => {
      const id = String(group.id || "");
      const name = normalizeGroupName(group.name);
      if (!id || id.length > 128) throw new Error("Backup contains an invalid group ID.");
      return { ...group, id, name };
    });
    const groupIds = new Set(groups.map((group) => group.id));
    if (groupIds.size !== groups.length) throw new Error("Backup contains duplicate group IDs.");

    const usernames = new Set();
    const userIds = new Set();
    const users = snapshot.users.map((storedUser) => {
      const username = normalizeUsername(storedUser.username);
      const id = String(storedUser.id || "");
      const salt = Buffer.from(storedUser.passwordSalt || "", "base64");
      const hash = Buffer.from(storedUser.passwordHash || "", "base64");
      if (!id || id.length > 128 || usernames.has(username) || userIds.has(id)) {
        throw new Error("Backup contains a duplicate or invalid user.");
      }
      if (salt.length !== 16 || hash.length !== 64) throw new Error(`Backup credentials for ${username} are invalid.`);
      usernames.add(username);
      userIds.add(id);
      const groupRoles = {};
      for (const [groupId, role] of Object.entries(storedUser.groupRoles || {})) {
        if (!groupIds.has(groupId) || !["manager", "member"].includes(role)) {
          throw new Error(`Backup group access for ${username} is invalid.`);
        }
        groupRoles[groupId] = role;
      }
      return {
        ...storedUser,
        id,
        username,
        role: storedUser.role === "admin" ? "admin" : "user",
        enabled: storedUser.enabled !== false,
        groupRoles,
      };
    });
    const admins = users.filter((storedUser) => storedUser.role === "admin");
    if (admins.length !== 1 || admins[0].id !== user.id || !admins[0].enabled) {
      throw new Error("Backup must contain the currently signed-in main admin account.");
    }

    const domains = snapshot.domains.map((domain) => {
      const id = String(domain.id || "");
      if (!id || id.length > 128) throw new Error("Backup contains an invalid domain ID.");
      if (Array.isArray(domain.groupIds) && domain.groupIds.some((groupId) => !groupIds.has(groupId))) {
        throw new Error(`Backup group assignments for ${domain.name || "a domain"} are invalid.`);
      }
      return normalizeDomainRecord({ ...domain, id }, groupIds);
    });
    if (new Set(domains.map((domain) => domain.id)).size !== domains.length ||
        new Set(domains.map((domain) => domain.name)).size !== domains.length) {
      throw new Error("Backup contains duplicate domain IDs or names.");
    }
    const defaults = defaultData();
    const settings = normalizeSettings(snapshot.settings, defaults.settings);
    return {
      domains,
      groups,
      users,
      settings,
      history: snapshot.history.slice(0, 1000),
      auditLog: snapshot.auditLog.slice(0, MAX_AUDIT_ENTRIES),
    };
  }

  async function handleApi(request, response, pathname, user) {
    if (request.method === "GET" && pathname === "/api/state") {
      const visibleDomains = data.domains.filter((domain) => canViewDomain(user, domain));
      return sendJson(response, 200, {
        user: publicUser(user),
        groups: visibleGroups(user),
        reminderDefaults: data.settings.reminders,
        currency: data.settings.currency,
        domains: visibleDomains.map((domain) => publicDomain(domain, user)),
        settings: isAdmin(user) ? safeSettings(data.settings) : null,
        history: data.history.filter((entry) => visibleDomains.some((domain) => domain.name === entry.domain)),
      });
    }
    if (request.method === "GET" && pathname === "/api/audit") {
      const visibleDomainIds = new Set(data.domains.filter((domain) => canViewDomain(user, domain)).map((domain) => domain.id));
      const entries = data.auditLog.filter((entry) =>
        isAdmin(user) ||
        (entry.domainId && visibleDomainIds.has(entry.domainId)) ||
        (!entry.domainId && entry.domain && data.domains.some((domain) =>
          domain.name === entry.domain && canViewDomain(user, domain),
        )),
      );
      return sendJson(response, 200, entries.slice(0, 250));
    }
    if (request.method === "GET" && pathname === "/api/domains/export.csv") {
      const columns = [
        "name", "expiryDate", "price", "notes", "registrar", "renewalUrl", "autoRenew",
        "responsible", "groupIds", "reminderDays", "notificationChannels", "sslMonitoringEnabled",
        "registrationExpiryMonitoringEnabled",
      ];
      const visibleDomains = data.domains.filter((domain) => canViewDomain(user, domain));
      const rows = visibleDomains.map((domain) => {
        const exported = publicDomain(domain, user);
        const values = {
          ...exported,
          autoRenew: domain.autoRenew == null ? "" : String(domain.autoRenew),
          groupIds: (isAdmin(user)
            ? exported.groupIds
            : exported.groupIds.filter((groupId) => manageableGroupIds(user).has(groupId))).join("|"),
          reminderDays: domain.reminderDays?.join("|") || "",
          notificationChannels: domain.notificationChannels?.join("|") || "",
          sslMonitoringEnabled: String(domain.sslMonitoringEnabled),
          registrationExpiryMonitoringEnabled: String(domain.registrationExpiryMonitoringEnabled),
        };
        return columns.map((column) => encodeCsvField(values[column])).join(",");
      });
      response.writeHead(200, {
        "content-type": "text/csv; charset=utf-8",
        "content-disposition": 'attachment; filename="domain-ledger-domains.csv"',
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      });
      response.end([columns.join(","), ...rows].join("\r\n"));
      return;
    }
    if (request.method === "POST" && pathname === "/api/domains/import.csv") {
      if (!isAdmin(user) && manageableGroupIds(user).size === 0) {
        return sendJson(response, 403, { error: "You do not have permission to import domains." });
      }
      const records = parseCsv(await readText(request));
      const requiredColumns = ["name", "expiryDate", "price"];
      const columns = Object.keys(records[0] || {});
      if (requiredColumns.some((column) => !columns.includes(column))) {
        return sendJson(response, 400, { error: "CSV must include name, expiryDate, and price columns." });
      }
      const imported = [];
      const importedDomains = [];
      const errors = [];
      let duplicates = 0;
      for (let index = 0; index < records.length; index += 1) {
        const row = records[index];
        try {
          const name = normalizeDomain(row.name);
          if (data.domains.some((domain) => domain.name === name)) {
            duplicates += 1;
            continue;
          }
          const autoRenew = row.autoRenew === "" || row.autoRenew === undefined
            ? null
            : ["true", "yes", "on"].includes(row.autoRenew.toLowerCase())
              ? true
              : ["false", "no", "off"].includes(row.autoRenew.toLowerCase())
                ? false
                : (() => { throw new Error("autoRenew must be true, false, or blank."); })();
          const reminderDays = row.reminderDays
            ? row.reminderDays.split("|").map(Number)
            : null;
          const notificationChannels = row.notificationChannels
            ? row.notificationChannels.split("|")
            : null;
          const sslMonitoringEnabled = row.sslMonitoringEnabled === "" || row.sslMonitoringEnabled === undefined
            ? false
            : ["true", "yes", "on"].includes(row.sslMonitoringEnabled.toLowerCase());
          if (row.sslMonitoringEnabled && !["true", "false", "yes", "no", "on", "off"].includes(row.sslMonitoringEnabled.toLowerCase())) {
            throw new Error("sslMonitoringEnabled must be true or false.");
          }
          const registrationExpiryMonitoringEnabled = row.registrationExpiryMonitoringEnabled === "" || row.registrationExpiryMonitoringEnabled === undefined
            ? false
            : ["true", "yes", "on"].includes(row.registrationExpiryMonitoringEnabled.toLowerCase());
          if (row.registrationExpiryMonitoringEnabled &&
              !["true", "false", "yes", "no", "on", "off"].includes(row.registrationExpiryMonitoringEnabled.toLowerCase())) {
            throw new Error("registrationExpiryMonitoringEnabled must be true or false.");
          }
          const input = {
            ...row,
            name,
            autoRenew,
            reminderDays,
            notificationChannels,
            sslMonitoringEnabled,
            registrationExpiryMonitoringEnabled,
          };
          const groupIds = row.groupIds
            ? row.groupIds.split("|").filter(Boolean)
            : isAdmin(user) ? [] : [...manageableGroupIds(user)];
          const fields = normalizeDomainFields(input);
          const domain = {
            ...fields,
            id: randomUUID(),
            groupIds: validateDomainGroups(groupIds, user),
            createdAt: new Date().toISOString(),
            sslExpiryDate: null,
            sslLastCheckedAt: null,
            sslLastError: "",
            registrationExpiryDate: null,
            registrationExpiryCheckedAt: null,
            registrationExpirySource: "",
            registrationExpiryProtocol: "",
            registrationExpiryCheckError: "",
            renewalHistory: [],
          };
          data.domains.push(domain);
          importedDomains.push(domain);
          imported.push(domain.name);
          recordAudit(user, "imported domain", domain);
        } catch (error) {
          errors.push({ row: index + 2, name: String(row.name || "").slice(0, 253), error: error.message });
        }
      }
      if (imported.length) {
        await saveData();
        importedDomains.forEach((domain) => {
          if (domain.sslMonitoringEnabled) {
            checkSslCertificates().catch((error) => console.error("SSL check failed:", error));
          }
          if (domain.registrationExpiryMonitoringEnabled) {
            checkRegistrationExpiry(domain).catch((error) => console.error(`Registration expiry check failed for ${domain.name}:`, error.message));
          }
        });
      }
      return sendJson(response, 200, { imported: imported.length, duplicates, errors });
    }
    if (request.method === "GET" && pathname === "/api/backup") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can create a full backup." });
      response.writeHead(200, {
        "content-type": "application/json; charset=utf-8",
        "content-disposition": 'attachment; filename="domain-ledger-backup.json"',
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      });
      response.end(JSON.stringify({ version: 1, exportedAt: new Date().toISOString(), data }, null, 2));
      return;
    }
    if (request.method === "POST" && pathname === "/api/backup/restore") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can restore a full backup." });
      const normalized = normalizeBackup(await readJson(request, 10_000_000), user);
      data = normalized;
      sessions.clear();
      const token = randomBytes(32).toString("base64url");
      sessions.set(token, { userId: user.id, expiresAt: Date.now() + SESSION_TTL_MS });
      setSessionCookie(response, request, token, Math.floor(SESSION_TTL_MS / 1000));
      recordAudit(data.users.find((item) => item.id === user.id), "restored full backup");
      await saveData();
      return sendJson(response, 200, { ok: true });
    }
    if (request.method === "PATCH" && pathname === "/api/domains/bulk") {
      const input = await readJson(request);
      if (!Array.isArray(input.ids) || !input.ids.length || input.ids.length > 100) {
        return sendJson(response, 400, { error: "Select between 1 and 100 domains." });
      }
      const uniqueIds = [...new Set(input.ids)];
      const selectedDomains = uniqueIds.map((id) => data.domains.find((domain) => domain.id === id));
      if (selectedDomains.some((domain) => !domain)) return sendJson(response, 404, { error: "A selected domain was not found." });
      if (selectedDomains.some((domain) => !canManageDomain(user, domain))) {
        return sendJson(response, 403, { error: "You can update only domains assigned to groups you manage." });
      }
      const changes = {};
      if (Object.hasOwn(input, "autoRenew")) {
        if (input.autoRenew !== null && typeof input.autoRenew !== "boolean") {
          return sendJson(response, 400, { error: "Choose on, off, or unknown for auto-renew." });
        }
        changes.autoRenew = input.autoRenew;
      }
      if (Object.hasOwn(input, "registrar")) {
        const registrar = String(input.registrar).trim();
        if (registrar.length > 120) return sendJson(response, 400, { error: "Registrar must be 120 characters or fewer." });
        changes.registrar = registrar;
      }
      if (!Object.keys(changes).length) return sendJson(response, 400, { error: "Choose a field to update." });
      selectedDomains.forEach((domain) => {
        Object.assign(domain, changes);
        recordAudit(user, "bulk updated domain", domain, Object.keys(changes));
      });
      await saveData();
      return sendJson(response, 200, { updated: selectedDomains.length });
    }
    if (request.method === "GET" && pathname === "/api/users") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can manage users." });
      return sendJson(response, 200, data.users.map(publicUser));
    }
    if (request.method === "POST" && pathname === "/api/users") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can manage users." });
      const input = await readJson(request);
      const username = normalizeUsername(input.username);
      if (data.users.some((item) => item.username === username)) {
        return sendJson(response, 409, { error: "That username is already in use." });
      }
      const credentials = await createPasswordRecord(input.password);
      const newUser = {
        id: randomUUID(),
        username,
        role: "user",
        enabled: true,
        groupRoles: validateGroupRoles(input.groupRoles || {}),
        createdAt: new Date().toISOString(),
        ...credentials,
      };
      data.users.push(newUser);
      recordAudit(user, "created user", null, [newUser.username]);
      await saveData();
      return sendJson(response, 201, publicUser(newUser));
    }
    const userMatch = pathname.match(/^\/api\/users\/([a-f0-9-]+)$/i);
    if (userMatch && request.method === "PUT") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can manage users." });
      const target = data.users.find((item) => item.id === userMatch[1]);
      if (!target) return sendJson(response, 404, { error: "User not found." });
      if (isAdmin(target)) return sendJson(response, 403, { error: "The main admin account cannot be changed here." });
      const input = await readJson(request);
      if (typeof input.enabled !== "boolean") {
        return sendJson(response, 400, { error: "Choose whether this account is enabled." });
      }
      target.groupRoles = validateGroupRoles(input.groupRoles);
      target.enabled = input.enabled;
      if (input.password) Object.assign(target, await createPasswordRecord(input.password));
      recordAudit(user, "updated user access", null, [target.username]);
      if (!target.enabled) {
        for (const [token, session] of sessions) {
          if (session.userId === target.id) sessions.delete(token);
        }
      }
      await saveData();
      return sendJson(response, 200, publicUser(target));
    }
    if (userMatch && request.method === "DELETE") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can manage users." });
      const index = data.users.findIndex((item) => item.id === userMatch[1]);
      if (index < 0) return sendJson(response, 404, { error: "User not found." });
      if (isAdmin(data.users[index]) || data.users[index].id === user.id) {
        return sendJson(response, 403, { error: "You cannot remove the main admin account." });
      }
      const [removed] = data.users.splice(index, 1);
      recordAudit(user, "removed user", null, [removed.username]);
      for (const [token, session] of sessions) {
        if (session.userId === removed.id) sessions.delete(token);
      }
      await saveData();
      return sendJson(response, 200, { ok: true });
    }
    if (request.method === "POST" && pathname === "/api/groups") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can manage groups." });
      const input = await readJson(request);
      const name = normalizeGroupName(input.name);
      if (data.groups.some((group) => group.name.toLowerCase() === name.toLowerCase())) {
        return sendJson(response, 409, { error: "That group name already exists." });
      }
      const group = { id: randomUUID(), name, createdAt: new Date().toISOString() };
      data.groups.push(group);
      recordAudit(user, "created group", null, [group.name]);
      await saveData();
      return sendJson(response, 201, group);
    }
    const groupMatch = pathname.match(/^\/api\/groups\/([a-f0-9-]+)$/i);
    if (groupMatch && request.method === "PUT") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can manage groups." });
      const group = data.groups.find((item) => item.id === groupMatch[1]);
      if (!group) return sendJson(response, 404, { error: "Group not found." });
      const name = normalizeGroupName((await readJson(request)).name);
      if (data.groups.some((item) => item.id !== group.id && item.name.toLowerCase() === name.toLowerCase())) {
        return sendJson(response, 409, { error: "That group name already exists." });
      }
      group.name = name;
      recordAudit(user, "renamed group", null, [name]);
      await saveData();
      return sendJson(response, 200, group);
    }
    if (groupMatch && request.method === "DELETE") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can manage groups." });
      const index = data.groups.findIndex((item) => item.id === groupMatch[1]);
      if (index < 0) return sendJson(response, 404, { error: "Group not found." });
      const [removed] = data.groups.splice(index, 1);
      recordAudit(user, "removed group", null, [removed.name]);
      data.domains.forEach((domain) => {
        domain.groupIds = domain.groupIds.filter((id) => id !== removed.id);
      });
      data.users.forEach((member) => {
        delete member.groupRoles[removed.id];
      });
      await saveData();
      return sendJson(response, 200, { ok: true });
    }
    if (request.method === "PUT" && pathname === "/api/auth/password") {
      const input = await readJson(request);
      if (typeof input.currentPassword !== "string" || typeof input.newPassword !== "string") {
        return sendJson(response, 400, { error: "Enter your current and new passwords." });
      }
      const salt = Buffer.from(user.passwordSalt, "base64");
      const expectedHash = Buffer.from(user.passwordHash, "base64");
      const candidate = await scryptAsync(input.currentPassword, salt, expectedHash.length);
      if (!timingSafeEqual(candidate, expectedHash)) {
        return sendJson(response, 401, { error: "Current password is incorrect." });
      }
      const credentials = await createPasswordRecord(input.newPassword);
      Object.assign(user, credentials);
      recordAudit(user, "changed account password");
      for (const [token, session] of sessions) {
        if (session.userId === user.id) sessions.delete(token);
      }
      const newToken = randomBytes(32).toString("base64url");
      sessions.set(newToken, { userId: user.id, expiresAt: Date.now() + SESSION_TTL_MS });
      setSessionCookie(response, request, newToken, Math.floor(SESSION_TTL_MS / 1000));
      await saveData();
      return sendJson(response, 200, { ok: true });
    }
    if (request.method === "POST" && pathname === "/api/domains") {
      if (!isAdmin(user) && manageableGroupIds(user).size === 0) {
        return sendJson(response, 403, { error: "You do not have permission to add domains." });
      }
      const input = await readJson(request);
      const groupIds = validateDomainGroups(input.groupIds || [], user);
      const fields = normalizeDomainFields(input);
      const domain = {
        ...fields,
        id: randomUUID(),
        groupIds,
        createdAt: new Date().toISOString(),
        sslExpiryDate: null,
        sslLastCheckedAt: null,
        sslLastError: "",
        registrationExpiryDate: null,
        registrationExpiryCheckedAt: null,
        registrationExpirySource: "",
        registrationExpiryProtocol: "",
        registrationExpiryCheckError: "",
        renewalHistory: [],
      };
      if (data.domains.some((item) => item.name === domain.name)) {
        return sendJson(response, 409, { error: "That domain is already on your list." });
      }
      data.domains.push(domain);
      recordAudit(user, "added domain", domain);
      await saveData();
      if (domain.sslMonitoringEnabled) {
        checkSslCertificates().catch((error) => console.error("SSL check failed:", error));
      }
      if (domain.registrationExpiryMonitoringEnabled) {
        checkRegistrationExpiry(domain).catch((error) => console.error(`Registration expiry check failed for ${domain.name}:`, error.message));
      }
      return sendJson(response, 201, publicDomain(domain, user));
    }
    const renewalMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)\/renewals$/i);
    if (renewalMatch && request.method === "POST") {
      const domain = data.domains.find((item) => item.id === renewalMatch[1]);
      if (!domain || !canViewDomain(user, domain)) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, domain)) {
        return sendJson(response, 403, { error: "You can manage only domains assigned to groups you manage." });
      }
      const input = await readJson(request);
      const newExpiryDate = parseExpiry(input.newExpiryDate);
      const renewedOn = parseExpiry(input.renewedOn || new Date().toISOString().slice(0, 10));
      const cost = validatePrice(input.cost);
      const note = String(input.note || "").trim().slice(0, 500);
      const renewal = {
        id: randomUUID(),
        renewedOn,
        previousExpiryDate: domain.expiryDate,
        newExpiryDate,
        cost,
        note,
        recordedBy: user.username,
        createdAt: new Date().toISOString(),
      };
      domain.renewalHistory.unshift(renewal);
      domain.renewalHistory = domain.renewalHistory.slice(0, 100);
      domain.expiryDate = newExpiryDate;
      domain.price = cost;
      recordAudit(user, "recorded renewal", domain, [newExpiryDate]);
      await saveData();
      return sendJson(response, 201, renewal);
    }
    const registrationCheckMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)\/check-registration-expiry$/i);
    if (registrationCheckMatch && request.method === "POST") {
      const domain = data.domains.find((item) => item.id === registrationCheckMatch[1]);
      if (!domain || !canViewDomain(user, domain)) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, domain)) {
        return sendJson(response, 403, { error: "You can check expiry only for domains you can manage." });
      }
      try {
        const result = await checkRegistrationExpiry(domain, { force: true });
        return sendJson(response, 200, {
          domain: publicDomain(domain, user),
          expiryDate: result.expiryDate,
          source: domain.registrationExpirySource,
          protocol: domain.registrationExpiryProtocol,
        });
      } catch (error) {
        return sendJson(response, 422, { error: error.message, domain: publicDomain(domain, user) });
      }
    }
    const applyRegistrationExpiryMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)\/apply-registration-expiry$/i);
    if (applyRegistrationExpiryMatch && request.method === "POST") {
      const domain = data.domains.find((item) => item.id === applyRegistrationExpiryMatch[1]);
      if (!domain || !canViewDomain(user, domain)) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, domain)) {
        return sendJson(response, 403, { error: "You can update only domains assigned to groups you manage." });
      }
      if (!domain.registrationExpiryDate) {
        return sendJson(response, 409, { error: "Check the domain expiry before applying a detected date." });
      }
      const lastCheckedAt = Date.parse(domain.registrationExpiryCheckedAt || "");
      if (domain.registrationExpiryCheckError || !Number.isFinite(lastCheckedAt) ||
          lastCheckedAt < Date.now() - REGISTRATION_EXPIRY_CHECK_INTERVAL_MS) {
        return sendJson(response, 409, { error: "The registration expiry result is stale or failed. Check expiry again before applying it." });
      }
      const previousExpiry = domain.expiryDate;
      domain.expiryDate = domain.registrationExpiryDate;
      if (previousExpiry !== domain.expiryDate) {
        recordAudit(user, "applied RDAP expiry", domain, [previousExpiry, domain.expiryDate]);
        await saveData();
      }
      return sendJson(response, 200, publicDomain(domain, user));
    }
    const domainMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)$/i);
    if (domainMatch && request.method === "PUT") {
      const input = await readJson(request);
      const domain = data.domains.find((item) => item.id === domainMatch[1]);
      if (!domain) return sendJson(response, 404, { error: "Domain not found." });
      if (!canViewDomain(user, domain)) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, domain)) {
        return sendJson(response, 403, { error: "You can manage only domains assigned to your groups." });
      }
      const fields = normalizeDomainFields(input, domain);
      if (data.domains.some((item) => item.id !== domain.id && item.name === fields.name)) {
        return sendJson(response, 409, { error: "That domain is already on your list." });
      }
      const groupIds = validateDomainGroups(input.groupIds || [], user, domain);
      const changedFields = Object.keys(fields).filter((key) => JSON.stringify(domain[key]) !== JSON.stringify(fields[key]));
      changedFields.push(...(JSON.stringify(domain.groupIds) === JSON.stringify(groupIds) ? [] : ["groupIds"]));
      const shouldCheckSsl = !domain.sslMonitoringEnabled && fields.sslMonitoringEnabled;
      const registrationDomainChanged = domain.name !== fields.name;
      const shouldCheckRegistrationExpiry = fields.registrationExpiryMonitoringEnabled &&
        (!domain.registrationExpiryMonitoringEnabled || registrationDomainChanged);
      Object.assign(domain, fields, { groupIds });
      if (shouldCheckSsl) {
        domain.sslLastCheckedAt = null;
        domain.sslLastError = "";
      }
      if (registrationDomainChanged || shouldCheckRegistrationExpiry) {
        domain.registrationExpiryDate = null;
        domain.registrationExpiryCheckedAt = null;
        domain.registrationExpirySource = "";
        domain.registrationExpiryProtocol = "";
        domain.registrationExpiryCheckError = "";
      }
      if (changedFields.length) recordAudit(user, "updated domain", domain, changedFields);
      await saveData();
      if (shouldCheckSsl) {
        checkSslCertificates().catch((error) => console.error("SSL check failed:", error));
      }
      if (shouldCheckRegistrationExpiry) {
        checkRegistrationExpiry(domain).catch((error) => console.error(`Registration expiry check failed for ${domain.name}:`, error.message));
      }
      return sendJson(response, 200, publicDomain(domain, user));
    }
    if (domainMatch && request.method === "DELETE") {
      const index = data.domains.findIndex((item) => item.id === domainMatch[1]);
      if (index < 0) return sendJson(response, 404, { error: "Domain not found." });
      if (!canViewDomain(user, data.domains[index])) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, data.domains[index])) {
        return sendJson(response, 403, { error: "You can manage only domains assigned to your groups." });
      }
      recordAudit(user, "removed domain", data.domains[index]);
      data.domains.splice(index, 1);
      await saveData();
      return sendJson(response, 200, { ok: true });
    }
    if (request.method === "PUT" && pathname === "/api/settings") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can manage notification settings." });
      const settings = await updateSettings(await readJson(request));
      recordAudit(user, "updated notification settings");
      await saveData();
      return sendJson(response, 200, settings);
    }
    if (request.method === "POST" && pathname === "/api/test-notification") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can test notifications." });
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
          const user = getSession(request);
          return sendJson(response, 200, { authenticated: Boolean(user), user: user ? publicUser(user) : null });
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
        const user = getSession(request);
        if (!user) return sendJson(response, 401, { error: "Sign in to continue." });
        await handleApi(request, response, url.pathname, user);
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
      bootstrapPasswordHash = await scryptAsync(authPassword, bootstrapPasswordSalt, 64);
      await loadData();
      await checkNotifications();
      checkSslCertificates().catch((error) => console.error("SSL check failed:", error));
      checkRegistrationExpiries().catch((error) => console.error("Registration expiry checks failed:", error));
      const timer = setInterval(() => {
        checkNotifications().catch((error) => console.error("Notification check failed:", error));
        checkSslCertificates().catch((error) => console.error("SSL check failed:", error));
        checkRegistrationExpiries().catch((error) => console.error("Registration expiry checks failed:", error));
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

module.exports = { createApplication, daysUntilExpiry, isPublicIpAddress, normalizeDomain, parseExpiry };
