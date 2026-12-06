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
  const bootstrapUsername = normalizeUsername(authUsername);
  const dataPath = path.join(dataDir, "tracker.json");
  const bootstrapPasswordSalt = randomBytes(16);
  const sessions = new Map();
  const loginAttempts = new Map();
  const loginInFlight = new Set();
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
    const validGroupIds = new Set(data.groups.map((group) => group.id));
    data.domains = data.domains.map((domain) => {
      const groupIds = Array.isArray(domain.groupIds)
        ? domain.groupIds.filter((id) => validGroupIds.has(id))
        : [];
      if (!Array.isArray(domain.groupIds) || groupIds.length !== domain.groupIds.length) needsSave = true;
      return { ...domain, groupIds };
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

  async function handleApi(request, response, pathname, user) {
    if (request.method === "GET" && pathname === "/api/state") {
      const visibleDomains = data.domains.filter((domain) => canViewDomain(user, domain));
      return sendJson(response, 200, {
        user: publicUser(user),
        groups: visibleGroups(user),
        domains: visibleDomains.map((domain) => publicDomain(domain, user)),
        settings: isAdmin(user) ? safeSettings(data.settings) : null,
        history: data.history.filter((entry) => visibleDomains.some((domain) => domain.name === entry.domain)),
      });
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
      await saveData();
      return sendJson(response, 200, group);
    }
    if (groupMatch && request.method === "DELETE") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can manage groups." });
      const index = data.groups.findIndex((item) => item.id === groupMatch[1]);
      if (index < 0) return sendJson(response, 404, { error: "Group not found." });
      const [removed] = data.groups.splice(index, 1);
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
      const domain = {
        id: randomUUID(),
        name: normalizeDomain(input.name),
        expiryDate: parseExpiry(input.expiryDate),
        price: validatePrice(input.price),
        notes: String(input.notes || "").trim().slice(0, 500),
        groupIds,
        createdAt: new Date().toISOString(),
      };
      if (data.domains.some((item) => item.name === domain.name)) {
        return sendJson(response, 409, { error: "That domain is already on your list." });
      }
      data.domains.push(domain);
      await saveData();
      return sendJson(response, 201, publicDomain(domain, user));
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
      const name = normalizeDomain(input.name);
      if (data.domains.some((item) => item.id !== domain.id && item.name === name)) {
        return sendJson(response, 409, { error: "That domain is already on your list." });
      }
      const groupIds = validateDomainGroups(input.groupIds || [], user, domain);
      Object.assign(domain, {
        name,
        expiryDate: parseExpiry(input.expiryDate),
        price: validatePrice(input.price),
        notes: String(input.notes || "").trim().slice(0, 500),
        groupIds,
      });
      await saveData();
      return sendJson(response, 200, publicDomain(domain, user));
    }
    if (domainMatch && request.method === "DELETE") {
      const index = data.domains.findIndex((item) => item.id === domainMatch[1]);
      if (index < 0) return sendJson(response, 404, { error: "Domain not found." });
      if (!canViewDomain(user, data.domains[index])) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, data.domains[index])) {
        return sendJson(response, 403, { error: "You can manage only domains assigned to your groups." });
      }
      data.domains.splice(index, 1);
      await saveData();
      return sendJson(response, 200, { ok: true });
    }
    if (request.method === "PUT" && pathname === "/api/settings") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only the main admin can manage notification settings." });
      const settings = await updateSettings(await readJson(request));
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
