const fs = require("node:fs/promises");
const { chmodSync, mkdirSync } = require("node:fs");
const dns = require("node:dns/promises");
const http = require("node:http");
const https = require("node:https");
const net = require("node:net");
const path = require("node:path");
const { promisify } = require("node:util");
const { createHmac, randomBytes, randomUUID, scrypt, timingSafeEqual } = require("node:crypto");
const { domainToASCII } = require("node:url");
const tls = require("node:tls");
const nodemailer = require("nodemailer");
const Database = require("better-sqlite3");

const ROOT = __dirname;
const DEFAULT_REMINDERS = [30, 15, 10, 5, 3, 1, 0];
const DEFAULT_CHANNELS = ["email", "telegram"];
const scryptAsync = promisify(scrypt);
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 5;
const SSL_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000;
const REGISTRATION_EXPIRY_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000;
const FX_CACHE_MS = 60 * 60 * 1000;
const FX_SOURCES = [
  (base) => `https://open.er-api.com/v6/latest/${base}`,
  (base, target) => `https://api.frankfurter.dev/v1/latest?base=${base}&symbols=${target}`,
];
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

function base32Encode(buffer) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += alphabet[(value << (5 - bits)) & 31];
  return output;
}

function base32Decode(value) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const cleaned = String(value || "").toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let buffer = 0;
  const output = [];
  for (const character of cleaned) {
    const index = alphabet.indexOf(character);
    if (index < 0) continue;
    buffer = (buffer << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((buffer >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(output);
}

function totpCode(secret, timestamp = Date.now()) {
  const counter = Math.floor(timestamp / 30_000);
  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", base32Decode(secret)).update(counterBuffer).digest();
  const offset = digest[digest.length - 1] & 15;
  const code = (digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(code).padStart(6, "0");
}

function verifyTotp(secret, code) {
  const normalized = String(code || "").replace(/\D/g, "").slice(0, 6);
  if (!/^\d{6}$/.test(normalized)) return false;
  return [-1, 0, 1].some((window) =>
    timingSafeEqual(Buffer.from(totpCode(secret, Date.now() + window * 30_000)), Buffer.from(normalized)),
  );
}

function defaultData() {
  return {
    domains: [],
    groups: [],
    users: [],
    settings: {
      reminders: DEFAULT_REMINDERS,
      currency: "USD",
      theme: "amber",
      secondaryCurrency: "",
      exchangeRate: null,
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
      webhook: {
        enabled: false,
        url: "",
      },
      registrarApi: {
        accounts: {
          porkbun: { apiKey: "", apiSecret: "" },
          spaceship: { apiKey: "", apiSecret: "" },
          internetbs: { apiKey: "", apiSecret: "" },
          namecheap: { apiKey: "", apiUser: "", clientIp: "" },
          cloudflare: { apiKey: "", accountId: "" },
        },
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
  if (typeof password !== "string" || password.length < 8 || password.length > 1024) {
    throw new Error("Passwords must be between 8 and 1024 characters.");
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

const REGISTRAR_RENEWAL_URLS = Object.freeze({
  "cloudflare registrar": "https://dash.cloudflare.com/?to=/:account/domains",
  "namecheap": "https://www.namecheap.com/myaccount/",
  "godaddy": "https://dcc.godaddy.com/control/portfolio",
  "porkbun": "https://porkbun.com/account/domains",
  "squarespace domains": "https://account.squarespace.com/domains",
  "google domains": "https://account.squarespace.com/domains",
  "amazon route 53": "https://console.aws.amazon.com/route53/domains/home",
  "name.com": "https://www.name.com/account",
  "dynadot": "https://www.dynadot.com/account",
  "hover": "https://www.hover.com/signin",
  "network solutions": "https://www.networksolutions.com/my-account/login",
  "register.com": "https://www.register.com/my-account/login",
  "tucows": "https://manage.opensrs.net/",
  "gandi": "https://admin.gandi.net/en/domain",
  "ovhcloud": "https://manager.eu.ovhcloud.com/",
  "ionos": "https://my.ionos.com/domains",
  "hostinger": "https://hpanel.hostinger.com/domains",
  "bluehost": "https://my.bluehost.com/hosting/app/domains",
  "siteground": "https://my.siteground.com/website/domains",
  "dreamhost": "https://panel.dreamhost.com/index.cgi?tree=domain.reg",
  "exabytes malaysia": "https://billing.exabytes.my/mypanel/clientarea.php?action=domains",
  "webnic": "https://www.webnic.cc/",
  "mynic": "https://www.mynic.my/",
  "shinjiru": "https://billing.shinjiru.com.my/clientarea.php?action=domains",
  "serverfreak": "https://secure.web-hosting.net.my/clients/clientarea.php?action=domains",
  "ipserverone": "https://portal.ipserverone.com/",
  "truehost": "https://truehost.com/cloud/index.php?rp=/login",
  "hostpapa": "https://www.hostpapa.com/myaccount/",
  "a2 hosting": "https://my.hosting.com/clientarea.php?action=domains",
  "namesilo": "https://www.namesilo.com/account/domains",
  "spaceship": "https://www.spaceship.com/application/domain-list-application/",
  "sav.com": "https://www.sav.com/domains",
  "poundhost": "https://www.poundhost.com/clientarea.php?action=domains",
  "hostarmada": "https://client.hostarmada.com/index.php?rp=/store/domains",
  "interserver": "https://my.interserver.net/",
  "vercel": "https://vercel.com/dashboard/domains",
  "netlify": "https://app.netlify.com/domains",
  "digitalocean": "https://cloud.digitalocean.com/networking/domains",
  "linode": "https://cloud.linode.com/domains",
  "vultr": "https://my.vultr.com/dns/",
  "hetzner": "https://console.hetzner.com/dns/zones",
  "iwantmyname": "https://iwantmyname.com/dashboard/domains",
  "eurodns": "https://my.eurodns.com/login",
  "key-systems": "https://www.key-systems.net/",
  "rrpproxy": "https://www.centralnicreseller.com/",
  "internetbs": "https://internetbs.net/rm/",
  "moniker": "https://www.moniker.com/",
  "epik": "https://www.epik.com/domains/",
  "dynadot": "https://www.dynadot.com/account",
});

function registrarRenewalUrl(registrar) {
  const key = String(registrar || "").trim().toLowerCase();
  return REGISTRAR_RENEWAL_URLS[key] || "";
}

const KNOWN_RENEWAL_URLS = new Set(Object.values(REGISTRAR_RENEWAL_URLS));

// URLs previously auto-filled from an older map version; treat them as
// auto-filled too so they refresh to the current registrar URL.
const LEGACY_RENEWAL_URLS = new Set([
  "https://www.spaceship.com/application/domains/",
  "https://www.name.com/account/domains",
  "https://www.dynadot.com/account/domain/list.html",
  "https://www.hover.com/control-panel/domains",
  "https://www.ovhcloud.com/en/manager/#/domain",
  "https://www.sav.com/domain/list",
  "https://www.interserver.net/myaccount/domains.html",
  "https://www.eurodns.com/account/domains",
  "https://www.exabytes.my/clientarea.php?action=domains",
  "https://www.shinjiru.com.my/clientarea.php?action=domains",
  "https://www.ipserverone.com/clientarea.php?action=domains",
  "https://truehost.com/clientarea.php?action=domains",
  "https://www.serverfreak.com/clientarea.php?action=domains",
  "https://domains.google.com/registrar",
  "https://my.a2hosting.com/clientarea.php?action=domains",
  "https://www.rrpproxy.net/",
]);

function resolveRenewalUrl(storedUrl, registrar) {
  const mapped = registrarRenewalUrl(registrar);
  const stored = normalizeRenewalUrl(storedUrl);
  if (!stored) return mapped;
  if (mapped && (KNOWN_RENEWAL_URLS.has(stored) || LEGACY_RENEWAL_URLS.has(stored))) return mapped;
  return stored;
}

function porkbunAuthBody(credentials, extra = {}) {
  return JSON.stringify({ apikey: credentials.apiKey, secretapikey: credentials.apiSecret, ...extra });
}

const REGISTRAR_API_PROVIDERS = Object.freeze({
  porkbun: {
    label: "Porkbun",
    registrarNames: ["porkbun"],
    buildRequest(domainName, credentials) {
      return {
        url: "https://api.porkbun.com/api/json/v3/domain/listAll",
        method: "POST",
        headers: { "content-type": "application/json" },
        body: porkbunAuthBody(credentials),
      };
    },
    parse(payload, domainName) {
      const domains = Array.isArray(payload?.domains) ? payload.domains : [];
      const match = domains.find((item) => String(item?.domain || "").toLowerCase() === domainName.toLowerCase());
      if (!match) throw new Error(`Porkbun API did not return ${domainName}.`);
      return {
        expiryDate: parseExpiry(match.expiryDate),
        autoRenew: typeof match.autoRenew === "boolean" ? match.autoRenew : null,
      };
    },
    buildPricingRequest(domainName, credentials) {
      return {
        url: `https://api.porkbun.com/api/json/v3/domain/checkDomain/${encodeURIComponent(domainName)}`,
        method: "POST",
        headers: { "content-type": "application/json" },
        body: porkbunAuthBody(credentials),
      };
    },
    parsePricing(payload) {
      const renewal = payload?.response?.additional?.renewal;
      const price = Number(renewal?.price);
      if (!Number.isFinite(price) || price <= 0) throw new Error("Porkbun API returned no renewal price.");
      return { renewalPrice: price, currency: "USD" };
    },
    buildAutoRenewRequest(domainName, credentials, enabled) {
      return {
        url: `https://api.porkbun.com/api/json/v3/domain/updateAutoRenew/${encodeURIComponent(domainName)}`,
        method: "POST",
        headers: { "content-type": "application/json" },
        body: porkbunAuthBody(credentials, { status: enabled ? "on" : "off" }),
      };
    },
    parseAutoRenew(payload, domainName) {
      const result = payload?.results?.[domainName] || payload?.results?.[domainName.toLowerCase()];
      if (result && String(result.status || "").toUpperCase() !== "SUCCESS") {
        throw new Error(`Porkbun could not update auto-renew: ${result.message || "unknown error"}`);
      }
      if (payload?.status && String(payload.status).toUpperCase() !== "SUCCESS") {
        throw new Error(`Porkbun could not update auto-renew: ${payload.message || "unknown error"}`);
      }
      return true;
    },
    async renew(domainName, credentials, callApi) {
      const check = await callApi(this.buildPricingRequest(domainName, credentials));
      const pricing = this.parsePricing(check);
      const costCents = Math.round(pricing.renewalPrice * 100);
      const payload = await callApi({
        url: `https://api.porkbun.com/api/json/v3/domain/renew/${encodeURIComponent(domainName)}`,
        method: "POST",
        headers: { "content-type": "application/json" },
        body: porkbunAuthBody(credentials, { cost: costCents }),
      });
      if (payload?.status && String(payload.status).toUpperCase() !== "SUCCESS") {
        throw new Error(`Porkbun renewal failed: ${payload.message || "unknown error"}`);
      }
      return {
        newExpiryDate: payload?.expirationDate ? parseExpiry(String(payload.expirationDate).slice(0, 10)) : null,
        cost: Number.isFinite(Number(payload?.cost)) ? Number(payload.cost) / 100 : pricing.renewalPrice,
      };
    },
  },
  namecheap: {
    label: "Namecheap",
    registrarNames: ["namecheap"],
    buildRequest(domainName, credentials) {
      const params = new URLSearchParams({
        ApiUser: credentials.apiUser,
        ApiKey: credentials.apiKey,
        UserName: credentials.apiUser,
        Command: "namecheap.domains.getList",
        ClientIp: credentials.clientIp || "127.0.0.1",
      });
      return {
        url: `https://api.namecheap.com/xml-api/domains?${params}`,
        method: "GET",
        headers: {},
        body: null,
      };
    },
    parse(payload, domainName) {
      const text = String(payload || "");
      const match = text.match(new RegExp(`<Domain[^>]*Name="${escapeRegExp(domainName)}"[^>]*>`, "i"));
      if (!match) throw new Error(`Namecheap API did not return ${domainName}.`);
      const tag = match[0];
      const expires = tag.match(/Expires="([^"]+)"/i)?.[1];
      if (!expires) throw new Error(`Namecheap API returned no expiry date for ${domainName}.`);
      const autoRenew = tag.match(/AutoRenew="([^"]+)"/i)?.[1];
      return {
        expiryDate: parseExpiry(expires.slice(0, 10)),
        autoRenew: autoRenew == null ? null : /^(true|yes|1)$/i.test(autoRenew),
      };
    },
    buildPricingRequest(domainName, credentials) {
      const tld = domainName.split(".").pop().toLowerCase();
      const params = new URLSearchParams({
        ApiUser: credentials.apiUser,
        ApiKey: credentials.apiKey,
        UserName: credentials.apiUser,
        Command: "namecheap.users.getPricing",
        ClientIp: credentials.clientIp || "127.0.0.1",
        ProductType: "DOMAIN",
        ProductCategory: "RENEW",
        DomainName: domainName,
      });
      return {
        url: `https://api.namecheap.com/xml-api/domains?${params}`,
        method: "GET",
        headers: {},
        body: null,
      };
    },
    parsePricing(payload, domainName) {
      const text = String(payload || "");
      const tld = domainName.split(".").pop().toLowerCase();
      const product = text.match(new RegExp(`<Product[^>]*Name="${escapeRegExp(tld)}-renew"[^>]*>([\\s\\S]*?)</Product>`, "i"))?.[1];
      const priceText = product?.match(/<Price[^>]*>([^<]+)<\/Price>/i)?.[1];
      const price = Number(priceText);
      if (!Number.isFinite(price) || price <= 0) throw new Error("Namecheap API returned no renewal price.");
      return { renewalPrice: price, currency: "USD" };
    },
    async renew(domainName, credentials, callApi, years) {
      const params = new URLSearchParams({
        ApiUser: credentials.apiUser,
        ApiKey: credentials.apiKey,
        UserName: credentials.apiUser,
        Command: "namecheap.domains.renew",
        ClientIp: credentials.clientIp || "127.0.0.1",
        DomainName: domainName,
        Years: String(years),
      });
      const payload = await callApi({
        url: `https://api.namecheap.com/xml-api/domains?${params}`,
        method: "GET",
        headers: {},
        body: null,
      });
      const text = String(payload || "");
      if (/<Error\b/i.test(text)) {
        const message = text.match(/<Message[^>]*>([^<]+)<\/Message>/i)?.[1] || "unknown error";
        throw new Error(`Namecheap renewal failed: ${message}`);
      }
      const charged = Number(text.match(/ChargedAmount="([^"]+)"/i)?.[1]);
      const expired = text.match(/<ExpiredDate>([^<]+)<\/ExpiredDate>/i)?.[1];
      return {
        newExpiryDate: expired ? parseExpiry(expired.slice(0, 10)) : null,
        cost: Number.isFinite(charged) && charged > 0 ? charged : null,
      };
    },
  },
  spaceship: {
    label: "Spaceship",
    registrarNames: ["spaceship"],
    buildRequest(domainName, credentials) {
      return {
        url: `https://spaceship.dev/api/v1/domains/${encodeURIComponent(domainName)}`,
        method: "GET",
        headers: {
          "x-api-key": credentials.apiKey,
          "x-api-secret": credentials.apiSecret,
        },
        body: null,
      };
    },
    parse(payload) {
      if (!payload?.expirationDate) throw new Error("Spaceship API returned no expiry date.");
      return {
        expiryDate: parseExpiry(String(payload.expirationDate).slice(0, 10)),
        autoRenew: typeof payload.autoRenew === "boolean" ? payload.autoRenew : null,
      };
    },
    buildPricingRequest(domainName, credentials) {
      return {
        url: `https://spaceship.dev/api/v1/domains/${encodeURIComponent(domainName)}/pricing`,
        method: "GET",
        headers: {
          "x-api-key": credentials.apiKey,
          "x-api-secret": credentials.apiSecret,
        },
        body: null,
      };
    },
    parsePricing(payload) {
      const renewals = Array.isArray(payload?.prices?.renew) ? payload.prices.renew : [];
      const oneYear = renewals.find((item) => Number(item?.period?.value) === 1) || renewals[0];
      const finalPrice = oneYear?.priceInDefaultCurrency?.finalPrice || {};
      const price = Number(finalPrice.amount ?? oneYear?.price);
      if (!Number.isFinite(price) || price <= 0) throw new Error("Spaceship API returned no renewal price.");
      return {
        renewalPrice: price,
        currency: String(finalPrice.currency || oneYear?.currency || "USD").toUpperCase(),
      };
    },
    buildAutoRenewRequest(domainName, credentials, enabled) {
      return {
        url: `https://spaceship.dev/api/v1/domains/${encodeURIComponent(domainName)}/autorenew`,
        method: "PUT",
        headers: {
          "x-api-key": credentials.apiKey,
          "x-api-secret": credentials.apiSecret,
          "content-type": "application/json",
        },
        body: JSON.stringify({ isEnabled: enabled }),
      };
    },
    parseAutoRenew() {
      return true;
    },
    async renew(domainName, credentials, callApi, years, domain) {
      const currentExpirationDate = domain?.expiryDate
        ? `${domain.expiryDate}T00:00:00.000Z`
        : new Date().toISOString();
      await callApi({
        url: `https://spaceship.dev/api/v1/domains/${encodeURIComponent(domainName)}/renew`,
        method: "POST",
        headers: {
          "x-api-key": credentials.apiKey,
          "x-api-secret": credentials.apiSecret,
          "content-type": "application/json",
        },
        body: JSON.stringify({ years, currentExpirationDate }),
      });
      return { newExpiryDate: null, cost: null };
    },
  },
  cloudflare: {
    label: "Cloudflare Registrar",
    registrarNames: ["cloudflare registrar", "cloudflare"],
    buildRequest(domainName, credentials) {
      return {
        url: `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(credentials.accountId)}/registrar/registrations/${encodeURIComponent(domainName)}`,
        method: "GET",
        headers: { authorization: `Bearer ${credentials.apiKey}` },
        body: null,
      };
    },
    parse(payload) {
      const result = payload?.result || {};
      const expires = result.expires_at || result.expires_on;
      if (!expires) throw new Error("Cloudflare API returned no expiry date.");
      return {
        expiryDate: parseExpiry(String(expires).slice(0, 10)),
        autoRenew: typeof result.auto_renew === "boolean" ? result.auto_renew : null,
      };
    },
  },
  internetbs: {
    label: "InternetBS",
    registrarNames: ["internetbs", "internet.bs", "internetbs.net"],
    buildRequest(domainName, credentials) {
      return {
        url: "https://api.internet.bs/Domain/Info",
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          ApiKey: credentials.apiKey,
          Password: credentials.apiSecret,
          responseformat: "JSON",
          Domain: domainName,
        }).toString(),
      };
    },
    parse(payload, domainName) {
      if (String(payload?.status || "").toUpperCase() === "FAILURE") {
        throw new Error(`InternetBS API error: ${payload.message || "unknown error"}`);
      }
      const paidUntil = payload?.paiduntil || payload?.paidUntil;
      if (!paidUntil || paidUntil === "n/a") throw new Error(`InternetBS API returned no expiry date for ${domainName}.`);
      return {
        expiryDate: parseExpiry(String(paidUntil).replaceAll("/", "-").slice(0, 10)),
        autoRenew: null,
      };
    },
    buildPricingRequest(domainName, credentials) {
      return {
        url: "https://api.internet.bs/Account/PriceList/Get",
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          ApiKey: credentials.apiKey,
          Password: credentials.apiSecret,
          responseformat: "JSON",
          version: "5",
        }).toString(),
      };
    },
    parsePricing(payload, domainName) {
      if (String(payload?.status || "").toUpperCase() === "FAILURE") {
        throw new Error(`InternetBS API error: ${payload.message || "unknown error"}`);
      }
      const tld = domainName.split(".").pop().toLowerCase();
      for (let i = 0; ; i += 1) {
        const entryTld = payload?.[`product_${i}_tld`];
        if (!entryTld) break;
        if (String(entryTld).toLowerCase() === tld) {
          const price = Number(payload[`product_${i}_renewal`]);
          if (!Number.isFinite(price) || price <= 0) throw new Error("InternetBS API returned no renewal price.");
          return {
            renewalPrice: price,
            currency: String(payload[`product_${i}_currency`] || "USD").toUpperCase(),
          };
        }
      }
      throw new Error(`InternetBS price list has no entry for .${tld}.`);
    },
    async renew(domainName, credentials, callApi, years, domain) {
      const payload = await callApi({
        url: "https://api.internet.bs/Domain/Renew",
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          ApiKey: credentials.apiKey,
          Password: credentials.apiSecret,
          responseformat: "JSON",
          Domain: domainName,
          Period: `${years}Y`,
          ...(domain?.expiryDate ? { currentexpiration: domain.expiryDate } : {}),
        }).toString(),
      });
      if (String(payload?.status || "").toUpperCase() === "FAILURE") {
        throw new Error(`InternetBS renewal failed: ${payload.message || "unknown error"}`);
      }
      const newExpiration = payload?.product?.[0]?.newexpiration;
      return {
        newExpiryDate: newExpiration ? parseExpiry(String(newExpiration).replaceAll("/", "-").slice(0, 10)) : null,
        cost: null,
      };
    },
  },
});

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function registrarApiProviderFor(registrar) {
  const key = String(registrar || "").trim().toLowerCase();
  if (!key) return null;
  for (const [providerId, provider] of Object.entries(REGISTRAR_API_PROVIDERS)) {
    if (provider.registrarNames.includes(key)) return { providerId, ...provider };
  }
  return null;
}

function registrarApiCredentials(settings, providerId) {
  const accounts = settings?.registrarApi?.accounts || {};
  const account = accounts[providerId] || {};
  return {
    apiKey: String(account.apiKey || ""),
    apiSecret: String(account.apiSecret || ""),
    apiUser: String(account.apiUser || ""),
    accountId: String(account.accountId || ""),
    clientIp: String(account.clientIp || ""),
  };
}

function registrarApiConfigured(settings, providerId) {
  const credentials = registrarApiCredentials(settings, providerId);
  if (providerId === "porkbun" || providerId === "spaceship" || providerId === "internetbs") {
    return Boolean(credentials.apiKey && credentials.apiSecret);
  }
  if (providerId === "namecheap") return Boolean(credentials.apiKey && credentials.apiUser);
  if (providerId === "cloudflare") return Boolean(credentials.apiKey && credentials.accountId);
  return false;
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
      invoiceUrl: normalizeRenewalUrl(renewal.invoiceUrl),
      receiptUrl: normalizeRenewalUrl(renewal.receiptUrl),
      recordedBy: String(renewal.recordedBy || "Unknown").slice(0, 64),
      createdAt: typeof renewal.createdAt === "string" ? renewal.createdAt : new Date().toISOString(),
    }))
    : [];
  const reminderDays = domain.reminderDays == null ? null : validateReminderDays(domain.reminderDays);
  const notificationChannels = domain.notificationChannels == null
    ? null
    : validateNotificationChannels(domain.notificationChannels);
  const renewalStatus = ["planned", "awaiting", "renewed", "missed"].includes(domain.renewalStatus)
    ? domain.renewalStatus
    : "planned";
  const snoozedUntil = domain.reminderSnoozedUntil && Number.isFinite(Date.parse(domain.reminderSnoozedUntil))
    ? domain.reminderSnoozedUntil
    : null;
  return {
    ...domain,
    name: normalizeDomain(domain.name),
    expiryDate: parseExpiry(domain.expiryDate),
    price: validatePrice(domain.price),
    notes: String(domain.notes || "").slice(0, 500),
    registrar: String(domain.registrar || "").trim().slice(0, 120),
    renewalUrl: resolveRenewalUrl(domain.renewalUrl, domain.registrar),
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
    registrarApiExpiryDate: domain.registrarApiExpiryDate ? parseExpiry(domain.registrarApiExpiryDate) : null,
    registrarApiAutoRenew: typeof domain.registrarApiAutoRenew === "boolean" ? domain.registrarApiAutoRenew : null,
    registrarApiCheckedAt: typeof domain.registrarApiCheckedAt === "string" && Number.isFinite(Date.parse(domain.registrarApiCheckedAt))
      ? domain.registrarApiCheckedAt
      : null,
    registrarApiCheckError: String(domain.registrarApiCheckError || "").slice(0, 300),
    registrarApiRenewalPrice: Number.isFinite(Number(domain.registrarApiRenewalPrice)) && Number(domain.registrarApiRenewalPrice) > 0
      ? Number(domain.registrarApiRenewalPrice)
      : null,
    registrarApiPriceCurrency: /^[A-Z]{3}$/.test(String(domain.registrarApiPriceCurrency || "").toUpperCase())
      ? String(domain.registrarApiPriceCurrency).toUpperCase()
      : "",
    renewalStatus,
    invoiceUrl: normalizeRenewalUrl(domain.invoiceUrl),
    reminderAcknowledgedAt: typeof domain.reminderAcknowledgedAt === "string"
      && Number.isFinite(Date.parse(domain.reminderAcknowledgedAt))
      ? domain.reminderAcknowledgedAt
      : null,
    reminderSnoozedUntil: snoozedUntil,
    renewalHistory,
  };
}

function normalizeCurrencyCode(value) {
  const code = String(value || "").trim().toUpperCase();
  return /^[A-Z]{3}$/.test(code) ? code : "";
}

function secondaryCurrencyConfig(settings) {
  const secondaryCurrency = normalizeCurrencyCode(settings?.secondaryCurrency);
  const exchangeRate = Number(settings?.exchangeRate);
  const enabled = Boolean(
    secondaryCurrency &&
    settings?.currency &&
    secondaryCurrency !== settings.currency &&
    Number.isFinite(exchangeRate) &&
    exchangeRate > 0,
  );
  return {
    secondaryCurrency: enabled ? secondaryCurrency : "",
    exchangeRate: enabled ? exchangeRate : null,
    exchangeRateUpdatedAt: enabled && typeof settings?.exchangeRateUpdatedAt === "string" ? settings.exchangeRateUpdatedAt : null,
    exchangeRateSource: enabled && typeof settings?.exchangeRateSource === "string" ? settings.exchangeRateSource : null,
  };
}

function roundExchangeRate(rate) {
  return Math.round(Number(rate) * 1_000_000) / 1_000_000;
}

function parseLiveExchangeRate(payload, base, target) {
  const rate = roundExchangeRate(Number(payload?.rates?.[target]));
  if (!Number.isFinite(rate) || rate <= 0) return null;
  const updatedAt = payload?.time_last_update_utc
    ? new Date(payload.time_last_update_utc).toISOString()
    : typeof payload?.date === "string"
      ? `${payload.date}T00:00:00.000Z`
      : new Date().toISOString();
  return { exchangeRate: rate, exchangeRateUpdatedAt: updatedAt, base };
}

function formatMoney(amount, currency) {
  return new Intl.NumberFormat("en", { style: "currency", currency }).format(amount);
}

function formatPriceWithSecondary(amount, settings) {
  const primary = formatMoney(amount, settings.currency);
  const { secondaryCurrency, exchangeRate } = secondaryCurrencyConfig(settings);
  if (!secondaryCurrency) return primary;
  return `${primary} (≈ ${formatMoney(amount * exchangeRate, secondaryCurrency)})`;
}

function safeSettings(settings) {
  const { email, telegram, webhook = { enabled: false, url: "" }, ...rest } = settings;
  const { secondaryCurrency, exchangeRate, exchangeRateUpdatedAt, exchangeRateSource } = secondaryCurrencyConfig(settings);
  return {
    ...rest,
    secondaryCurrency,
    exchangeRate,
    exchangeRateUpdatedAt,
    exchangeRateSource,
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
    webhook: {
      enabled: webhook.enabled,
      url: webhook.url,
      configured: Boolean(webhook.url),
    },
    registrarApi: {
      accounts: Object.fromEntries(Object.keys(REGISTRAR_API_PROVIDERS).map((providerId) => {
        const credentials = registrarApiCredentials(settings, providerId);
        return [providerId, {
          apiKeyConfigured: Boolean(credentials.apiKey),
          apiSecretConfigured: Boolean(credentials.apiSecret),
          apiUser: credentials.apiUser,
          accountId: credentials.accountId,
          clientIp: credentials.clientIp,
          configured: registrarApiConfigured(settings, providerId),
        }];
      })),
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
  mailTransporterFactory = (config) => nodemailer.createTransport({
    host: config.host,
    port: config.port,
    secure: config.secure,
    auth: config.user ? { user: config.user, pass: config.password } : undefined,
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 15_000,
  }),
  telegramFetcher = (url, options) => fetch(url, options),
  registrarApiFetcher = (url, options) => fetch(url, options),
  exchangeRateFetcher = async (base, target) => {
    for (const buildUrl of FX_SOURCES) {
      try {
        const response = await fetch(buildUrl(base, target), { signal: AbortSignal.timeout(10_000) });
        if (!response.ok) continue;
        const parsed = parseLiveExchangeRate(await response.json(), base, target);
        if (parsed) return { ...parsed, exchangeRateSource: new URL(buildUrl(base, target)).hostname };
      } catch {
        // Try the next FX source.
      }
    }
    return null;
  },
} = {}) {
  if (typeof authPassword !== "string" || authPassword.length < 8) {
    throw new Error("Set APP_PASSWORD to a passphrase of at least 8 characters before starting.");
  }
  if (!authUsername || authUsername.length > 128) {
    throw new Error("APP_USERNAME must contain 1 to 128 characters.");
  }
  const bootstrapUsername = normalizeUsername(authUsername);
  const dataPath = path.join(dataDir, "tracker.db");
  const legacyDataPath = path.join(dataDir, "tracker.json");
  let db = null;
  const bootstrapPasswordSalt = randomBytes(16);
  const sessions = new Map();
  const loginAttempts = new Map();
  const loginInFlight = new Set();
  const sslChecksInFlight = new Set();
  const registrationChecksInFlight = new Map();
  const whoisServerCache = new Map();
  let rdapBootstrap = null;
  let rdapBootstrapExpiresAt = 0;
  let exchangeRateCache = { key: "", expiresAt: 0, promise: null };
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
      if (user.totpSecret) {
        if (!verifyTotp(user.totpSecret, input.totpCode)) {
          return sendJson(response, 401, { error: "Enter a valid two-factor code.", requiresTwoFactor: true });
        }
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

  function openDatabase() {
    if (db) return db;
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    try { chmodSync(dataDir, 0o700); } catch { /* best effort */ }
    db = new Database(dataPath);
    for (const suffix of ["", "-wal", "-shm"]) {
      try { chmodSync(`${dataPath}${suffix}`, 0o600); } catch { /* file may not exist yet */ }
    }
    db.pragma("journal_mode = WAL");
    db.pragma("synchronous = FULL");
    db.pragma("foreign_keys = ON");
    db.exec(`
      CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
      CREATE TABLE IF NOT EXISTS groups (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT
      );
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, role TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT,
        password_salt TEXT, password_hash TEXT, totp_secret TEXT
      );
      CREATE TABLE IF NOT EXISTS user_group_roles (
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        group_id TEXT NOT NULL, role TEXT NOT NULL,
        PRIMARY KEY (user_id, group_id)
      );
      CREATE TABLE IF NOT EXISTS domains (
        id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, expiry_date TEXT NOT NULL,
        price REAL NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '',
        created_at TEXT, registrar TEXT NOT NULL DEFAULT '', renewal_url TEXT NOT NULL DEFAULT '',
        auto_renew INTEGER, responsible TEXT NOT NULL DEFAULT '',
        reminder_days TEXT, notification_channels TEXT,
        ssl_monitoring_enabled INTEGER NOT NULL DEFAULT 0, ssl_expiry_date TEXT,
        ssl_last_checked_at TEXT, ssl_last_error TEXT NOT NULL DEFAULT '',
        registration_monitoring_enabled INTEGER NOT NULL DEFAULT 0,
        registration_expiry_date TEXT, registration_checked_at TEXT,
        registration_source TEXT NOT NULL DEFAULT '', registration_protocol TEXT NOT NULL DEFAULT '',
        registration_check_error TEXT NOT NULL DEFAULT '',
        registrar_api_expiry_date TEXT, registrar_api_auto_renew INTEGER,
        registrar_api_checked_at TEXT, registrar_api_check_error TEXT NOT NULL DEFAULT '',
        registrar_api_renewal_price REAL, registrar_api_price_currency TEXT NOT NULL DEFAULT '',
        renewal_status TEXT NOT NULL DEFAULT 'planned', invoice_url TEXT NOT NULL DEFAULT '',
        reminder_acknowledged_at TEXT, reminder_snoozed_until TEXT
      );
      CREATE TABLE IF NOT EXISTS domain_groups (
        domain_id TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
        group_id TEXT NOT NULL, PRIMARY KEY (domain_id, group_id)
      );
      CREATE TABLE IF NOT EXISTS renewal_history (
        domain_id TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
        position INTEGER NOT NULL, entry_id TEXT, renewed_on TEXT, previous_expiry_date TEXT,
        new_expiry_date TEXT, cost REAL, note TEXT, invoice_url TEXT, receipt_url TEXT,
        recorded_by TEXT, created_at TEXT, PRIMARY KEY (domain_id, position)
      );
      CREATE TABLE IF NOT EXISTS notification_history (
        id TEXT PRIMARY KEY, at TEXT, key TEXT, domain_id TEXT, domain TEXT,
        channel TEXT, days INTEGER, type TEXT, status TEXT, message TEXT
      );
      CREATE TABLE IF NOT EXISTS audit_log (
        id TEXT PRIMARY KEY, at TEXT, actor_id TEXT, actor TEXT, action TEXT,
        domain_id TEXT, domain TEXT, details TEXT
      );
    `);
    return db;
  }

  function boolToInt(value) {
    return value === null || value === undefined ? null : value ? 1 : 0;
  }

  function intToBool(value) {
    return value === null || value === undefined ? null : Boolean(value);
  }

  function parseJsonColumn(value, fallback) {
    if (value === null || value === undefined) return fallback;
    try {
      return JSON.parse(value);
    } catch {
      return fallback;
    }
  }

  function readDataFromDatabase() {
    const database = openDatabase();
    const settings = { ...defaultData().settings };
    for (const row of database.prepare("SELECT key, value FROM settings").all()) {
      settings[row.key] = parseJsonColumn(row.value, null);
    }
    settings.email = { ...defaultData().settings.email, ...settings.email };
    settings.telegram = { ...defaultData().settings.telegram, ...settings.telegram };
    settings.webhook = { ...defaultData().settings.webhook, ...settings.webhook };
    settings.registrarApi = {
      accounts: {
        ...defaultData().settings.registrarApi.accounts,
        ...(settings.registrarApi?.accounts || {}),
      },
    };
    const groups = database.prepare("SELECT id, name, created_at FROM groups ORDER BY rowid").all()
      .map((row) => ({ id: row.id, name: row.name, createdAt: row.created_at }));
    const groupIdsByDomain = new Map();
    for (const row of database.prepare("SELECT domain_id, group_id FROM domain_groups ORDER BY rowid").all()) {
      if (!groupIdsByDomain.has(row.domain_id)) groupIdsByDomain.set(row.domain_id, []);
      groupIdsByDomain.get(row.domain_id).push(row.group_id);
    }
    const renewalsByDomain = new Map();
    for (const row of database.prepare("SELECT * FROM renewal_history ORDER BY domain_id, position").all()) {
      if (!renewalsByDomain.has(row.domain_id)) renewalsByDomain.set(row.domain_id, []);
      renewalsByDomain.get(row.domain_id).push({
        id: row.entry_id,
        renewedOn: row.renewed_on,
        previousExpiryDate: row.previous_expiry_date,
        newExpiryDate: row.new_expiry_date,
        cost: row.cost,
        note: row.note,
        invoiceUrl: row.invoice_url,
        receiptUrl: row.receipt_url,
        recordedBy: row.recorded_by,
        createdAt: row.created_at,
      });
    }
    const domains = database.prepare("SELECT * FROM domains ORDER BY rowid").all().map((row) => ({
      id: row.id,
      name: row.name,
      expiryDate: row.expiry_date,
      price: row.price,
      notes: row.notes,
      createdAt: row.created_at,
      groupIds: groupIdsByDomain.get(row.id) || [],
      registrar: row.registrar,
      renewalUrl: row.renewal_url,
      autoRenew: intToBool(row.auto_renew),
      responsible: row.responsible,
      reminderDays: parseJsonColumn(row.reminder_days, null),
      notificationChannels: parseJsonColumn(row.notification_channels, null),
      sslMonitoringEnabled: Boolean(row.ssl_monitoring_enabled),
      sslExpiryDate: row.ssl_expiry_date,
      sslLastCheckedAt: row.ssl_last_checked_at,
      sslLastError: row.ssl_last_error,
      registrationExpiryMonitoringEnabled: Boolean(row.registration_monitoring_enabled),
      registrationExpiryDate: row.registration_expiry_date,
      registrationExpiryCheckedAt: row.registration_checked_at,
      registrationExpirySource: row.registration_source,
      registrationExpiryProtocol: row.registration_protocol,
      registrationExpiryCheckError: row.registration_check_error,
      registrarApiExpiryDate: row.registrar_api_expiry_date,
      registrarApiAutoRenew: intToBool(row.registrar_api_auto_renew),
      registrarApiCheckedAt: row.registrar_api_checked_at,
      registrarApiCheckError: row.registrar_api_check_error,
      registrarApiRenewalPrice: row.registrar_api_renewal_price,
      registrarApiPriceCurrency: row.registrar_api_price_currency,
      renewalStatus: row.renewal_status,
      invoiceUrl: row.invoice_url,
      reminderAcknowledgedAt: row.reminder_acknowledged_at,
      reminderSnoozedUntil: row.reminder_snoozed_until,
      renewalHistory: renewalsByDomain.get(row.id) || [],
    }));
    const rolesByUser = new Map();
    for (const row of database.prepare("SELECT user_id, group_id, role FROM user_group_roles ORDER BY rowid").all()) {
      if (!rolesByUser.has(row.user_id)) rolesByUser.set(row.user_id, {});
      rolesByUser.get(row.user_id)[row.group_id] = row.role;
    }
    const users = database.prepare("SELECT * FROM users ORDER BY rowid").all().map((row) => {
      const user = {
        id: row.id,
        username: row.username,
        role: row.role,
        enabled: Boolean(row.enabled),
        groupRoles: rolesByUser.get(row.id) || {},
        createdAt: row.created_at,
        passwordSalt: row.password_salt,
        passwordHash: row.password_hash,
      };
      if (row.totp_secret) user.totpSecret = row.totp_secret;
      return user;
    });
    const history = database.prepare("SELECT * FROM notification_history ORDER BY rowid DESC").all().map((row) => ({
      id: row.id,
      at: row.at,
      key: row.key,
      domainId: row.domain_id,
      domain: row.domain,
      channel: row.channel,
      days: row.days,
      type: row.type,
      status: row.status,
      message: row.message,
    }));
    const auditLog = database.prepare("SELECT * FROM audit_log ORDER BY rowid DESC").all().map((row) => ({
      id: row.id,
      at: row.at,
      actorId: row.actor_id,
      actor: row.actor,
      action: row.action,
      domainId: row.domain_id,
      domain: row.domain,
      details: parseJsonColumn(row.details, []),
    }));
    return { domains, groups, users, settings, history, auditLog };
  }

  function writeDataToDatabase(snapshot) {
    const database = openDatabase();
    const write = database.transaction(() => {
      database.exec("DELETE FROM renewal_history; DELETE FROM domain_groups; DELETE FROM domains; DELETE FROM user_group_roles; DELETE FROM users; DELETE FROM groups; DELETE FROM notification_history; DELETE FROM audit_log; DELETE FROM settings;");
      const insertSetting = database.prepare("INSERT INTO settings (key, value) VALUES (?, ?)");
      for (const [key, value] of Object.entries(snapshot.settings || {})) {
        insertSetting.run(key, value === undefined ? null : JSON.stringify(value));
      }
      const insertGroup = database.prepare("INSERT INTO groups (id, name, created_at) VALUES (?, ?, ?)");
      for (const group of snapshot.groups || []) insertGroup.run(group.id, group.name, group.createdAt ?? null);
      const insertUser = database.prepare("INSERT INTO users (id, username, role, enabled, created_at, password_salt, password_hash, totp_secret) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
      const insertRole = database.prepare("INSERT INTO user_group_roles (user_id, group_id, role) VALUES (?, ?, ?)");
      for (const user of snapshot.users || []) {
        insertUser.run(user.id, user.username, user.role, user.enabled === false ? 0 : 1, user.createdAt ?? null, user.passwordSalt ?? null, user.passwordHash ?? null, user.totpSecret ?? null);
        for (const [groupId, role] of Object.entries(user.groupRoles || {})) insertRole.run(user.id, groupId, role);
      }
      const insertDomain = database.prepare(`INSERT INTO domains (
        id, name, expiry_date, price, notes, created_at, registrar, renewal_url, auto_renew,
        responsible, reminder_days, notification_channels, ssl_monitoring_enabled, ssl_expiry_date,
        ssl_last_checked_at, ssl_last_error, registration_monitoring_enabled, registration_expiry_date,
        registration_checked_at, registration_source, registration_protocol, registration_check_error,
        registrar_api_expiry_date, registrar_api_auto_renew, registrar_api_checked_at,
        registrar_api_check_error, registrar_api_renewal_price, registrar_api_price_currency,
        renewal_status, invoice_url, reminder_acknowledged_at, reminder_snoozed_until
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
      const insertDomainGroup = database.prepare("INSERT INTO domain_groups (domain_id, group_id) VALUES (?, ?)");
      const insertRenewal = database.prepare("INSERT INTO renewal_history (domain_id, position, entry_id, renewed_on, previous_expiry_date, new_expiry_date, cost, note, invoice_url, receipt_url, recorded_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
      for (const domain of snapshot.domains || []) {
        insertDomain.run(
          domain.id, domain.name, domain.expiryDate, domain.price, domain.notes ?? "", domain.createdAt ?? null,
          domain.registrar ?? "", domain.renewalUrl ?? "", boolToInt(domain.autoRenew), domain.responsible ?? "",
          domain.reminderDays == null ? null : JSON.stringify(domain.reminderDays),
          domain.notificationChannels == null ? null : JSON.stringify(domain.notificationChannels),
          domain.sslMonitoringEnabled ? 1 : 0, domain.sslExpiryDate ?? null, domain.sslLastCheckedAt ?? null,
          domain.sslLastError ?? "", domain.registrationExpiryMonitoringEnabled ? 1 : 0,
          domain.registrationExpiryDate ?? null, domain.registrationExpiryCheckedAt ?? null,
          domain.registrationExpirySource ?? "", domain.registrationExpiryProtocol ?? "",
          domain.registrationExpiryCheckError ?? "", domain.registrarApiExpiryDate ?? null,
          boolToInt(domain.registrarApiAutoRenew), domain.registrarApiCheckedAt ?? null,
          domain.registrarApiCheckError ?? "",
          domain.registrarApiRenewalPrice ?? null, domain.registrarApiPriceCurrency ?? "",
          domain.renewalStatus || "planned", domain.invoiceUrl ?? "",
          domain.reminderAcknowledgedAt ?? null, domain.reminderSnoozedUntil ?? null,
        );
        for (const groupId of domain.groupIds || []) insertDomainGroup.run(domain.id, groupId);
        (domain.renewalHistory || []).forEach((renewal, index) => {
          insertRenewal.run(domain.id, index, renewal.id ?? null, renewal.renewedOn ?? null, renewal.previousExpiryDate ?? null, renewal.newExpiryDate ?? null, renewal.cost ?? null, renewal.note ?? null, renewal.invoiceUrl ?? null, renewal.receiptUrl ?? null, renewal.recordedBy ?? null, renewal.createdAt ?? null);
        });
      }
      const insertHistory = database.prepare("INSERT INTO notification_history (id, at, key, domain_id, domain, channel, days, type, status, message) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
      for (const entry of [...(snapshot.history || [])].reverse()) {
        insertHistory.run(entry.id ?? null, entry.at ?? null, entry.key ?? null, entry.domainId ?? null, entry.domain ?? null, entry.channel ?? null, entry.days ?? null, entry.type ?? null, entry.status ?? null, entry.message ?? null);
      }
      const insertAudit = database.prepare("INSERT INTO audit_log (id, at, actor_id, actor, action, domain_id, domain, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
      for (const entry of [...(snapshot.auditLog || [])].reverse()) {
        insertAudit.run(entry.id ?? null, entry.at ?? null, entry.actorId ?? null, entry.actor ?? null, entry.action ?? null, entry.domainId ?? null, entry.domain ?? null, JSON.stringify(entry.details || []));
      }
    });
    write();
  }

  async function loadData() {
    await fs.mkdir(dataDir, { recursive: true, mode: 0o700 });
    let needsSave = false;
    const database = openDatabase();
    const migrated = database.prepare("SELECT value FROM meta WHERE key = 'initialized'").get();
    if (!migrated) {
      let legacy = null;
      try {
        legacy = JSON.parse(await fs.readFile(legacyDataPath, "utf8"));
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
      }
      if (legacy && typeof legacy === "object") {
        data = { ...defaultData(), ...legacy };
        data.settings = {
          ...defaultData().settings,
          ...data.settings,
          email: { ...defaultData().settings.email, ...data.settings?.email },
          telegram: { ...defaultData().settings.telegram, ...data.settings?.telegram },
          webhook: { ...defaultData().settings.webhook, ...data.settings?.webhook },
          registrarApi: {
            accounts: {
              ...defaultData().settings.registrarApi.accounts,
              ...(data.settings?.registrarApi?.accounts || {}),
            },
          },
        };
        if (!Array.isArray(data.domains)) throw new Error("Stored domain list is invalid.");
        needsSave = true;
      } else {
        data = defaultData();
        needsSave = true;
      }
      database.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES ('initialized', '1')").run();
    } else {
      data = readDataFromDatabase();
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
        role: user.role === "admin" || user.role === "main_admin" ? "admin" : "user",
        enabled: user.enabled !== false,
        groupRoles,
      };
    });

    let admin = data.users.find((user) => user.role === "admin" || user.role === "main_admin");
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
      writeDataToDatabase(data);
    });
    return saveChain;
  }

  function isAdmin(user) {
    return user.role === "admin" || user.role === "main_admin";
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
      twoFactorEnabled: Boolean(user.totpSecret),
      isMainAdmin: isAdmin(user),
      canManageDomains: isAdmin(user) || Object.values(user.groupRoles || {}).includes("manager"),
      canManageUsers: isAdmin(user),
      canManageSettings: isAdmin(user),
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
    const renewalStatus = input.renewalStatus === undefined
      ? existingDomain?.renewalStatus || "planned"
      : input.renewalStatus;
    if (!["planned", "awaiting", "renewed", "missed"].includes(renewalStatus)) {
      throw new Error("Choose a valid renewal status.");
    }
    const renewalUrlInput = input.renewalUrl ?? existingDomain?.renewalUrl;
    const renewalUrl = resolveRenewalUrl(renewalUrlInput, registrar);
    return {
      name: normalizeDomain(input.name ?? existingDomain?.name),
      expiryDate: parseExpiry(input.expiryDate ?? existingDomain?.expiryDate),
      price: validatePrice(input.price ?? existingDomain?.price),
      notes: String(input.notes ?? existingDomain?.notes ?? "").trim().slice(0, 500),
      registrar,
      renewalUrl,
      autoRenew,
      responsible,
      reminderDays,
      notificationChannels,
      sslMonitoringEnabled,
      registrationExpiryMonitoringEnabled,
      renewalStatus,
      invoiceUrl: normalizeRenewalUrl(input.invoiceUrl ?? existingDomain?.invoiceUrl),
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
    const transporter = mailTransporterFactory(config);
    const renewalPrice = formatPriceWithSecondary(domain.price, data.settings);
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
    const renewalPrice = formatPriceWithSecondary(domain.price, data.settings);
    const message = [
      kind === "ssl" ? "🔒 SSL certificate expiry reminder" : "⏳ Domain renewal reminder",
      kind === "ssl"
        ? `The SSL certificate for ${domain.name} expires in ${days} day${days === 1 ? "" : "s"} (${expiryDate}).`
        : `${domain.name} expires in ${days} day${days === 1 ? "" : "s"} (${expiryDate}).`,
      `${kind === "ssl" ? "Domain renewal cost" : "Renewal cost"}: ${renewalPrice}.`,
    ].join("\n");
    const response = await telegramFetcher(`https://api.telegram.org/bot${config.botToken}/sendMessage`, {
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

  async function sendWebhook(domain, days, kind = "domain") {
    const config = data.settings.webhook;
    if (!config?.enabled || !config.url) return false;
    const expiryDate = kind === "ssl" ? domain.sslExpiryDate : domain.expiryDate;
    const response = await fetch(config.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        event: kind === "ssl" ? "ssl_expiry_reminder" : "domain_expiry_reminder",
        domain: domain.name,
        expiryDate,
        daysRemaining: days,
        renewalPrice: domain.price,
        currency: data.settings.currency,
        secondaryCurrency: secondaryCurrencyConfig(data.settings).secondaryCurrency || null,
        exchangeRate: secondaryCurrencyConfig(data.settings).exchangeRate,
        renewalPriceSecondary: secondaryCurrencyConfig(data.settings).secondaryCurrency
          ? Math.round(domain.price * secondaryCurrencyConfig(data.settings).exchangeRate * 100) / 100
          : null,
        registrar: domain.registrar || null,
        renewalUrl: domain.renewalUrl || null,
        renewalStatus: domain.renewalStatus || "planned",
        timestamp: new Date().toISOString(),
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) throw new Error(`Webhook returned HTTP ${response.status}.`);
    return true;
  }

  async function notifyDomain(domain, days, channels = DEFAULT_CHANNELS, kind = "domain") {
    const expiryDate = kind === "ssl" ? domain.sslExpiryDate : domain.expiryDate;
    const deliveryChannels = [...channels];
    if (data.settings.webhook?.enabled) deliveryChannels.push("webhook");
    const tasks = [...new Set(deliveryChannels)].map(async (channel) => {
      const key = `${domain.id}:${kind}:${expiryDate}:${days}:${channel}`;
      if (data.history.some((entry) => entry.key === key && entry.status === "sent")) return;
      try {
        const sent =
          channel === "email"
            ? await sendEmail(domain, days, kind)
            : channel === "telegram"
              ? await sendTelegram(domain, days, kind)
              : await sendWebhook(domain, days, kind);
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
      if (domain.reminderSnoozedUntil && Date.parse(domain.reminderSnoozedUntil) > Date.now()) continue;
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
        const snoozed = domain.reminderSnoozedUntil && Date.parse(domain.reminderSnoozedUntil) > Date.now();
        if (!snoozed && reminderDaysFor(domain).includes(days)) {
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

  function registrarApiProviderOrThrow(domain) {
    const provider = registrarApiProviderFor(domain.registrar);
    if (!provider) {
      throw new Error(`No registrar API is available for "${domain.registrar || "this domain"}". Supported: Porkbun, Spaceship, Namecheap, InternetBS, Cloudflare Registrar.`);
    }
    if (!registrarApiConfigured(data.settings, provider.providerId)) {
      throw new Error(`Add your ${provider.label} API credentials in Notification settings before using the API check.`);
    }
    return provider;
  }

  async function callRegistrarApi(provider, request) {
    let response;
    try {
      response = await registrarApiFetcher(request.url, {
        method: request.method,
        headers: request.headers,
        ...(request.body ? { body: request.body } : {}),
        signal: AbortSignal.timeout(15_000),
      });
    } catch (error) {
      throw new Error(`${provider.label} API request failed: ${error.message}`);
    }
    const text = await response.text();
    if (!response.ok) {
      throw new Error(`${provider.label} API returned HTTP ${response.status}: ${text.slice(0, 200)}`);
    }
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }

  async function checkRegistrarApi(domain) {
    const provider = registrarApiProviderOrThrow(domain);
    const credentials = registrarApiCredentials(data.settings, provider.providerId);
    const payload = await callRegistrarApi(provider, provider.buildRequest(domain.name, credentials));
    const parsed = provider.parse(payload, domain.name);
    domain.registrarApiExpiryDate = parsed.expiryDate;
    domain.registrarApiAutoRenew = parsed.autoRenew;
    domain.registrarApiCheckedAt = new Date().toISOString();
    domain.registrarApiCheckError = "";
    if (provider.buildPricingRequest && provider.parsePricing) {
      try {
        const pricingPayload = await callRegistrarApi(provider, provider.buildPricingRequest(domain.name, credentials));
        const pricing = provider.parsePricing(pricingPayload, domain.name);
        domain.registrarApiRenewalPrice = pricing.renewalPrice;
        domain.registrarApiPriceCurrency = pricing.currency;
        parsed.renewalPrice = pricing.renewalPrice;
        parsed.priceCurrency = pricing.currency;
      } catch (error) {
        console.error(`Registrar pricing check failed for ${domain.name}:`, error.message);
      }
    }
    await saveData();
    return parsed;
  }

  function applyRegistrarApiResult(domain, result) {
    const previousExpiry = domain.expiryDate;
    const previousAutoRenew = domain.autoRenew;
    const previousPrice = domain.price;
    domain.expiryDate = result.expiryDate;
    if (result.autoRenew !== null) domain.autoRenew = result.autoRenew;
    if (result.renewalPrice != null &&
        (!result.priceCurrency || result.priceCurrency === String(data.settings.currency || "").toUpperCase())) {
      domain.price = result.renewalPrice;
    }
    const changed = [];
    if (previousExpiry !== domain.expiryDate) changed.push("expiryDate");
    if (previousAutoRenew !== domain.autoRenew) changed.push("autoRenew");
    if (previousPrice !== domain.price) changed.push("price");
    return changed;
  }

  async function syncRegistrarApis(user) {
    const summary = {
      synced: 0, pricesUpdated: 0, expiriesUpdated: 0, skipped: 0, skippedNoRegistrar: 0, failed: 0, errors: [],
    };
    for (const domain of data.domains) {
      if (!canManageDomain(user, domain)) continue;
      if (!String(domain.registrar || "").trim()) {
        summary.skippedNoRegistrar += 1;
        continue;
      }
      const provider = registrarApiProviderFor(domain.registrar);
      if (!provider || !registrarApiConfigured(data.settings, provider.providerId)) {
        summary.skipped += 1;
        continue;
      }
      try {
        const result = await checkRegistrarApi(domain);
        const changed = applyRegistrarApiResult(domain, result);
        if (changed.includes("price")) summary.pricesUpdated += 1;
        if (changed.includes("expiryDate")) summary.expiriesUpdated += 1;
        if (changed.length) recordAudit(user, "synced domain via registrar API", domain, changed);
        summary.synced += 1;
      } catch (error) {
        summary.failed += 1;
        summary.errors.push({ domain: domain.name, error: String(error.message || "sync failed").slice(0, 200) });
        console.error(`Registrar API sync failed for ${domain.name}:`, error.message);
      }
    }
    if (summary.synced || summary.failed) await saveData();
    return summary;
  }

  async function syncSingleRegistrarApi(domain, user) {
    if (!String(domain.registrar || "").trim()) {
      throw new Error("Set a registrar on this domain before syncing it via API.");
    }
    const result = await checkRegistrarApi(domain);
    const changed = applyRegistrarApiResult(domain, result);
    if (changed.length) {
      recordAudit(user, "synced domain via registrar API", domain, changed);
      await saveData();
    }
    return { changed, renewalPrice: result.renewalPrice ?? null, priceCurrency: result.priceCurrency || "" };
  }

  async function setRegistrarApiAutoRenew(domain, enabled) {
    const provider = registrarApiProviderOrThrow(domain);
    if (!provider.buildAutoRenewRequest || !provider.parseAutoRenew) {
      throw new Error(`${provider.label} does not offer an auto-renew toggle through its API. Change it in your ${provider.label} account instead.`);
    }
    const credentials = registrarApiCredentials(data.settings, provider.providerId);
    const payload = await callRegistrarApi(provider, provider.buildAutoRenewRequest(domain.name, credentials, enabled));
    provider.parseAutoRenew(payload, domain.name);
    domain.autoRenew = enabled;
    domain.registrarApiAutoRenew = enabled;
    await saveData();
    return { autoRenew: enabled };
  }

  async function renewViaRegistrarApi(domain, years, user) {
    const provider = registrarApiProviderOrThrow(domain);
    if (typeof provider.renew !== "function") {
      throw new Error(`${provider.label} does not offer domain renewal through its API. Renew it in your ${provider.label} account instead.`);
    }
    const credentials = registrarApiCredentials(data.settings, provider.providerId);
    const callApi = (request) => callRegistrarApi(provider, request);
    const result = await provider.renew(domain.name, credentials, callApi, years, domain);
    let newExpiryDate = result.newExpiryDate;
    if (!newExpiryDate) {
      try {
        const checked = await checkRegistrarApi(domain);
        newExpiryDate = checked.expiryDate;
      } catch {
        newExpiryDate = null;
      }
    }
    if (!newExpiryDate) {
      const date = new Date(`${domain.expiryDate}T00:00:00Z`);
      date.setUTCFullYear(date.getUTCFullYear() + years);
      newExpiryDate = date.toISOString().slice(0, 10);
    }
    const renewal = {
      id: randomUUID(),
      renewedOn: new Date().toISOString().slice(0, 10),
      previousExpiryDate: domain.expiryDate,
      newExpiryDate,
      cost: result.cost != null && Number.isFinite(Number(result.cost)) ? Number(result.cost) : domain.price,
      note: `Renewed via ${provider.label} API (${years} year${years === 1 ? "" : "s"})`,
      invoiceUrl: "",
      receiptUrl: "",
      recordedBy: user.username,
      createdAt: new Date().toISOString(),
    };
    domain.renewalHistory.unshift(renewal);
    domain.renewalHistory = domain.renewalHistory.slice(0, 100);
    domain.expiryDate = newExpiryDate;
    if (result.cost != null && Number.isFinite(Number(result.cost))) domain.price = Number(result.cost);
    domain.renewalStatus = "renewed";
    domain.registrarApiExpiryDate = newExpiryDate;
    domain.registrarApiCheckedAt = new Date().toISOString();
    domain.registrarApiCheckError = "";
    recordAudit(user, "renewed domain via registrar API", domain, ["expiryDate"]);
    await saveData();
    return { newExpiryDate, cost: renewal.cost };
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
    const secondaryCurrency = normalizeCurrencyCode(input.secondaryCurrency);
    if (input.secondaryCurrency && !secondaryCurrency) {
      throw new Error("Enter a valid 3-letter second currency code, or leave it blank.");
    }
    if (secondaryCurrency && secondaryCurrency === currency) {
      throw new Error("The second currency must be different from the display currency.");
    }
    const rawExchangeRate = input.exchangeRate === "" || input.exchangeRate == null ? null : Number(input.exchangeRate);
    if (rawExchangeRate != null && (!Number.isFinite(rawExchangeRate) || rawExchangeRate <= 0 || rawExchangeRate > 1_000_000)) {
      throw new Error("Enter a valid exchange rate, or leave it blank to fetch the latest rate automatically.");
    }
    const exchangeRate = rawExchangeRate == null ? null : roundExchangeRate(rawExchangeRate);
    if (exchangeRate != null && exchangeRate <= 0) {
      throw new Error("Enter an exchange rate with at least 6 decimal places of precision, or leave it blank.");
    }
    const theme = ["amber", "ocean", "forest", "slate", "rose"].includes(input.theme)
      ? input.theme
      : (["amber", "ocean", "forest", "slate", "rose"].includes(existingSettings.theme) ? existingSettings.theme : "amber");
    const email = input.email || {};
    const telegram = input.telegram || {};
    const webhook = input.webhook || {};
    const registrarApiInput = input.registrarApi?.accounts || {};
    const existingRegistrarApi = existingSettings.registrarApi?.accounts || {};
    const port = Number(email.port || 587);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("Enter a valid SMTP port.");
    }
    const pairChanged = secondaryCurrency !== normalizeCurrencyCode(existingSettings.secondaryCurrency) ||
      currency !== existingSettings.currency;
    const next = {
      reminders,
      currency,
      theme,
      secondaryCurrency: secondaryCurrency ? secondaryCurrency : "",
      exchangeRate: secondaryCurrency
        ? (exchangeRate ?? (pairChanged ? null : existingSettings.exchangeRate ?? null))
        : null,
      exchangeRateUpdatedAt: secondaryCurrency && exchangeRate == null && !pairChanged
        ? existingSettings.exchangeRateUpdatedAt || null
        : null,
      exchangeRateSource: secondaryCurrency
        ? (exchangeRate != null ? "manual" : (!pairChanged ? existingSettings.exchangeRateSource || null : null))
        : null,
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
      webhook: {
        ...existingSettings.webhook,
        enabled: Boolean(webhook.enabled),
        url: String(webhook.url || "").trim(),
      },
      registrarApi: {
        accounts: {
          porkbun: {
            apiKey: registrarApiInput.porkbun?.apiKey || existingRegistrarApi.porkbun?.apiKey || "",
            apiSecret: registrarApiInput.porkbun?.apiSecret || existingRegistrarApi.porkbun?.apiSecret || "",
          },
          spaceship: {
            apiKey: registrarApiInput.spaceship?.apiKey || existingRegistrarApi.spaceship?.apiKey || "",
            apiSecret: registrarApiInput.spaceship?.apiSecret || existingRegistrarApi.spaceship?.apiSecret || "",
          },
          internetbs: {
            apiKey: registrarApiInput.internetbs?.apiKey || existingRegistrarApi.internetbs?.apiKey || "",
            apiSecret: registrarApiInput.internetbs?.apiSecret || existingRegistrarApi.internetbs?.apiSecret || "",
          },
          namecheap: {
            apiKey: registrarApiInput.namecheap?.apiKey || existingRegistrarApi.namecheap?.apiKey || "",
            apiUser: String(registrarApiInput.namecheap?.apiUser ?? existingRegistrarApi.namecheap?.apiUser ?? "").trim(),
            clientIp: String(registrarApiInput.namecheap?.clientIp ?? existingRegistrarApi.namecheap?.clientIp ?? "").trim(),
          },
          cloudflare: {
            apiKey: registrarApiInput.cloudflare?.apiKey || existingRegistrarApi.cloudflare?.apiKey || "",
            accountId: String(registrarApiInput.cloudflare?.accountId ?? existingRegistrarApi.cloudflare?.accountId ?? "").trim(),
          },
        },
      },
    };
    if (typeof next.email.password !== "string" || typeof next.telegram.botToken !== "string") {
      throw new Error("Email password and Telegram token must be text.");
    }
    if (next.email.password.length > 2000 || next.telegram.botToken.length > 500) {
      throw new Error("A notification credential is too long.");
    }
    const registrarSecrets = [
      next.registrarApi.accounts.porkbun.apiKey,
      next.registrarApi.accounts.porkbun.apiSecret,
      next.registrarApi.accounts.spaceship.apiKey,
      next.registrarApi.accounts.spaceship.apiSecret,
      next.registrarApi.accounts.internetbs.apiKey,
      next.registrarApi.accounts.internetbs.apiSecret,
      next.registrarApi.accounts.namecheap.apiKey,
      next.registrarApi.accounts.cloudflare.apiKey,
    ];
    if (registrarSecrets.some((secret) => typeof secret !== "string" || secret.length > 500)) {
      throw new Error("A registrar API credential is invalid or too long.");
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
    if (next.webhook.url) {
      try {
        const url = new URL(next.webhook.url);
        if (!["http:", "https:"].includes(url.protocol)) throw new Error();
      } catch {
        throw new Error("Enter a valid HTTP or HTTPS webhook URL.");
      }
    }
    if (next.webhook.enabled && !next.webhook.url) {
      throw new Error("Enter a webhook URL before enabling webhook notifications.");
    }
    return next;
  }

  async function refreshExchangeRate({ force = false } = {}) {
    const target = normalizeCurrencyCode(data.settings.secondaryCurrency);
    if (!target || target === data.settings.currency) return null;
    const key = `${data.settings.currency}:${target}`;
    const now = Date.now();
    if (!force && exchangeRateCache.key === key && exchangeRateCache.expiresAt > now) {
      return Number(data.settings.exchangeRate) || null;
    }
    if (!force && data.settings.exchangeRateSource === "manual") {
      return Number(data.settings.exchangeRate) || null;
    }
    if (!force && exchangeRateCache.promise && exchangeRateCache.key === key) {
      return exchangeRateCache.promise;
    }
    const promise = (async () => {
      const live = await exchangeRateFetcher(data.settings.currency, target);
      if (!live || !Number.isFinite(live.exchangeRate) || live.exchangeRate <= 0) return null;
      data.settings.exchangeRate = live.exchangeRate;
      data.settings.exchangeRateUpdatedAt = live.exchangeRateUpdatedAt || new Date().toISOString();
      data.settings.exchangeRateSource = live.exchangeRateSource || "live";
      exchangeRateCache = { key, expiresAt: Date.now() + FX_CACHE_MS, promise: null };
      await saveData();
      return live.exchangeRate;
    })();
    exchangeRateCache = { key, expiresAt: 0, promise };
    try {
      return await promise;
    } finally {
      if (exchangeRateCache.promise === promise) exchangeRateCache.promise = null;
    }
  }

  async function updateSettings(input) {
    const manualRate = input.exchangeRate !== "" && input.exchangeRate != null;
    data.settings = normalizeSettings(input);
    await saveData();
    if (!manualRate && normalizeCurrencyCode(data.settings.secondaryCurrency)) {
      await refreshExchangeRate({ force: true }).catch(() => null);
    }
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
        role: storedUser.role === "admin" || storedUser.role === "main_admin" ? "admin" : "user",
        enabled: storedUser.enabled !== false,
        groupRoles,
      };
    });
    const admins = users.filter((storedUser) => storedUser.role === "admin");
    const restoringUser = admins.find((storedUser) => storedUser.id === user.id);
    if (!admins.length || !restoringUser || !restoringUser.enabled) {
      throw new Error("Backup must contain the currently signed-in admin account.");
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
      await refreshExchangeRate().catch(() => null);
      const visibleDomains = data.domains.filter((domain) => canViewDomain(user, domain));
      const fx = secondaryCurrencyConfig(data.settings);
      return sendJson(response, 200, {
        user: publicUser(user),
        groups: visibleGroups(user),
        reminderDefaults: data.settings.reminders,
        currency: data.settings.currency,
        theme: ["amber", "ocean", "forest", "slate", "rose"].includes(data.settings.theme) ? data.settings.theme : "amber",
        secondaryCurrency: fx.secondaryCurrency,
        exchangeRate: fx.exchangeRate,
        exchangeRateUpdatedAt: fx.exchangeRateUpdatedAt,
        exchangeRateSource: fx.exchangeRateSource,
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
        "registrationExpiryMonitoringEnabled", "renewalStatus", "invoiceUrl",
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
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can create a full backup." });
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
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can restore a full backup." });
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
    if (request.method === "POST" && pathname === "/api/domains/sync-registrar-api") {
      const summary = await syncRegistrarApis(user);
      return sendJson(response, 200, summary);
    }
    const syncRegistrarApiMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)\/sync-registrar-api$/i);
    if (syncRegistrarApiMatch && request.method === "POST") {
      const domain = data.domains.find((item) => item.id === syncRegistrarApiMatch[1]);
      if (!domain || !canViewDomain(user, domain)) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, domain)) {
        return sendJson(response, 403, { error: "You can sync only domains you can manage." });
      }
      try {
        const result = await syncSingleRegistrarApi(domain, user);
        return sendJson(response, 200, { domain: publicDomain(domain, user), ...result });
      } catch (error) {
        domain.registrarApiCheckError = String(error.message || "Registrar API sync failed.").slice(0, 300);
        domain.registrarApiCheckedAt = new Date().toISOString();
        await saveData();
        return sendJson(response, 422, { error: error.message, domain: publicDomain(domain, user) });
      }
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
      if (Object.hasOwn(input, "renewalStatus")) {
        if (!["planned", "awaiting", "renewed", "missed"].includes(input.renewalStatus)) {
          return sendJson(response, 400, { error: "Choose a valid renewal status." });
        }
        changes.renewalStatus = input.renewalStatus;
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
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can manage users." });
      return sendJson(response, 200, data.users.map(publicUser));
    }
    if (request.method === "POST" && pathname === "/api/users") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can manage users." });
      const input = await readJson(request);
      const username = normalizeUsername(input.username);
      if (data.users.some((item) => item.username === username)) {
        return sendJson(response, 409, { error: "That username is already in use." });
      }
      if (input.role !== undefined && !["admin", "user"].includes(input.role)) {
        return sendJson(response, 400, { error: "Choose Admin or User for this account." });
      }
      const credentials = await createPasswordRecord(input.password);
      const newUser = {
        id: randomUUID(),
        username,
        role: input.role === "admin" ? "admin" : "user",
        enabled: true,
        groupRoles: isAdmin({ role: input.role }) ? {} : validateGroupRoles(input.groupRoles || {}),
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
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can manage users." });
      const target = data.users.find((item) => item.id === userMatch[1]);
      if (!target) return sendJson(response, 404, { error: "User not found." });
      const input = await readJson(request);
      if (typeof input.enabled !== "boolean") {
        return sendJson(response, 400, { error: "Choose whether this account is enabled." });
      }
      if (input.role !== undefined && !["admin", "user"].includes(input.role)) {
        return sendJson(response, 400, { error: "Choose Admin or User for this account." });
      }
      const nextRole = input.role === undefined ? target.role : input.role;
      const enabledAdmins = data.users.filter((item) => (item.role === "admin" || item.role === "main_admin") && item.enabled);
      const isLastEnabledAdmin = isAdmin(target) && target.enabled && enabledAdmins.length === 1;
      if (isLastEnabledAdmin && (nextRole !== "admin" || !input.enabled)) {
        return sendJson(response, 403, { error: "You cannot demote or disable the last admin account." });
      }
      if (target.id === user.id && isAdmin(user) && nextRole !== "admin") {
        return sendJson(response, 403, { error: "You cannot remove your own admin access." });
      }
      if (target.id === user.id && !input.enabled) {
        return sendJson(response, 403, { error: "You cannot disable your own account." });
      }
      target.role = nextRole;
      target.groupRoles = isAdmin({ role: nextRole }) ? {} : validateGroupRoles(input.groupRoles || {});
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
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can manage users." });
      const index = data.users.findIndex((item) => item.id === userMatch[1]);
      if (index < 0) return sendJson(response, 404, { error: "User not found." });
      if (data.users[index].id === user.id) {
        return sendJson(response, 403, { error: "You cannot remove your own account." });
      }
      if (isAdmin(data.users[index])) {
        const enabledAdmins = data.users.filter((item) => (item.role === "admin" || item.role === "main_admin") && item.enabled);
        if (enabledAdmins.length === 1) {
          return sendJson(response, 403, { error: "You cannot remove the last admin account." });
        }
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
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can manage groups." });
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
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can manage groups." });
      const group = data.groups.find((item) => item.id === groupMatch[1]);
      if (!group) return sendJson(response, 404, { error: "Group not found." });
      const input = await readJson(request);
      const name = normalizeGroupName(input.name);
      if (data.groups.some((item) => item.id !== group.id && item.name.toLowerCase() === name.toLowerCase())) {
        return sendJson(response, 409, { error: "That group name already exists." });
      }
      let domainIds = null;
      if (input.domainIds !== undefined) {
        if (!Array.isArray(input.domainIds) || input.domainIds.length > 1000 ||
            input.domainIds.some((id) => typeof id !== "string")) {
          return sendJson(response, 400, { error: "Choose domains to add to this group." });
        }
        domainIds = [...new Set(input.domainIds)];
        if (domainIds.some((id) => !data.domains.some((domain) => domain.id === id))) {
          return sendJson(response, 400, { error: "One of the selected domains was not found." });
        }
      }
      group.name = name;
      if (domainIds) {
        const selected = new Set(domainIds);
        data.domains.forEach((domain) => {
          const hasGroup = domain.groupIds.includes(group.id);
          if (selected.has(domain.id) && !hasGroup) domain.groupIds.push(group.id);
          if (!selected.has(domain.id) && hasGroup) {
            domain.groupIds = domain.groupIds.filter((id) => id !== group.id);
          }
        });
      }
      recordAudit(user, "updated group", null, [name]);
      await saveData();
      return sendJson(response, 200, group);
    }
    if (groupMatch && request.method === "DELETE") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can manage groups." });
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
    if (request.method === "POST" && pathname === "/api/auth/2fa/setup") {
      const secret = base32Encode(randomBytes(20));
      const label = encodeURIComponent(`Domain Ledger:${user.username}`);
      return sendJson(response, 200, {
        secret,
        otpauthUrl: `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent("Domain Ledger")}&digits=6&period=30`,
      });
    }
    if (request.method === "POST" && pathname === "/api/auth/2fa/enable") {
      const input = await readJson(request);
      if (typeof input.secret !== "string" || typeof input.code !== "string") {
        return sendJson(response, 400, { error: "Enter the setup secret and verification code." });
      }
      if (!verifyTotp(input.secret, input.code)) {
        return sendJson(response, 400, { error: "The verification code is invalid." });
      }
      user.totpSecret = input.secret;
      recordAudit(user, "enabled two-factor authentication");
      await saveData();
      return sendJson(response, 200, publicUser(user));
    }
    if (request.method === "POST" && pathname === "/api/auth/2fa/disable") {
      const input = await readJson(request);
      if (typeof input.password !== "string") {
        return sendJson(response, 400, { error: "Enter your current password." });
      }
      const salt = Buffer.from(user.passwordSalt, "base64");
      const expectedHash = Buffer.from(user.passwordHash, "base64");
      const candidate = await scryptAsync(input.password, salt, expectedHash.length);
      if (!timingSafeEqual(candidate, expectedHash)) {
        return sendJson(response, 401, { error: "Current password is incorrect." });
      }
      delete user.totpSecret;
      recordAudit(user, "disabled two-factor authentication");
      await saveData();
      return sendJson(response, 200, publicUser(user));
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
        registrarApiExpiryDate: null,
        registrarApiAutoRenew: null,
        registrarApiCheckedAt: null,
        registrarApiCheckError: "",
        registrarApiRenewalPrice: null,
        registrarApiPriceCurrency: "",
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
      const invoiceUrl = normalizeRenewalUrl(input.invoiceUrl);
      const receiptUrl = normalizeRenewalUrl(input.receiptUrl);
      const renewal = {
        id: randomUUID(),
        renewedOn,
        previousExpiryDate: domain.expiryDate,
        newExpiryDate,
        cost,
        note,
        invoiceUrl,
        receiptUrl,
        recordedBy: user.username,
        createdAt: new Date().toISOString(),
      };
      domain.renewalHistory.unshift(renewal);
      domain.renewalHistory = domain.renewalHistory.slice(0, 100);
      domain.expiryDate = newExpiryDate;
      domain.price = cost;
      domain.renewalStatus = "renewed";
      domain.reminderAcknowledgedAt = null;
      domain.reminderSnoozedUntil = null;
      recordAudit(user, "recorded renewal", domain, [newExpiryDate]);
      await saveData();
      return sendJson(response, 201, renewal);
    }
    const acknowledgeMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)\/acknowledge$/i);
    if (acknowledgeMatch && request.method === "POST") {
      const domain = data.domains.find((item) => item.id === acknowledgeMatch[1]);
      if (!domain || !canViewDomain(user, domain)) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, domain)) return sendJson(response, 403, { error: "You cannot update this domain." });
      domain.reminderAcknowledgedAt = new Date().toISOString();
      recordAudit(user, "acknowledged renewal reminder", domain);
      await saveData();
      return sendJson(response, 200, publicDomain(domain, user));
    }
    const snoozeMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)\/snooze$/i);
    if (snoozeMatch && request.method === "POST") {
      const domain = data.domains.find((item) => item.id === snoozeMatch[1]);
      if (!domain || !canViewDomain(user, domain)) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, domain)) return sendJson(response, 403, { error: "You cannot update this domain." });
      const input = await readJson(request);
      const days = Number(input.days);
      if (!Number.isInteger(days) || days < 1 || days > 90) {
        return sendJson(response, 400, { error: "Choose a snooze period from 1 to 90 days." });
      }
      const until = new Date(Date.now() + days * 86_400_000);
      domain.reminderSnoozedUntil = until.toISOString();
      recordAudit(user, "snoozed renewal reminder", domain, [`until ${until.toISOString().slice(0, 10)}`]);
      await saveData();
      return sendJson(response, 200, publicDomain(domain, user));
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
    const registrarApiMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)\/check-registrar-api$/i);
    if (registrarApiMatch && request.method === "POST") {
      const domain = data.domains.find((item) => item.id === registrarApiMatch[1]);
      if (!domain || !canViewDomain(user, domain)) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, domain)) {
        return sendJson(response, 403, { error: "You can check the registrar API only for domains you can manage." });
      }
      try {
        const result = await checkRegistrarApi(domain);
        return sendJson(response, 200, {
          domain: publicDomain(domain, user),
          expiryDate: result.expiryDate,
          autoRenew: result.autoRenew,
          renewalPrice: result.renewalPrice ?? null,
          priceCurrency: result.priceCurrency || "",
        });
      } catch (error) {
        domain.registrarApiCheckError = String(error.message || "Registrar API check failed.").slice(0, 300);
        domain.registrarApiCheckedAt = new Date().toISOString();
        await saveData();
        return sendJson(response, 422, { error: error.message, domain: publicDomain(domain, user) });
      }
    }
    const applyRegistrarApiMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)\/apply-registrar-api$/i);
    if (applyRegistrarApiMatch && request.method === "POST") {
      const domain = data.domains.find((item) => item.id === applyRegistrarApiMatch[1]);
      if (!domain || !canViewDomain(user, domain)) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, domain)) {
        return sendJson(response, 403, { error: "You can update only domains assigned to groups you manage." });
      }
      if (!domain.registrarApiExpiryDate) {
        return sendJson(response, 409, { error: "Run the registrar API check before applying its result." });
      }
      const lastCheckedAt = Date.parse(domain.registrarApiCheckedAt || "");
      if (domain.registrarApiCheckError || !Number.isFinite(lastCheckedAt) ||
          lastCheckedAt < Date.now() - REGISTRATION_EXPIRY_CHECK_INTERVAL_MS) {
        return sendJson(response, 409, { error: "The registrar API result is stale or failed. Run the API check again before applying it." });
      }
      const previousExpiry = domain.expiryDate;
      const previousAutoRenew = domain.autoRenew;
      const previousPrice = domain.price;
      domain.expiryDate = domain.registrarApiExpiryDate;
      if (domain.registrarApiAutoRenew !== null) domain.autoRenew = domain.registrarApiAutoRenew;
      if (domain.registrarApiRenewalPrice != null &&
          (!domain.registrarApiPriceCurrency || domain.registrarApiPriceCurrency === String(data.settings.currency || "").toUpperCase())) {
        domain.price = domain.registrarApiRenewalPrice;
      }
      const changed = [];
      if (previousExpiry !== domain.expiryDate) changed.push("expiryDate");
      if (previousAutoRenew !== domain.autoRenew) changed.push("autoRenew");
      if (previousPrice !== domain.price) changed.push("price");
      if (changed.length) {
        recordAudit(user, "applied registrar API result", domain, changed);
        await saveData();
      }
      return sendJson(response, 200, publicDomain(domain, user));
    }
    const registrarApiAutoRenewMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)\/registrar-api-autorenew$/i);
    if (registrarApiAutoRenewMatch && request.method === "POST") {
      const domain = data.domains.find((item) => item.id === registrarApiAutoRenewMatch[1]);
      if (!domain || !canViewDomain(user, domain)) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, domain)) {
        return sendJson(response, 403, { error: "You can change auto-renew only for domains you can manage." });
      }
      const input = await readJson(request);
      if (typeof input.enabled !== "boolean") {
        return sendJson(response, 400, { error: "Tell us whether to enable or disable auto-renew." });
      }
      try {
        const result = await setRegistrarApiAutoRenew(domain, input.enabled);
        recordAudit(user, input.enabled ? "enabled auto-renew via registrar API" : "disabled auto-renew via registrar API", domain, ["autoRenew"]);
        await saveData();
        return sendJson(response, 200, { domain: publicDomain(domain, user), autoRenew: result.autoRenew });
      } catch (error) {
        return sendJson(response, 422, { error: error.message, domain: publicDomain(domain, user) });
      }
    }
    const registrarApiRenewMatch = pathname.match(/^\/api\/domains\/([a-f0-9-]+)\/registrar-api-renew$/i);
    if (registrarApiRenewMatch && request.method === "POST") {
      const domain = data.domains.find((item) => item.id === registrarApiRenewMatch[1]);
      if (!domain || !canViewDomain(user, domain)) return sendJson(response, 404, { error: "Domain not found." });
      if (!canManageDomain(user, domain)) {
        return sendJson(response, 403, { error: "You can renew only domains you can manage." });
      }
      const input = await readJson(request);
      const years = input.years == null ? 1 : Number(input.years);
      if (!Number.isInteger(years) || years < 1 || years > 10) {
        return sendJson(response, 400, { error: "Choose a renewal period of 1 to 10 years." });
      }
      try {
        const result = await renewViaRegistrarApi(domain, years, user);
        return sendJson(response, 200, { domain: publicDomain(domain, user), ...result });
      } catch (error) {
        return sendJson(response, 422, { error: error.message, domain: publicDomain(domain, user) });
      }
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
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can manage notification settings." });
      const settings = await updateSettings(await readJson(request));
      recordAudit(user, "updated notification settings");
      await saveData();
      return sendJson(response, 200, settings);
    }
    if (request.method === "POST" && pathname === "/api/exchange-rate/refresh") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can refresh the exchange rate." });
      const rate = await refreshExchangeRate({ force: true }).catch(() => null);
      const fx = secondaryCurrencyConfig(data.settings);
      if (!fx.secondaryCurrency) {
        return sendJson(response, 400, { error: "Set a second currency before refreshing the exchange rate." });
      }
      if (!rate) {
        return sendJson(response, 502, { error: "Could not fetch the latest exchange rate. Check the server internet connection and try again." });
      }
      recordAudit(user, "refreshed exchange rate");
      await saveData();
      return sendJson(response, 200, {
        currency: data.settings.currency,
        secondaryCurrency: fx.secondaryCurrency,
        exchangeRate: fx.exchangeRate,
        exchangeRateUpdatedAt: fx.exchangeRateUpdatedAt,
        exchangeRateSource: fx.exchangeRateSource,
        settings: safeSettings(data.settings),
      });
    }
    if (request.method === "POST" && pathname === "/api/test-notification") {
      if (!isAdmin(user)) return sendJson(response, 403, { error: "Only an admin can test notifications." });
      const input = await readJson(request);
      const channel = input.channel;
      if (!["email", "telegram", "webhook"].includes(channel)) {
        return sendJson(response, 400, { error: "Choose email, Telegram, or webhook." });
      }
      const sample = {
        id: "test",
        name: "example.com",
        expiryDate: new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10),
        price: 18.99,
      };
      try {
        const sent = channel === "email"
          ? await sendEmail(sample, 30)
          : channel === "telegram"
            ? await sendTelegram(sample, 30)
            : await sendWebhook(sample, 30);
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
      await refreshExchangeRate().catch(() => null);
      await checkNotifications();
      checkSslCertificates().catch((error) => console.error("SSL check failed:", error));
      checkRegistrationExpiries().catch((error) => console.error("Registration expiry checks failed:", error));
      const timer = setInterval(() => {
        refreshExchangeRate().catch(() => null);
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

module.exports = { createApplication, daysUntilExpiry, formatPriceWithSecondary, isPublicIpAddress, normalizeDomain, parseExpiry, parseLiveExchangeRate, registrarApiProviderFor, registrarRenewalUrl, roundExchangeRate, secondaryCurrencyConfig };
