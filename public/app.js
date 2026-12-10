const REMINDER_DAYS = [30, 15, 10, 5, 3, 1, 0];
const COMMON_REGISTRARS = [
  "Cloudflare Registrar", "Namecheap", "GoDaddy", "Porkbun", "Squarespace Domains",
  "Google Domains", "Amazon Route 53", "Name.com", "Dynadot", "Hover",
  "Network Solutions", "Register.com", "Tucows", "Gandi", "OVHcloud",
  "IONOS", "Hostinger", "Bluehost", "SiteGround", "DreamHost",
  "Exabytes Malaysia", "WebNIC", "MYNIC", "Shinjiru", "ServerFreak",
  "IPServerOne", "TrueHost", "HostPapa", "A2 Hosting", "NameSilo",
  "Spaceship", "Sav.com", "Epik", "EuroDNS", "InternetBS",
];

const REGISTRAR_RENEWAL_URLS = {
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
};

function registrarRenewalUrl(registrar) {
  return REGISTRAR_RENEWAL_URLS[String(registrar || "").trim().toLowerCase()] || "";
}

const KNOWN_RENEWAL_URLS = new Set(Object.values(REGISTRAR_RENEWAL_URLS));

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
  if (!storedUrl) return mapped;
  if (mapped && (KNOWN_RENEWAL_URLS.has(storedUrl) || LEGACY_RENEWAL_URLS.has(storedUrl))) return mapped;
  return storedUrl;
}

function populateRegistrarOptions() {
  const list = $("#registrar-options");
  if (!list) return;
  const existing = [...new Set(state.domains.map((domain) => domain.registrar).filter(Boolean))];
  const names = [...new Set([...COMMON_REGISTRARS, ...existing])].sort((a, b) => a.localeCompare(b));
  list.innerHTML = names.map((name) => `<option value="${escapeHtml(name)}"></option>`).join("");
}

function maybeFillRenewalUrlFromRegistrar() {
  const form = $("#domain-form");
  if (!form) return;
  const urlInput = form.elements.renewalUrl;
  if (urlInput.value.trim()) return;
  const url = registrarRenewalUrl(form.elements.registrar.value);
  if (url) urlInput.value = url;
}
const state = {
  domains: [], settings: null, history: [], groups: [], users: [], user: null, currency: "USD",
  secondaryCurrency: "", exchangeRate: null, exchangeRateUpdatedAt: null, exchangeRateSource: null, theme: "amber",
  query: "", sortBy: "expiryDate", sortDirection: 1, selectedIds: new Set(),
  groupFilter: "", expiryFilter: "all", autoRenewFilter: "all", sslFilter: "all",
  reminderDefaults: [...REMINDER_DAYS],
};
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const dateFormatter = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
let toastTimer;

function currencyFormatter(currency = state.currency) {
  try {
    return new Intl.NumberFormat(undefined, { style: "currency", currency });
  } catch {
    return new Intl.NumberFormat(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }
}

function hasSecondaryCurrency() {
  return Boolean(state.secondaryCurrency && Number.isFinite(Number(state.exchangeRate)) && Number(state.exchangeRate) > 0);
}

function formatPrice(amount, currencyOverride) {
  if (currencyOverride) return currencyFormatter(currencyOverride).format(amount);
  const primary = currencyFormatter().format(amount);
  if (!hasSecondaryCurrency()) return primary;
  return `${primary} (≈ ${currencyFormatter(state.secondaryCurrency).format(amount * Number(state.exchangeRate))})`;
}

function secondaryPriceText(amount) {
  if (!hasSecondaryCurrency()) return "";
  return `≈ ${currencyFormatter(state.secondaryCurrency).format(amount * Number(state.exchangeRate))}`;
}

function exchangeRateStatusText(settings = state.settings) {
  const secondary = settings?.secondaryCurrency || state.secondaryCurrency;
  const rate = settings?.exchangeRate ?? state.exchangeRate;
  const updatedAt = settings?.exchangeRateUpdatedAt || state.exchangeRateUpdatedAt;
  const source = settings?.exchangeRateSource || state.exchangeRateSource;
  if (!secondary) return "Set a second currency (e.g. MYR) and the latest rate will be fetched automatically from the internet.";
  if (!rate) return `Latest ${settings?.currency || state.currency} → ${secondary} rate will be fetched from the internet when you save or refresh.`;
  const when = updatedAt ? ` · updated ${new Date(updatedAt).toLocaleString()}` : "";
  const from = source ? ` · source: ${source}` : "";
  return `Latest rate: 1 ${settings?.currency || state.currency} = ${Number(rate).toFixed(6).replace(/0+$/, "").replace(/\.$/, "")} ${secondary}${when}${from}. Refreshed automatically hourly; use Refresh for the newest rate now.`;
}

function updateExchangeRateStatus() {
  const el = $("#exchange-rate-status");
  if (el) el.textContent = exchangeRateStatusText();
}

const THEMES = ["amber", "ocean", "forest", "slate", "rose"];
const THEME_STORAGE_KEY = "domain-ledger-theme";

function normalizeTheme(value) {
  return THEMES.includes(value) ? value : "amber";
}

function applyTheme(theme, { save = true } = {}) {
  const normalized = normalizeTheme(theme);
  state.theme = normalized;
  document.documentElement.dataset.theme = normalized;
  if (save) {
    try { localStorage.setItem(THEME_STORAGE_KEY, normalized); } catch { /* private mode */ }
  }
  const select = $("#theme-select");
  if (select) select.value = normalized;
  $$(".theme-swatch").forEach((button) => {
    button.classList.toggle("active", button.dataset.themeValue === normalized);
    button.setAttribute("aria-pressed", String(button.dataset.themeValue === normalized));
  });
}

function savedTheme() {
  try {
    return normalizeTheme(localStorage.getItem(THEME_STORAGE_KEY) || "amber");
  } catch {
    return "amber";
  }
}

function daysUntil(dateString) {
  const [year, month, day] = dateString.split("-").map(Number);
  const expiry = Date.UTC(year, month - 1, day);
  const today = new Date();
  const startOfToday = Date.UTC(today.getFullYear(), today.getMonth(), today.getDate());
  return Math.round((expiry - startOfToday) / 86_400_000);
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[character]);
}

function relativeTime(days) {
  if (days < 0) return `${Math.abs(days)} day${Math.abs(days) === 1 ? "" : "s"} overdue`;
  if (days === 0) return "Expires today";
  if (days === 1) return "1 day left";
  return `${days} days left`;
}

function render() {
  const filtered = state.domains.filter((domain) => {
    if (!domain.name.includes(state.query.toLowerCase())) return false;
    if (state.groupFilter && !domain.groupIds.includes(state.groupFilter)) return false;
    const days = daysUntil(domain.expiryDate);
    if (state.expiryFilter === "soon" && !(days >= 0 && days <= 30)) return false;
    if (state.expiryFilter === "overdue" && days >= 0) return false;
    if (state.autoRenewFilter === "on" && domain.autoRenew !== true) return false;
    if (state.autoRenewFilter === "off" && domain.autoRenew !== false) return false;
    if (state.autoRenewFilter === "unknown" && domain.autoRenew !== null) return false;
    if (state.sslFilter === "enabled" && !domain.sslMonitoringEnabled) return false;
    if (state.sslFilter === "disabled" && domain.sslMonitoringEnabled) return false;
    if (state.sslFilter === "soon" && (!domain.sslMonitoringEnabled || !domain.sslExpiryDate ||
        daysUntil(domain.sslExpiryDate) < 0 || daysUntil(domain.sslExpiryDate) > 30)) return false;
    return true;
  }).sort((first, second) => {
    const a = first[state.sortBy];
    const b = second[state.sortBy];
    const comparison = state.sortBy === "price"
      ? Number(a) - Number(b)
      : String(a || "\uffff").localeCompare(String(b || "\uffff"), undefined, { sensitivity: "base" });
    return comparison * state.sortDirection;
  });
  const expiring = state.domains.filter((domain) => {
    const days = daysUntil(domain.expiryDate);
    return days >= 0 && days <= 30;
  }).length;
  const budget = state.domains.reduce((total, domain) => total + Number(domain.price), 0);

  $("#total-domains").textContent = state.domains.length;
  $("#expiring-domains").textContent = expiring;
  $("#renewal-budget").textContent = formatPrice(budget);
  const upcoming = state.domains
    .filter((domain) => {
      const days = daysUntil(domain.expiryDate);
      return days >= -31 && days <= 90;
    })
    .sort((a, b) => a.expiryDate.localeCompare(b.expiryDate));
  $("#calendar-count").textContent = `${upcoming.length} renewal${upcoming.length === 1 ? "" : "s"}`;
  $("#renewal-calendar").innerHTML = upcoming.length
    ? upcoming.slice(0, 8).map((domain) => {
      const days = daysUntil(domain.expiryDate);
      const status = domain.renewalStatus || "planned";
      return `<div class="renewal-calendar-row">
        <span class="renewal-date"><strong>${escapeHtml(dateFormatter.format(new Date(`${domain.expiryDate}T00:00:00Z`)).replace(/,.*$/, ""))}</strong><small>${escapeHtml(relativeTime(days))}</small></span>
        <span class="renewal-domain"><strong>${escapeHtml(domain.name)}</strong><small>${escapeHtml(status)}</small></span>
        <span class="renewal-amount">${formatPrice(domain.price)}</span>
      </div>`;
    }).join("")
    : `<div class="planning-empty">No renewals in the next 90 days.</div>`;
  const forecast = new Map();
  const today = new Date();
  for (let offset = 0; offset < 12; offset += 1) {
    const date = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth() + offset, 1));
    const key = date.toISOString().slice(0, 7);
    forecast.set(key, { date, amount: 0, count: 0 });
  }
  state.domains.forEach((domain) => {
    const key = domain.expiryDate.slice(0, 7);
    if (forecast.has(key)) {
      const month = forecast.get(key);
      month.amount += Number(domain.price);
      month.count += 1;
    }
  });
  $("#renewal-forecast").innerHTML = [...forecast.values()].map((month) => `
    <div class="forecast-row">
      <span><strong>${month.date.toLocaleDateString(undefined, { month: "short", year: "numeric", timeZone: "UTC" })}</strong><small>${month.count} renewal${month.count === 1 ? "" : "s"}</small></span>
      <strong>${formatPrice(month.amount)}</strong>
    </div>
  `).join("");
  $("#nav-count").textContent = state.domains.length;
  $("#section-count").textContent = state.domains.length;
  $("#table-summary").textContent = `Showing ${filtered.length} of ${state.domains.length} domain${state.domains.length === 1 ? "" : "s"}`;
  const canManageDomains = Boolean(state.user?.canManageDomains);
  const visibleManageable = filtered.filter((domain) => domain.canManage);
  const selectedVisible = visibleManageable.filter((domain) => state.selectedIds.has(domain.id));
  $("#select-all-domains").closest("th").classList.toggle("hidden", !canManageDomains);
  $("#select-all-domains").checked = visibleManageable.length > 0 && selectedVisible.length === visibleManageable.length;
  $("#select-all-domains").indeterminate = selectedVisible.length > 0 && selectedVisible.length < visibleManageable.length;
  state.selectedIds = new Set([...state.selectedIds].filter((id) =>
    state.domains.some((domain) => domain.id === id && domain.canManage),
  ));
  $("#bulk-toolbar").classList.toggle("hidden", state.selectedIds.size === 0);
  $("#selected-domain-count").textContent = String(state.selectedIds.size);
  $("#bulk-auto-renew").value = "unchanged";
  $("#bulk-registrar").value = "";
  $("#bulk-renewal-status").value = "unchanged";
  const groupFilter = $("#group-filter");
  const currentGroupFilter = state.groupFilter;
  groupFilter.innerHTML = '<option value="">All groups</option>' + state.groups.map((group) =>
    `<option value="${escapeHtml(group.id)}">${escapeHtml(group.name)}</option>`,
  ).join("");
  groupFilter.value = state.groups.some((group) => group.id === currentGroupFilter) ? currentGroupFilter : "";
  state.groupFilter = groupFilter.value;
  $("#expiry-filter").value = state.expiryFilter;
  $("#auto-renew-filter").value = state.autoRenewFilter;
  $("#ssl-filter").value = state.sslFilter;
  $("#sort-by").value = state.sortBy;
  $("#sort-direction").textContent = state.sortDirection === 1 ? "↑" : "↓";
  $("#import-domains-button").classList.toggle("hidden", !canManageDomains);
  $("#backup-button").classList.toggle("hidden", !state.user?.canManageUsers);
  $("#add-domain-button").classList.toggle("hidden", !canManageDomains);
  $("#register-add-domain-button").classList.toggle("hidden", !canManageDomains);
  $("#sync-registrar-api-button").classList.toggle("hidden", !canManageDomains);
  $("#empty-add-button").classList.toggle("hidden", !canManageDomains);
  $("#empty-state h3").textContent = canManageDomains ? "No domains yet" : "No domains assigned yet";
  $("#empty-state p").textContent = canManageDomains
    ? "Add your first domain to start tracking its expiry, cost and certificate."
    : "Ask an admin to assign your account to a group with domain access.";
  $("#settings-button").classList.toggle("hidden", !state.user?.canManageUsers);
  $("#sidebar-settings").classList.toggle("hidden", !state.user?.canManageUsers);
  $("#footer-settings").classList.toggle("hidden", !state.user?.canManageUsers);
  const roleLabel = state.user?.role === "admin" ? "Admin" : canManageDomains ? "Group manager" : "Member";
  const initial = (state.user?.username || "D")[0].toUpperCase();
  $("#sidebar-username").textContent = state.user?.username || "Account";
  $("#sidebar-avatar").textContent = initial;
  $("#account-avatar").textContent = initial;
  $("#account-button").textContent = initial;
  $("#account-username").textContent = state.user?.username || "";
  $("#account-role").textContent = roleLabel;
  $("#admin-tools").classList.toggle("hidden", !state.user?.canManageUsers);
  updateTwoFactorUI();
  $("#price-currency").textContent = new Intl.NumberFormat(undefined, {
    style: "currency", currency: state.currency, maximumFractionDigits: 0,
  }).formatToParts(0).find((part) => part.type === "currency")?.value || state.currency;

  $("#domain-list").innerHTML = filtered.map((domain) => {
    const days = daysUntil(domain.expiryDate);
    const tone = days < 0 || days <= 3 ? "urgent" : days <= 15 ? "soon" : "safe";
    const details = [
      domain.notes,
      domain.groupNames?.length ? `Groups: ${domain.groupNames.join(", ")}` : "",
      domain.responsible ? `Contact: ${domain.responsible}` : "",
    ].filter(Boolean);
    const note = details.length ? `<small>${escapeHtml(details.join(" · "))}</small>` : "";
    const renewalHref = resolveRenewalUrl(domain.renewalUrl, domain.registrar);
    const registrar = renewalHref
      ? `<a class="registrar-link" href="${escapeHtml(renewalHref)}" target="_blank" rel="noopener noreferrer" title="Open renewal page at ${escapeHtml(domain.registrar || "registrar")}">${escapeHtml(domain.registrar || "Renew")} ↗</a>`
      : escapeHtml(domain.registrar || "—");
    const autoRenew = domain.autoRenew === true ? ["On", "on"] : domain.autoRenew === false ? ["Off", "off"] : ["Unknown", "unknown"];
    const sslDays = domain.sslExpiryDate ? daysUntil(domain.sslExpiryDate) : null;
    const sslLabel = !domain.sslMonitoringEnabled
      ? "Off"
      : domain.sslExpiryDate
        ? `${dateFormatter.format(new Date(`${domain.sslExpiryDate}T00:00:00Z`))} · ${relativeTime(sslDays)}`
        : domain.sslLastError ? "Check failed" : "Checking";
    const sslTone = domain.sslLastError ? "error" : sslDays !== null && sslDays < 0 ? "urgent" : sslDays !== null && sslDays <= 30 ? "soon" : "";
    const sslStatus = `<span class="ssl-status ${sslTone}">${escapeHtml(sslLabel)}${domain.sslLastError ? `<small>${escapeHtml(domain.sslLastError)}</small>` : domain.sslLastCheckedAt ? `<small>Checked ${escapeHtml(dateFormatter.format(new Date(domain.sslLastCheckedAt)))}</small>` : ""}</span>`;
    const detectedExpiry = domain.registrationExpiryDate;
    const registrationExpiryCheckedAt = Date.parse(domain.registrationExpiryCheckedAt || "");
    const registrationExpiryIsFresh = Number.isFinite(registrationExpiryCheckedAt) &&
      Date.now() - registrationExpiryCheckedAt <= 24 * 60 * 60 * 1000;
    const expiryDiffers = detectedExpiry && detectedExpiry !== domain.expiryDate &&
      !domain.registrationExpiryCheckError && registrationExpiryIsFresh;
    const registrationProtocol = domain.registrationExpiryProtocol?.toUpperCase() || "Registry";
    const registrationExpiryStatus = domain.registrationExpiryCheckError
      ? `Registration check failed: ${domain.registrationExpiryCheckError}`
      : detectedExpiry
        ? `${registrationProtocol} expiry: ${detectedExpiry}${domain.registrationExpirySource ? ` · ${domain.registrationExpirySource}` : ""}${registrationExpiryCheckedAt ? ` · checked ${dateFormatter.format(new Date(registrationExpiryCheckedAt))}` : ""}${registrationExpiryIsFresh ? "" : " · check again to refresh"}`
        : !domain.registrationExpiryMonitoringEnabled
          ? domain.registrationExpiryCheckedAt ? "Manual registration check" : ""
          : "Registration check pending";
    const registrationExpiryNote = registrationExpiryStatus
      ? `<small class="registration-expiry-status ${domain.registrationExpiryCheckError ? "error" : expiryDiffers ? "warning" : ""}">${escapeHtml(registrationExpiryStatus)}</small>`
      : "";
    const applyDetectedExpiry = expiryDiffers && domain.canManage
      ? `<button class="row-action apply-expiry-action" type="button" data-apply-registration-expiry="${escapeHtml(domain.id)}">Apply detected date</button>`
      : "";
    const registrarApiCheckedAt = Date.parse(domain.registrarApiCheckedAt || "");
    const registrarApiIsFresh = Number.isFinite(registrarApiCheckedAt) &&
      Date.now() - registrarApiCheckedAt <= 24 * 60 * 60 * 1000;
    const registrarApiPriceDiffers = domain.registrarApiRenewalPrice != null &&
      Math.abs(Number(domain.registrarApiRenewalPrice) - Number(domain.price)) > 0.004;
    const registrarApiDiffers = domain.registrarApiExpiryDate &&
      (domain.registrarApiExpiryDate !== domain.expiryDate ||
        (domain.registrarApiAutoRenew !== null && domain.registrarApiAutoRenew !== domain.autoRenew) ||
        registrarApiPriceDiffers) &&
      !domain.registrarApiCheckError && registrarApiIsFresh;
    const registrarApiPriceText = domain.registrarApiRenewalPrice != null
      ? ` · renewal ${formatPrice(domain.registrarApiRenewalPrice, domain.registrarApiPriceCurrency || undefined)}`
      : "";
    const registrarApiStatus = domain.registrarApiCheckError
      ? `Registrar API check failed: ${domain.registrarApiCheckError}`
      : domain.registrarApiExpiryDate
        ? `Registrar API: ${domain.registrarApiExpiryDate}${domain.registrarApiAutoRenew !== null ? ` · auto-renew ${domain.registrarApiAutoRenew ? "on" : "off"}` : ""}${registrarApiPriceText}${domain.registrarApiCheckedAt ? ` · checked ${dateFormatter.format(new Date(domain.registrarApiCheckedAt))}` : ""}${registrarApiIsFresh ? "" : " · check again to refresh"}`
        : "";
    const registrarApiNote = registrarApiStatus
      ? `<small class="registration-expiry-status ${domain.registrarApiCheckError ? "error" : registrarApiDiffers ? "warning" : ""}">${escapeHtml(registrarApiStatus)}</small>`
      : "";
    const applyRegistrarApi = registrarApiDiffers && domain.canManage
      ? `<button class="row-action apply-expiry-action" type="button" data-apply-registrar-api="${escapeHtml(domain.id)}">Apply API result</button>`
      : "";
    const expiryCell = `<span class="expiry-date">${dateFormatter.format(new Date(`${domain.expiryDate}T00:00:00Z`))}</span>${registrationExpiryNote}${registrarApiNote}${applyDetectedExpiry}${applyRegistrarApi}`;
    const status = String(domain.renewalStatus || "planned");
    const statusLabel = status === "awaiting" ? "Awaiting approval" : status[0].toUpperCase() + status.slice(1);
    const snoozeLabel = domain.reminderSnoozedUntil && Date.parse(domain.reminderSnoozedUntil) > Date.now()
      ? ` · snoozed until ${dateFormatter.format(new Date(domain.reminderSnoozedUntil))}`
      : "";
    const workflowNote = `<small class="workflow-status status-${escapeHtml(status)}">${escapeHtml(statusLabel)}${escapeHtml(snoozeLabel)}</small>`;
    const noteWithWorkflow = `${note}${workflowNote}`;
    const autoRenewToggle = domain.autoRenew === true
      ? `<button class="row-action" type="button" data-registrar-api-autorenew="${escapeHtml(domain.id)}" data-enabled="false" title="Disable auto-renew at the registrar via API">Auto-renew off</button>`
      : `<button class="row-action" type="button" data-registrar-api-autorenew="${escapeHtml(domain.id)}" data-enabled="true" title="Enable auto-renew at the registrar via API">Auto-renew on</button>`;
    const actions = `<div class="row-actions">${domain.canManage ? `<button class="row-action" type="button" data-acknowledge="${escapeHtml(domain.id)}">Acknowledge</button><button class="row-action" type="button" data-snooze="${escapeHtml(domain.id)}">Snooze</button><button class="row-action" type="button" data-check-registration-expiry="${escapeHtml(domain.id)}">Check expiry</button><button class="row-action" type="button" data-check-registrar-api="${escapeHtml(domain.id)}">Check via API</button><button class="row-action" type="button" data-sync-registrar-api="${escapeHtml(domain.id)}" title="Fetch expiry, auto-renew, and renewal price from the registrar API and update this domain">Sync</button>${autoRenewToggle}<button class="row-action" type="button" data-registrar-api-renew="${escapeHtml(domain.id)}" title="Renew this domain at the registrar via API">Renew via API</button><button class="row-action" type="button" data-edit="${escapeHtml(domain.id)}">Edit</button><button class="row-action" type="button" data-renew="${escapeHtml(domain.id)}">Renew</button><button class="row-action delete" type="button" data-delete="${escapeHtml(domain.id)}" aria-label="Remove ${escapeHtml(domain.name)}">Remove</button>` : ""}<button class="row-action" type="button" data-history="${escapeHtml(domain.id)}">History</button></div>`;
    return `<tr>
      <td class="select-column" data-label="">${domain.canManage ? `<input class="domain-select" type="checkbox" data-select-domain="${escapeHtml(domain.id)}" aria-label="Select ${escapeHtml(domain.name)}" ${state.selectedIds.has(domain.id) ? "checked" : ""}>` : ""}</td>
      <td data-label="Domain"><div class="domain-cell"><span class="domain-favicon">${escapeHtml(domain.name[0].toUpperCase())}</span><span class="domain-name"><strong>${escapeHtml(domain.name)}</strong>${noteWithWorkflow}</span></div></td>
      <td data-label="Registrar">${registrar}</td>
      <td data-label="Expiry date">${expiryCell}</td>
      <td data-label="Days left"><span class="time-badge ${tone}">${days < 0 ? "!" : "◷"} ${escapeHtml(relativeTime(days))}</span></td>
      <td data-label="Renewal cost"><span class="renewal-price">${formatPrice(domain.price)}</span></td>
      <td data-label="Auto-renew"><span class="auto-renew-status ${autoRenew[1]}">${autoRenew[0]}</span></td>
      <td data-label="SSL certificate">${sslStatus}</td>
      <td data-label="Actions">${actions}</td>
    </tr>`;
  }).join("");
  $("#empty-state").classList.toggle("hidden", state.domains.length > 0);
  $("#no-results").classList.toggle("hidden", state.domains.length === 0 || filtered.length > 0);
  $("#domain-list").classList.toggle("hidden", state.domains.length === 0 || filtered.length === 0);
  const recentActivity = state.history.slice(0, 5);
  $("#activity-section").classList.toggle("hidden", recentActivity.length === 0);
  $("#activity-list").innerHTML = recentActivity.map((entry) => `
    <div class="activity-row">
      <span class="activity-status ${entry.status === "sent" ? "sent" : "failed"}">${entry.status === "sent" ? "✓" : "!"}</span>
      <span class="activity-copy"><strong>${escapeHtml(entry.domain)} <span>${escapeHtml(entry.channel)}</span></strong><small>${escapeHtml(entry.message)}</small></span>
      <time>${escapeHtml(new Date(entry.at).toLocaleString())}</time>
    </div>
  `).join("");
}

function updateActiveSection() {
  const section = window.location.hash === "#domains" ? "domains" : "overview";
  $$(".nav-link").forEach((link) => {
    const active = link.hash === `#${section}`;
    link.classList.toggle("active", active);
    if (active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  $("#breadcrumb-current").textContent = section === "domains" ? "Domains" : "Expiry overview";
}

async function api(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: { ...(options.body ? { "content-type": "application/json" } : {}), ...options.headers },
  });
  const body = await response.json().catch(() => ({}));
  if (response.status === 401 && !url.startsWith("/api/auth/")) showLogin();
  if (!response.ok) throw new Error(body.error || `Request failed (${response.status}).`);
  return body;
}

async function downloadFile(url, fallbackName) {
  const response = await fetch(url);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.error || `Download failed (${response.status}).`);
  }
  const blob = await response.blob();
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = fallbackName;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

function csvField(value) {
  const text = value == null ? "" : String(value);
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

function createDomainsCsv(domains) {
  const columns = [
    "name", "expiryDate", "price", "notes", "registrar", "renewalUrl", "autoRenew",
    "responsible", "groupIds", "reminderDays", "notificationChannels", "sslMonitoringEnabled",
    "registrationExpiryMonitoringEnabled",
  ];
  const rows = domains.map((domain) => columns.map((column) => {
    if (column === "autoRenew") return csvField(domain.autoRenew == null ? "" : String(domain.autoRenew));
    if (column === "groupIds") {
      const allowedGroupIds = domain.groupIds.filter((groupId) =>
        state.user?.role === "admin" || state.groups.some((group) => group.id === groupId && group.role === "manager"),
      );
      return csvField(allowedGroupIds.join("|"));
    }
    if (column === "reminderDays") return csvField(domain.reminderDays?.join("|") || "");
    if (column === "notificationChannels") return csvField(domain.notificationChannels?.join("|") || "");
    if (column === "sslMonitoringEnabled") return csvField(String(domain.sslMonitoringEnabled));
    if (column === "registrationExpiryMonitoringEnabled") return csvField(String(domain.registrationExpiryMonitoringEnabled));
    return csvField(domain[column]);
  }).join(","));
  return [columns.join(","), ...rows].join("\r\n");
}

function downloadText(text, filename, contentType) {
  const blob = new Blob([text], { type: contentType });
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

function showToast(message) {
  const toast = $("#toast");
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), 2800);
}

function setFormError(id, message) {
  const element = $(id);
  element.textContent = message;
  element.classList.toggle("hidden", !message);
}

function manageableGroups() {
  return state.user?.role === "admin"
    ? state.groups
    : state.groups.filter((group) => group.role === "manager");
}

function populateDomainGroups(domain = null) {
  const fieldset = $("#domain-group-fieldset");
  const groups = manageableGroups();
  fieldset.classList.toggle("hidden", !state.user?.canManageDomains || groups.length === 0);
  $("#domain-group-options").innerHTML = groups.map((group) => `
    <label class="group-role-option"><input type="checkbox" name="domainGroupId" value="${escapeHtml(group.id)}" ${domain?.groupIds.includes(group.id) ? "checked" : ""}><span>${escapeHtml(group.name)}</span></label>
  `).join("");
}

function openDomainDialog(domain = null) {
  const form = $("#domain-form");
  form.reset();
  setFormError("#domain-error", "");
  form.elements.id.value = domain?.id || "";
  form.elements.name.value = domain?.name || "";
  form.elements.expiryDate.value = domain?.expiryDate || "";
  form.elements.price.value = domain?.price ?? "";
  form.elements.notes.value = domain?.notes || "";
  form.elements.registrar.value = domain?.registrar || "";
  form.elements.renewalUrl.value = domain?.renewalUrl || "";
  form.elements.responsible.value = domain?.responsible || "";
  form.elements.renewalStatus.value = domain?.renewalStatus || "planned";
  form.elements.invoiceUrl.value = domain?.invoiceUrl || "";
  form.elements.autoRenew.value = domain?.autoRenew == null ? "" : String(domain.autoRenew);
  form.elements.sslMonitoringEnabled.checked = Boolean(domain?.sslMonitoringEnabled);
  form.elements.registrationExpiryMonitoringEnabled.checked = Boolean(domain?.registrationExpiryMonitoringEnabled);
  form.elements.useGlobalReminders.checked = !domain || (domain.reminderDays == null && domain.notificationChannels == null);
  const reminderDays = domain?.effectiveReminderDays || domain?.reminderDays || state.reminderDefaults;
  const notificationChannels = domain?.effectiveNotificationChannels || domain?.notificationChannels || ["email", "telegram"];
  $("#domain-reminder-days").innerHTML = REMINDER_DAYS.map((days) => `
    <label class="reminder-option"><input name="domainReminderDays" type="checkbox" value="${days}" ${reminderDays.includes(days) ? "checked" : ""}><span>${days === 0 ? "Expiry day" : `${days} days`}</span></label>
  `).join("");
  $("#domain-reminder-channels").innerHTML = ["email", "telegram"].map((channel) => `
    <label class="reminder-option"><input name="domainNotificationChannels" type="checkbox" value="${channel}" ${notificationChannels.includes(channel) ? "checked" : ""}><span>${channel === "email" ? "Email" : "Telegram"}</span></label>
  `).join("");
  $("#domain-reminder-overrides").classList.toggle("hidden", form.elements.useGlobalReminders.checked);
  const registrationCheckAt = Date.parse(domain?.registrationExpiryCheckedAt || "");
  const registrationCheckIsFresh = Number.isFinite(registrationCheckAt) &&
    Date.now() - registrationCheckAt <= 24 * 60 * 60 * 1000;
  $("#ssl-domain-status").textContent = domain?.sslLastError
    ? `Last check failed: ${domain.sslLastError}`
    : domain?.sslExpiryDate
      ? `Certificate expiry: ${domain.sslExpiryDate}${domain.sslLastCheckedAt ? ` · checked ${dateFormatter.format(new Date(domain.sslLastCheckedAt))}` : ""}`
      : domain?.sslMonitoringEnabled ? "Monitoring is enabled. The first check is pending." : "Monitoring is off for this domain. Checks only use public HTTPS addresses.";
  $("#registration-expiry-status").textContent = domain?.registrationExpiryCheckError
    ? `Last registration check failed: ${domain.registrationExpiryCheckError}`
    : domain?.registrationExpiryDate
      ? `${(domain.registrationExpiryProtocol || "registry").toUpperCase()} reports ${domain.registrationExpiryDate} from ${domain.registrationExpirySource || "the registry"}${domain.registrationExpiryCheckedAt ? ` · checked ${new Date(domain.registrationExpiryCheckedAt).toLocaleString()}` : ""}${!registrationCheckIsFresh ? " · stale; run Check expiry again." : domain.registrationExpiryDate !== domain.expiryDate ? " · differs from the saved expiry; choose Apply in the domain row to update it." : ""}`
      : domain?.registrationExpiryMonitoringEnabled
        ? "Daily registration checks are enabled. The first check is pending."
        : "Automatic registration checks are off. You can still run a one-time check from the domain list.";
  populateDomainGroups(domain);
  $("#domain-dialog-title").textContent = domain ? "Update domain" : "Add a domain";
  $("#domain-save-button").textContent = domain ? "Save changes" : "Save domain";
  $("#domain-dialog").showModal();
  form.elements.name.focus();
}

function populateSettings() {
  const form = $("#settings-form");
  const settings = state.settings;
  if (!settings) return;
  form.elements.currency.value = settings.currency;
  if (form.elements.theme) form.elements.theme.value = normalizeTheme(settings.theme || state.theme);
  form.elements.secondaryCurrency.value = settings.secondaryCurrency || "";
  form.elements.exchangeRate.value = settings.exchangeRate ?? "";
  updateExchangeRateStatus();
  form.elements["email.enabled"].checked = settings.email.enabled;
  form.elements["email.host"].value = settings.email.host;
  form.elements["email.port"].value = settings.email.port;
  form.elements["email.user"].value = settings.email.user;
  form.elements["email.password"].value = "";
  form.elements["email.secure"].checked = settings.email.secure;
  form.elements["email.from"].value = settings.email.from;
  form.elements["email.to"].value = settings.email.to;
  form.elements["telegram.enabled"].checked = settings.telegram.enabled;
  form.elements["telegram.botToken"].value = "";
  form.elements["telegram.chatId"].value = settings.telegram.chatId;
  form.elements["webhook.enabled"].checked = Boolean(settings.webhook?.enabled);
  form.elements["webhook.url"].value = settings.webhook?.url || "";
  const registrarApi = settings.registrarApi?.accounts || {};
  form.elements["registrarApi.porkbun.apiKey"].value = "";
  form.elements["registrarApi.porkbun.apiSecret"].value = "";
  form.elements["registrarApi.spaceship.apiKey"].value = "";
  form.elements["registrarApi.spaceship.apiSecret"].value = "";
  form.elements["registrarApi.internetbs.apiKey"].value = "";
  form.elements["registrarApi.internetbs.apiSecret"].value = "";
  form.elements["registrarApi.namecheap.apiUser"].value = registrarApi.namecheap?.apiUser || "";
  form.elements["registrarApi.namecheap.apiKey"].value = "";
  form.elements["registrarApi.namecheap.clientIp"].value = registrarApi.namecheap?.clientIp || "";
  form.elements["registrarApi.cloudflare.apiKey"].value = "";
  form.elements["registrarApi.cloudflare.accountId"].value = registrarApi.cloudflare?.accountId || "";
  $("#email-status").textContent = settings.email.configured ? "Configuration ready" : "Not configured";
  $("#telegram-status").textContent = settings.telegram.configured ? "Configuration ready" : "Not configured";
  $("#webhook-status").textContent = settings.webhook?.configured ? "Configuration ready" : "Not configured";
  const registrarApiConfigured = Object.values(registrarApi).some((account) => account?.configured);
  $("#registrar-api-status").textContent = registrarApiConfigured ? "Configuration ready" : "Not configured";
  $("#registrar-api-status").classList.toggle("configured", registrarApiConfigured);
  $("#email-status").classList.toggle("configured", settings.email.configured);
  $("#telegram-status").classList.toggle("configured", settings.telegram.configured);
  $("#reminder-options").innerHTML = REMINDER_DAYS.map((days) => `
    <label class="reminder-option"><input name="reminders" type="checkbox" value="${days}" ${settings.reminders.includes(days) ? "checked" : ""}><span>${days === 0 ? "Expiry day" : `${days} days`}</span></label>
  `).join("");
  updateChannelFields();
}

function updateChannelFields() {
  $$(".channel-card").forEach((card) => {
    const toggle = $("input[type=checkbox]", card);
    const enabled = toggle ? toggle.checked : true;
    $(".channel-fields", card).hidden = !enabled;
  });
}

function settingsPayload(form) {
  return {
    reminders: $$('input[name="reminders"]:checked', form).map((input) => Number(input.value)),
    currency: form.elements.currency.value,
    theme: form.elements.theme?.value || state.theme || "amber",
    secondaryCurrency: form.elements.secondaryCurrency.value,
    exchangeRate: form.elements.exchangeRate.value,
    email: {
      enabled: form.elements["email.enabled"].checked,
      host: form.elements["email.host"].value,
      port: form.elements["email.port"].value,
      user: form.elements["email.user"].value,
      password: form.elements["email.password"].value,
      secure: form.elements["email.secure"].checked,
      from: form.elements["email.from"].value,
      to: form.elements["email.to"].value,
    },
    telegram: {
      enabled: form.elements["telegram.enabled"].checked,
      botToken: form.elements["telegram.botToken"].value,
      chatId: form.elements["telegram.chatId"].value,
    },
    webhook: {
      enabled: form.elements["webhook.enabled"].checked,
      url: form.elements["webhook.url"].value,
    },
    registrarApi: {
      accounts: {
        porkbun: {
          apiKey: form.elements["registrarApi.porkbun.apiKey"].value,
          apiSecret: form.elements["registrarApi.porkbun.apiSecret"].value,
        },
        spaceship: {
          apiKey: form.elements["registrarApi.spaceship.apiKey"].value,
          apiSecret: form.elements["registrarApi.spaceship.apiSecret"].value,
        },
        internetbs: {
          apiKey: form.elements["registrarApi.internetbs.apiKey"].value,
          apiSecret: form.elements["registrarApi.internetbs.apiSecret"].value,
        },
        namecheap: {
          apiUser: form.elements["registrarApi.namecheap.apiUser"].value,
          apiKey: form.elements["registrarApi.namecheap.apiKey"].value,
          clientIp: form.elements["registrarApi.namecheap.clientIp"].value,
        },
        cloudflare: {
          apiKey: form.elements["registrarApi.cloudflare.apiKey"].value,
          accountId: form.elements["registrarApi.cloudflare.accountId"].value,
        },
      },
    },
  };
}

function openSettings() {
  if (!state.user?.canManageUsers || !state.settings) return;
  setFormError("#settings-error", "");
  $("#settings-success").classList.add("hidden");
  populateSettings();
  $("#settings-dialog").showModal();
}

function updateTwoFactorUI() {
  const enabled = Boolean(state.user?.twoFactorEnabled);
  $("#two-factor-status").textContent = enabled
    ? "Enabled — a 6-digit code is required at sign-in."
    : "Not enabled";
  $("#two-factor-enable-button").classList.toggle("hidden", enabled);
  $("#two-factor-disable-button").classList.toggle("hidden", !enabled);
  if (!enabled) {
    $("#two-factor-setup").classList.add("hidden");
    $("#two-factor-enable-button").textContent = "Set up 2FA";
  }
}

function showLogin() {
  const dialog = $("#auth-dialog");
  if (!dialog.open) dialog.showModal();
  $("#login-form").elements.password.focus();
}

async function loadState() {
  const result = await api("/api/state");
  state.user = result.user;
  state.groups = result.groups;
  state.reminderDefaults = result.reminderDefaults || [...REMINDER_DAYS];
  state.domains = result.domains;
  state.settings = result.settings;
  state.history = result.history;
  state.currency = result.currency || result.settings?.currency || "USD";
  state.secondaryCurrency = result.secondaryCurrency || result.settings?.secondaryCurrency || "";
  state.exchangeRate = result.exchangeRate ?? result.settings?.exchangeRate ?? null;
  state.exchangeRateUpdatedAt = result.exchangeRateUpdatedAt || result.settings?.exchangeRateUpdatedAt || null;
  state.exchangeRateSource = result.exchangeRateSource || result.settings?.exchangeRateSource || null;
  state.theme = result.theme || result.settings?.theme || savedTheme();
  applyTheme(state.theme, { save: false });
  updateExchangeRateStatus();
  populateRegistrarOptions();
  render();
}

function renderUserGroupOptions(selectedRoles = {}) {
  const container = $("#user-group-options");
  if (!state.groups.length) {
    container.innerHTML = '<p class="field-hint">Create a group before assigning access.</p>';
    return;
  }
  container.innerHTML = state.groups.map((group) => {
    const role = selectedRoles[group.id];
    return `<label class="group-role-option">
      <input type="checkbox" name="userGroupId" value="${escapeHtml(group.id)}" ${role ? "checked" : ""}>
      <span>${escapeHtml(group.name)}</span>
      <select name="userGroupRole" data-group-id="${escapeHtml(group.id)}" ${role ? "" : "disabled"}>
        <option value="manager" ${role === "manager" ? "selected" : ""}>Manager</option>
        <option value="member" ${role === "member" ? "selected" : ""}>Member</option>
      </select>
    </label>`;
  }).join("");
}

function renderUsers() {
  $("#user-list").innerHTML = state.users.map((user) => {
    const access = user.role === "admin"
      ? "Admin — all domains, accounts, settings, backups"
        : Object.entries(user.groupRoles).map(([groupId, role]) => {
          const group = state.groups.find((item) => item.id === groupId);
          return group ? `${group.name} · ${role}` : "";
        }).filter(Boolean).join(", ") || "No group access";
    const actions = `<div class="management-actions"><button type="button" class="row-action" data-user-edit="${escapeHtml(user.id)}">Edit</button><button type="button" class="row-action delete" data-user-remove="${escapeHtml(user.id)}">Remove</button></div>`;
    return `<div class="management-row">
      <span class="management-avatar">${escapeHtml(user.username[0].toUpperCase())}</span>
      <span class="management-copy"><strong>${escapeHtml(user.username)}${user.enabled ? "" : ' <span class="disabled-label">Disabled</span>'}</strong><small>${escapeHtml(access)}</small></span>
      ${actions}
    </div>`;
  }).join("") || '<p class="field-hint">No users yet.</p>';
}

function updateUserGroupFieldset() {
  const form = $("#user-form");
  const role = form.elements.role?.value || "user";
  const fieldset = $("#user-group-fieldset");
  if (fieldset) fieldset.classList.toggle("hidden", role === "admin");
}

function resetUserForm(user = null) {
  const form = $("#user-form");
  form.reset();
  setFormError("#user-error", "");
  form.elements.id.value = user?.id || "";
  form.elements.username.value = user?.username || "";
  form.elements.username.readOnly = Boolean(user);
  form.elements.password.value = "";
  form.elements.password.required = !user;
  form.elements.enabled.checked = user ? user.enabled : true;
  form.elements.role.value = user?.role || "user";
  $("#user-password-hint").textContent = user
    ? "Leave the password blank to keep it unchanged; a new password must be at least 8 characters."
    : "Set an initial password; users can change it in account settings.";
  $("#user-save-button").textContent = user ? "Save user" : "Add user";
  renderUserGroupOptions(user?.groupRoles || {});
  updateUserGroupFieldset();
}

async function openUsers() {
  $("#account-dialog").close();
  state.users = await api("/api/users");
  resetUserForm();
  renderUsers();
  $("#users-dialog").showModal();
}

function groupDomains(groupId) {
  return state.domains.filter((domain) => domain.groupIds.includes(groupId));
}

function renderGroupDomainOptions() {
  const form = $("#group-form");
  const groupId = form.elements.id.value;
  const container = $("#group-domain-options");
  const fieldset = $("#group-domains-fieldset");
  if (!groupId) {
    fieldset.classList.add("hidden");
    container.innerHTML = "";
    $("#group-domain-count").textContent = "";
    return;
  }
  fieldset.classList.remove("hidden");
  const query = ($("#group-domain-search")?.value || "").trim().toLowerCase();
  const sorted = [...state.domains].sort((a, b) => a.expiryDate.localeCompare(b.expiryDate));
  const shown = query ? sorted.filter((domain) => domain.name.includes(query)) : sorted;
  container.innerHTML = shown.length
    ? shown.map((domain) => {
      const days = daysUntil(domain.expiryDate);
      const inGroup = domain.groupIds.includes(groupId);
      return `<label class="group-domain-option ${inGroup ? "in-group" : ""}">
        <input type="checkbox" name="groupDomainId" value="${escapeHtml(domain.id)}" ${inGroup ? "checked" : ""}>
        <span class="group-domain-name">${escapeHtml(domain.name)}</span>
        <span class="group-domain-meta">${escapeHtml(dateFormatter.format(new Date(`${domain.expiryDate}T00:00:00Z`)))} · ${escapeHtml(relativeTime(days))}</span>
        <span class="group-domain-state">${inGroup ? "In group" : "Add"}</span>
      </label>`;
    }).join("")
    : `<p class="field-hint">${query ? "No domains match that search." : "No domains yet. Add a domain first, then assign it here."}</p>`;
  const total = groupDomains(groupId).length;
  const checked = $$('input[name="groupDomainId"]:checked', container).length;
  $("#group-domain-count").textContent = `${checked} of ${state.domains.length} selected · ${total} currently in group`;
}

function renderGroups() {
  $("#group-list").innerHTML = state.groups.map((group) => {
    const domains = groupDomains(group.id);
    const preview = domains.slice(0, 3).map((domain) => domain.name).join(", ");
    const extra = domains.length > 3 ? ` +${domains.length - 3} more` : "";
    const members = state.users.filter((user) => Object.hasOwn(user.groupRoles || {}, group.id)).length;
    return `<div class="management-row">
      <span class="management-avatar group-avatar">◎</span>
      <span class="management-copy"><strong>${escapeHtml(group.name)}</strong><small>${domains.length} domain(s)${preview ? ` — ${escapeHtml(preview)}${escapeHtml(extra)}` : " — none yet"} · ${members} member(s)</small></span>
      <div class="management-actions"><button type="button" class="row-action" data-group-edit="${escapeHtml(group.id)}">Edit domains</button><button type="button" class="row-action delete" data-group-remove="${escapeHtml(group.id)}">Remove</button></div>
    </div>`;
  }).join("") || '<p class="field-hint">No groups yet. Add one, then tick the domains that belong to it.</p>';
}

function resetGroupForm() {
  const form = $("#group-form");
  form.reset();
  form.elements.id.value = "";
  $("#group-save-button").textContent = "Add group";
  setFormError("#group-error", "");
  renderGroupDomainOptions();
}

async function openGroups() {
  $("#account-dialog").close();
  state.users = await api("/api/users").catch(() => state.users);
  resetGroupForm();
  renderGroups();
  $("#groups-dialog").showModal();
}

function openRenewalDialog(domain) {
  const form = $("#renewal-form");
  form.reset();
  setFormError("#renewal-error", "");
  form.elements.id.value = domain.id;
  form.elements.renewedOn.value = new Date().toISOString().slice(0, 10);
  form.elements.newExpiryDate.value = domain.expiryDate;
  form.elements.cost.value = domain.price;
  form.elements.invoiceUrl.value = domain.invoiceUrl || "";
  $("#renewal-domain-name").textContent = domain.name;
  $("#renewal-dialog").showModal();
}

function openRenewalHistory(domain) {
  $("#renewal-history-domain").textContent = domain.name;
  const renewals = [...(domain.renewalHistory || [])].sort((a, b) => b.renewedOn.localeCompare(a.renewedOn));
  $("#renewal-history-list").innerHTML = renewals.map((renewal) => `
    <div class="management-row">
      <span class="management-avatar group-avatar">↻</span>
      <span class="management-copy"><strong>${escapeHtml(dateFormatter.format(new Date(`${renewal.renewedOn}T00:00:00Z`)))} · ${escapeHtml(formatPrice(renewal.cost))}</strong>
      <small>${escapeHtml(renewal.previousExpiryDate)} → ${escapeHtml(renewal.newExpiryDate)}${renewal.note ? ` · ${escapeHtml(renewal.note)}` : ""}</small>
      ${renewal.invoiceUrl ? `<small><a href="${escapeHtml(renewal.invoiceUrl)}" target="_blank" rel="noopener noreferrer">Invoice</a></small>` : ""}
      ${renewal.receiptUrl ? `<small><a href="${escapeHtml(renewal.receiptUrl)}" target="_blank" rel="noopener noreferrer">Receipt</a></small>` : ""}
      <small>Recorded by ${escapeHtml(renewal.recordedBy)}</small></span>
    </div>
  `).join("") || '<p class="field-hint">No renewals recorded yet.</p>';
  $("#renewal-history-dialog").showModal();
}

async function openAuditLog() {
  const entries = await api("/api/audit");
  $("#audit-list").innerHTML = entries.map((entry) => `
    <div class="management-row">
      <span class="management-avatar">${escapeHtml((entry.actor || "?")[0].toUpperCase())}</span>
      <span class="management-copy"><strong>${escapeHtml(entry.actor)} ${escapeHtml(entry.action)}${entry.domain ? ` · ${escapeHtml(entry.domain)}` : ""}</strong>
      <small>${escapeHtml(Array.isArray(entry.details) ? entry.details.join(", ") : "")}</small></span>
      <time>${escapeHtml(new Date(entry.at).toLocaleString())}</time>
    </div>
  `).join("") || '<p class="field-hint">No changes recorded yet.</p>';
  $("#audit-dialog").showModal();
}

function openBackupDialog() {
  setFormError("#backup-error", "");
  $("#backup-file").value = "";
  $("#restore-backup-button").disabled = true;
  $("#backup-dialog").showModal();
}

$("#add-domain-button").addEventListener("click", () => openDomainDialog());
$("#register-add-domain-button").addEventListener("click", () => openDomainDialog());
$("#empty-add-button").addEventListener("click", () => openDomainDialog());

$("#sync-registrar-api-button").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  button.textContent = "Syncing…";
  try {
    const result = await api("/api/domains/sync-registrar-api", { method: "POST", body: "{}" });
    await loadState();
    const parts = [`Synced ${result.synced} domain${result.synced === 1 ? "" : "s"}`];
    if (result.pricesUpdated) parts.push(`${result.pricesUpdated} price${result.pricesUpdated === 1 ? "" : "s"} updated`);
    if (result.expiriesUpdated) parts.push(`${result.expiriesUpdated} expiry date${result.expiriesUpdated === 1 ? "" : "s"} updated`);
    if (result.skipped) parts.push(`${result.skipped} skipped (no API or no credentials)`);
    if (result.skippedNoRegistrar) parts.push(`${result.skippedNoRegistrar} skipped (no registrar set)`);
    if (result.failed) parts.push(`${result.failed} failed`);
    showToast(parts.join(" · ") + ".");
  } catch (error) {
    showToast(error.message);
  } finally {
    button.disabled = false;
    button.textContent = "Sync via registrar API";
  }
});
$("#settings-button").addEventListener("click", openSettings);
$("#sidebar-settings").addEventListener("click", openSettings);
$("#footer-settings").addEventListener("click", openSettings);
$("#account-side-button").addEventListener("click", () => $("#account-dialog").showModal());
$("#account-button").addEventListener("click", () => $("#account-dialog").showModal());
$("#account-signout-button").addEventListener("click", signOut);
$("#two-factor-enable-button").addEventListener("click", async () => {
  setFormError("#two-factor-error", "");
  try {
    if (!$("#two-factor-setup").classList.contains("hidden")) {
      const code = $("#two-factor-code").value;
      const secret = $("#two-factor-secret").value;
      const result = await api("/api/auth/2fa/enable", {
        method: "POST",
        body: JSON.stringify({ secret, code }),
      });
      state.user = result;
      $("#two-factor-setup").classList.add("hidden");
      $("#two-factor-code").value = "";
      updateTwoFactorUI();
      showToast("Two-factor authentication enabled.");
      return;
    }
    const setup = await api("/api/auth/2fa/setup", { method: "POST", body: "{}" });
    $("#two-factor-secret").value = setup.secret;
    $("#two-factor-setup").classList.remove("hidden");
    $("#two-factor-enable-button").textContent = "Verify and enable";
  } catch (error) {
    setFormError("#two-factor-error", error.message);
  }
});
$("#two-factor-disable-button").addEventListener("click", async () => {
  const password = window.prompt("Enter your current password to disable two-factor authentication.");
  if (!password) return;
  setFormError("#two-factor-error", "");
  try {
    const result = await api("/api/auth/2fa/disable", {
      method: "POST",
      body: JSON.stringify({ password }),
    });
    state.user = result;
    updateTwoFactorUI();
    showToast("Two-factor authentication disabled.");
  } catch (error) {
    setFormError("#two-factor-error", error.message);
  }
});
$("#manage-users-button").addEventListener("click", () => openUsers().catch((error) => showToast(error.message)));
$("#manage-groups-button").addEventListener("click", () => openGroups().catch((error) => showToast(error.message)));
$("#domain-search").addEventListener("input", (event) => {
  state.query = event.target.value.trim();
  render();
});
$("#group-filter").addEventListener("change", (event) => {
  state.groupFilter = event.target.value;
  render();
});
$("#expiry-filter").addEventListener("change", (event) => {
  state.expiryFilter = event.target.value;
  render();
});
$("#auto-renew-filter").addEventListener("change", (event) => {
  state.autoRenewFilter = event.target.value;
  render();
});
$("#ssl-filter").addEventListener("change", (event) => {
  state.sslFilter = event.target.value;
  render();
});
$("#sort-by").addEventListener("change", (event) => {
  state.sortBy = event.target.value;
  render();
});
$("#sort-direction").addEventListener("click", () => {
  state.sortDirection *= -1;
  render();
});
$("#select-all-domains").addEventListener("change", (event) => {
  $$("#domain-list [data-select-domain]").forEach((checkbox) => {
    if (event.target.checked) state.selectedIds.add(checkbox.dataset.selectDomain);
    else state.selectedIds.delete(checkbox.dataset.selectDomain);
  });
  render();
});
$("#domain-list").addEventListener("change", (event) => {
  const checkbox = event.target.closest("[data-select-domain]");
  if (!checkbox) return;
  if (checkbox.checked) state.selectedIds.add(checkbox.dataset.selectDomain);
  else state.selectedIds.delete(checkbox.dataset.selectDomain);
  render();
});
$("#domain-form").elements.useGlobalReminders.addEventListener("change", (event) => {
  $("#domain-reminder-overrides").classList.toggle("hidden", event.target.checked);
});
$("#export-domains-button").addEventListener("click", async () => {
  try {
    await downloadFile("/api/domains/export.csv", "domain-ledger-domains.csv");
  } catch (error) {
    showToast(error.message);
  }
});
$("#export-selected-button").addEventListener("click", () => {
  const selected = state.domains.filter((domain) => state.selectedIds.has(domain.id));
  downloadText(createDomainsCsv(selected), "domain-ledger-selected-domains.csv", "text/csv;charset=utf-8");
});
$("#import-domains-button").addEventListener("click", () => $("#csv-import-file").click());
$("#csv-import-file").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  try {
    const result = await api("/api/domains/import.csv", {
      method: "POST",
      headers: { "content-type": "text/csv" },
      body: await file.text(),
    });
    await loadState();
    $("#import-summary").textContent = `Imported ${result.imported} domain(s); skipped ${result.duplicates} duplicate(s).`;
    $("#import-errors").innerHTML = result.errors.map((item) =>
      `<p class="import-error">Row ${item.row}${item.name ? ` (${escapeHtml(item.name)})` : ""}: ${escapeHtml(item.error)}</p>`,
    ).join("") || '<p class="field-hint">No row errors.</p>';
    $("#import-results-dialog").showModal();
  } catch (error) {
    showToast(error.message);
  } finally {
    event.target.value = "";
  }
});
$("#backup-button").addEventListener("click", openBackupDialog);
$("#audit-log-button").addEventListener("click", () => openAuditLog().catch((error) => showToast(error.message)));
$("#download-backup-button").addEventListener("click", async () => {
  try {
    await downloadFile("/api/backup", "domain-ledger-backup.json");
    showToast("Full backup downloaded. Store it securely.");
  } catch (error) {
    setFormError("#backup-error", error.message);
  }
});
$("#backup-file").addEventListener("change", (event) => {
  $("#restore-backup-button").disabled = !event.target.files.length;
  setFormError("#backup-error", "");
});
$("#restore-backup-button").addEventListener("click", async () => {
  const file = $("#backup-file").files[0];
  if (!file || !window.confirm("Restore this backup? This replaces all current users, groups, domains, settings, and history.")) return;
  $("#restore-backup-button").disabled = true;
  setFormError("#backup-error", "");
  try {
    const backupText = await file.text();
    JSON.parse(backupText);
    await api("/api/backup/restore", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: backupText,
    });
    $("#backup-dialog").close();
    await loadState();
    showToast("Backup restored.");
  } catch (error) {
    setFormError("#backup-error", error.message);
  } finally {
    $("#restore-backup-button").disabled = !$("#backup-file").files.length;
  }
});
$("#apply-bulk-button").addEventListener("click", async () => {
  const input = { ids: [...state.selectedIds] };
  const autoRenew = $("#bulk-auto-renew").value;
  const registrar = $("#bulk-registrar").value.trim();
  const renewalStatus = $("#bulk-renewal-status").value;
  if (autoRenew !== "unchanged") input.autoRenew = autoRenew === "null" ? null : autoRenew === "true";
  if (registrar) input.registrar = registrar;
  if (renewalStatus !== "unchanged") input.renewalStatus = renewalStatus;
  if (Object.keys(input).length === 1) {
    showToast("Choose a bulk field to update.");
    return;
  }
  try {
    const result = await api("/api/domains/bulk", { method: "PATCH", body: JSON.stringify(input) });
    state.selectedIds.clear();
    await loadState();
    showToast(`Updated ${result.updated} domain(s).`);
  } catch (error) {
    showToast(error.message);
  }
});
$("#clear-selection-button").addEventListener("click", () => {
  state.selectedIds.clear();
  render();
});
window.addEventListener("hashchange", updateActiveSection);
updateActiveSection();

$$("[data-close]").forEach((button) => {
  button.addEventListener("click", () => $(`#${button.dataset.close}`).close());
});

$("#user-form").elements.role?.addEventListener("change", updateUserGroupFieldset);

$("#user-group-options").addEventListener("change", (event) => {
  const checkbox = event.target.closest('input[name="userGroupId"]');
  if (!checkbox) return;
  const select = $(`select[data-group-id="${CSS.escape(checkbox.value)}"]`, $("#user-group-options"));
  if (select) select.disabled = !checkbox.checked;
});

$("#user-cancel-button").addEventListener("click", () => resetUserForm());
$("#user-list").addEventListener("click", async (event) => {
  const edit = event.target.closest("[data-user-edit]");
  const remove = event.target.closest("[data-user-remove]");
  if (edit) resetUserForm(state.users.find((user) => user.id === edit.dataset.userEdit));
  if (remove) {
    const user = state.users.find((item) => item.id === remove.dataset.userRemove);
    if (!user || !window.confirm(`Remove user "${user.username}"?`)) return;
    try {
      await api(`/api/users/${encodeURIComponent(user.id)}`, { method: "DELETE" });
      state.users = await api("/api/users");
      renderUsers();
      showToast("User removed.");
    } catch (error) {
      showToast(error.message);
    }
  }
});

$("#user-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const id = form.elements.id.value;
  const groupRoles = {};
  $$('input[name="userGroupId"]:checked', form).forEach((checkbox) => {
    groupRoles[checkbox.value] = $(`select[data-group-id="${CSS.escape(checkbox.value)}"]`, form).value;
  });
  const input = {
    role: form.elements.role.value,
    groupRoles,
    enabled: form.elements.enabled.checked,
  };
  if (!id) {
    input.username = form.elements.username.value;
    input.password = form.elements.password.value;
  } else if (form.elements.password.value) {
    input.password = form.elements.password.value;
  }
  $("#user-save-button").disabled = true;
  setFormError("#user-error", "");
  try {
    await api(id ? `/api/users/${encodeURIComponent(id)}` : "/api/users", {
      method: id ? "PUT" : "POST",
      body: JSON.stringify(input),
    });
    state.users = await api("/api/users");
    renderUsers();
    resetUserForm();
    showToast(id ? "User updated." : "User added.");
  } catch (error) {
    setFormError("#user-error", error.message);
  } finally {
    $("#user-save-button").disabled = false;
  }
});

$("#group-cancel-button").addEventListener("click", resetGroupForm);

$("#group-domain-search")?.addEventListener("input", renderGroupDomainOptions);
$("#group-domain-options")?.addEventListener("change", (event) => {
  const checkbox = event.target.closest('input[name="groupDomainId"]');
  if (!checkbox) return;
  checkbox.closest(".group-domain-option")?.classList.toggle("in-group", checkbox.checked);
  const stateEl = checkbox.closest(".group-domain-option")?.querySelector(".group-domain-state");
  if (stateEl) stateEl.textContent = checkbox.checked ? "In group" : "Add";
  const checked = $$('input[name="groupDomainId"]:checked', $("#group-domain-options")).length;
  const groupId = $("#group-form").elements.id.value;
  $("#group-domain-count").textContent = `${checked} of ${state.domains.length} selected · ${groupDomains(groupId).length} currently in group`;
});
$("#group-domains-select-all")?.addEventListener("click", () => {
  $$('input[name="groupDomainId"]', $("#group-domain-options")).forEach((checkbox) => {
    checkbox.checked = true;
    checkbox.closest(".group-domain-option")?.classList.add("in-group");
    const stateEl = checkbox.closest(".group-domain-option")?.querySelector(".group-domain-state");
    if (stateEl) stateEl.textContent = "In group";
  });
  renderGroupDomainOptions();
});
$("#group-domains-clear")?.addEventListener("click", () => {
  $$('input[name="groupDomainId"]', $("#group-domain-options")).forEach((checkbox) => {
    checkbox.checked = false;
    checkbox.closest(".group-domain-option")?.classList.remove("in-group");
    const stateEl = checkbox.closest(".group-domain-option")?.querySelector(".group-domain-state");
    if (stateEl) stateEl.textContent = "Add";
  });
  renderGroupDomainOptions();
});

$("#group-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const id = form.elements.id.value;
  $("#group-save-button").disabled = true;
  setFormError("#group-error", "");
  try {
    const payload = { name: form.elements.name.value };
    if (id) {
      payload.domainIds = $$('input[name="groupDomainId"]:checked', form).map((checkbox) => checkbox.value);
    }
    await api(id ? `/api/groups/${encodeURIComponent(id)}` : "/api/groups", {
      method: id ? "PUT" : "POST",
      body: JSON.stringify(payload),
    });
    await loadState();
    state.users = await api("/api/users").catch(() => state.users);
    renderGroups();
    resetGroupForm();
    showToast(id ? "Group and its domains updated." : "Group added. Edit it to assign domains.");
  } catch (error) {
    setFormError("#group-error", error.message);
  } finally {
    $("#group-save-button").disabled = false;
  }
});

$("#group-list").addEventListener("click", async (event) => {
  const edit = event.target.closest("[data-group-edit]");
  const remove = event.target.closest("[data-group-remove]");
  if (edit) {
    const group = state.groups.find((item) => item.id === edit.dataset.groupEdit);
    if (!group) return;
    const form = $("#group-form");
    form.elements.id.value = group.id;
    form.elements.name.value = group.name;
    $("#group-save-button").textContent = "Save group & domains";
    setFormError("#group-error", "");
    const search = $("#group-domain-search");
    if (search) search.value = "";
    renderGroupDomainOptions();
    form.elements.name.focus();
    form.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  if (remove) {
    const group = state.groups.find((item) => item.id === remove.dataset.groupRemove);
    if (!group || !window.confirm(`Remove group "${group.name}"? Its domain assignments and user memberships will also be removed.`)) return;
    try {
      await api(`/api/groups/${encodeURIComponent(group.id)}`, { method: "DELETE" });
      await loadState();
      renderGroups();
      showToast("Group removed.");
    } catch (error) {
      showToast(error.message);
    }
  }
});

$("#auth-dialog").addEventListener("cancel", (event) => event.preventDefault());

$("#password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const currentPassword = form.elements.currentPassword.value;
  const newPassword = form.elements.newPassword.value;
  setFormError("#password-error", "");
  $("#password-success").classList.add("hidden");
  if (newPassword !== form.elements.confirmPassword.value) {
    setFormError("#password-error", "The new passwords do not match.");
    return;
  }
  $("#password-save-button").disabled = true;
  try {
    await api("/api/auth/password", {
      method: "PUT",
      body: JSON.stringify({ currentPassword, newPassword }),
    });
    form.reset();
    $("#password-success").textContent = "Password updated successfully.";
    $("#password-success").classList.remove("hidden");
    showToast("Password updated.");
  } catch (error) {
    setFormError("#password-error", error.message);
  } finally {
    $("#password-save-button").disabled = false;
  }
});

$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = $("#login-button");
  button.disabled = true;
  setFormError("#login-error", "");
  try {
    await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: form.elements.username.value,
        password: form.elements.password.value,
        totpCode: form.elements.totpCode.value,
      }),
    });
    form.elements.password.value = "";
    $("#auth-dialog").close();
    await loadState();
    showToast("Signed in.");
  } catch (error) {
    if (/two-factor|Incorrect username/.test(error.message) || form.elements.totpCode.value) {
      $("#login-totp-label").classList.remove("hidden");
    }
    setFormError("#login-error", error.message);
  } finally {
    button.disabled = false;
  }
});

async function signOut() {
  try {
    await api("/api/auth/logout", { method: "POST", body: "{}" });
    state.domains = [];
    state.history = [];
    state.groups = [];
    state.users = [];
    state.user = null;
    state.settings = null;
    render();
    $("#account-dialog").close();
    showLogin();
  } catch (error) {
    showToast(error.message);
  }
}

$("#domain-list").addEventListener("click", (event) => {
  const editButton = event.target.closest("[data-edit]");
  const deleteButton = event.target.closest("[data-delete]");
  const renewalButton = event.target.closest("[data-renew]");
  const historyButton = event.target.closest("[data-history]");
  const acknowledgeButton = event.target.closest("[data-acknowledge]");
  const snoozeButton = event.target.closest("[data-snooze]");
  const checkExpiryButton = event.target.closest("[data-check-registration-expiry]");
  const applyExpiryButton = event.target.closest("[data-apply-registration-expiry]");
  if (editButton) {
    openDomainDialog(state.domains.find((domain) => domain.id === editButton.dataset.edit));
  }
  if (renewalButton) {
    openRenewalDialog(state.domains.find((domain) => domain.id === renewalButton.dataset.renew));
  }
  if (historyButton) {
    openRenewalHistory(state.domains.find((domain) => domain.id === historyButton.dataset.history));
  }
  if (acknowledgeButton) {
    api(`/api/domains/${encodeURIComponent(acknowledgeButton.dataset.acknowledge)}/acknowledge`, {
      method: "POST",
      body: "{}",
    }).then(async () => {
      await loadState();
      showToast("Renewal reminder acknowledged.");
    }).catch((error) => showToast(error.message));
  }
  if (snoozeButton) {
    const days = window.prompt("Snooze renewal reminders for how many days?", "7");
    if (!days) return;
    api(`/api/domains/${encodeURIComponent(snoozeButton.dataset.snooze)}/snooze`, {
      method: "POST",
      body: JSON.stringify({ days: Number(days) }),
    }).then(async () => {
      await loadState();
      showToast(`Renewal reminders snoozed for ${Number(days)} day${Number(days) === 1 ? "" : "s"}.`);
    }).catch((error) => showToast(error.message));
  }
  if (checkExpiryButton) {
    const domainId = checkExpiryButton.dataset.checkRegistrationExpiry;
    checkExpiryButton.disabled = true;
    checkExpiryButton.textContent = "Checking…";
    api(`/api/domains/${encodeURIComponent(domainId)}/check-registration-expiry`, {
      method: "POST",
      body: "{}",
    }).then(async (result) => {
      await loadState();
      showToast(`Registration expiry: ${result.expiryDate} (${result.source}).`);
    }).catch(async (error) => {
      await loadState().catch((loadError) => showToast(loadError.message));
      showToast(error.message);
    }).finally(() => {
      if (checkExpiryButton.isConnected) {
        checkExpiryButton.disabled = false;
        checkExpiryButton.textContent = "Check expiry";
      }
    });
  }
  if (applyExpiryButton) {
    const domainId = applyExpiryButton.dataset.applyRegistrationExpiry;
    api(`/api/domains/${encodeURIComponent(domainId)}/apply-registration-expiry`, {
      method: "POST",
      body: "{}",
    }).then(async () => {
      await loadState();
      showToast("Detected registration expiry applied.");
    }).catch((error) => showToast(error.message));
  }
  const checkRegistrarApiButton = event.target.closest("[data-check-registrar-api]");
  const applyRegistrarApiButton = event.target.closest("[data-apply-registrar-api]");
  if (checkRegistrarApiButton) {
    const domainId = checkRegistrarApiButton.dataset.checkRegistrarApi;
    checkRegistrarApiButton.disabled = true;
    checkRegistrarApiButton.textContent = "Checking…";
    api(`/api/domains/${encodeURIComponent(domainId)}/check-registrar-api`, {
      method: "POST",
      body: "{}",
    }).then(async (result) => {
      await loadState();
      showToast(`Registrar API expiry: ${result.expiryDate}${result.autoRenew !== null ? ` · auto-renew ${result.autoRenew ? "on" : "off"}` : ""}${result.renewalPrice != null ? ` · renewal ${formatPrice(result.renewalPrice, result.priceCurrency || undefined)}` : ""}.`);
    }).catch(async (error) => {
      await loadState().catch((loadError) => showToast(loadError.message));
      showToast(error.message);
    }).finally(() => {
      if (checkRegistrarApiButton.isConnected) {
        checkRegistrarApiButton.disabled = false;
        checkRegistrarApiButton.textContent = "Check via API";
      }
    });
  }
  if (applyRegistrarApiButton) {
    const domainId = applyRegistrarApiButton.dataset.applyRegistrarApi;
    api(`/api/domains/${encodeURIComponent(domainId)}/apply-registrar-api`, {
      method: "POST",
      body: "{}",
    }).then(async () => {
      await loadState();
      showToast("Registrar API result applied.");
    }).catch((error) => showToast(error.message));
  }
  const syncRegistrarApiButton = event.target.closest("[data-sync-registrar-api]");
  if (syncRegistrarApiButton) {
    const domainId = syncRegistrarApiButton.dataset.syncRegistrarApi;
    syncRegistrarApiButton.disabled = true;
    syncRegistrarApiButton.textContent = "Syncing…";
    api(`/api/domains/${encodeURIComponent(domainId)}/sync-registrar-api`, {
      method: "POST",
      body: "{}",
    }).then(async (result) => {
      await loadState();
      const updated = result.changed?.length
        ? `Updated: ${result.changed.join(", ")}.`
        : "Already up to date.";
      showToast(`Synced. ${updated}${result.renewalPrice != null ? ` Renewal price ${formatPrice(result.renewalPrice, result.priceCurrency || undefined)}.` : ""}`);
    }).catch(async (error) => {
      await loadState().catch((loadError) => showToast(loadError.message));
      showToast(error.message);
    }).finally(() => {
      if (syncRegistrarApiButton.isConnected) {
        syncRegistrarApiButton.disabled = false;
        syncRegistrarApiButton.textContent = "Sync";
      }
    });
  }
  const autoRenewToggleButton = event.target.closest("[data-registrar-api-autorenew]");
  if (autoRenewToggleButton) {
    const domainId = autoRenewToggleButton.dataset.registrarApiAutorenew;
    const enabled = autoRenewToggleButton.dataset.enabled === "true";
    const domain = state.domains.find((item) => item.id === domainId);
    if (!window.confirm(`${enabled ? "Enable" : "Disable"} auto-renew for ${domain?.name || "this domain"} at the registrar? This changes the setting at your registrar, not just the tag here.`)) return;
    autoRenewToggleButton.disabled = true;
    api(`/api/domains/${encodeURIComponent(domainId)}/registrar-api-autorenew`, {
      method: "POST",
      body: JSON.stringify({ enabled }),
    }).then(async () => {
      await loadState();
      showToast(`Auto-renew ${enabled ? "enabled" : "disabled"} at the registrar.`);
    }).catch(async (error) => {
      await loadState().catch((loadError) => showToast(loadError.message));
      showToast(error.message);
    }).finally(() => {
      if (autoRenewToggleButton.isConnected) autoRenewToggleButton.disabled = false;
    });
  }
  const renewViaApiButton = event.target.closest("[data-registrar-api-renew]");
  if (renewViaApiButton) {
    const domainId = renewViaApiButton.dataset.registrarApiRenew;
    const domain = state.domains.find((item) => item.id === domainId);
    const yearsText = window.prompt(`Renew ${domain?.name || "this domain"} at the registrar via API. For how many years? (1-10)`, "1");
    if (!yearsText) return;
    const years = Number(yearsText);
    if (!Number.isInteger(years) || years < 1 || years > 10) {
      showToast("Choose a renewal period of 1 to 10 years.");
      return;
    }
    if (!window.confirm(`Renew ${domain?.name || "this domain"} for ${years} year${years === 1 ? "" : "s"} at the registrar? Your registrar will charge your account balance.`)) return;
    renewViaApiButton.disabled = true;
    renewViaApiButton.textContent = "Renewing…";
    api(`/api/domains/${encodeURIComponent(domainId)}/registrar-api-renew`, {
      method: "POST",
      body: JSON.stringify({ years }),
    }).then(async (result) => {
      await loadState();
      showToast(`Renewed via registrar API. New expiry: ${result.newExpiryDate}.`);
    }).catch(async (error) => {
      await loadState().catch((loadError) => showToast(loadError.message));
      showToast(error.message);
    }).finally(() => {
      if (renewViaApiButton.isConnected) {
        renewViaApiButton.disabled = false;
        renewViaApiButton.textContent = "Renew via API";
      }
    });
  }
  if (deleteButton) {
    const domain = state.domains.find((item) => item.id === deleteButton.dataset.delete);
    $("#delete-domain-name").textContent = domain.name;
    $("#delete-form").elements.id.value = domain.id;
    $("#delete-dialog").showModal();
  }
});

$("#domain-form").elements.registrar.addEventListener("change", maybeFillRenewalUrlFromRegistrar);
$("#domain-form").elements.registrar.addEventListener("input", maybeFillRenewalUrlFromRegistrar);

$("#domain-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  maybeFillRenewalUrlFromRegistrar();
  const id = form.elements.id.value;
  const input = {
    name: form.elements.name.value,
    expiryDate: form.elements.expiryDate.value,
    price: form.elements.price.value,
    notes: form.elements.notes.value,
    registrar: form.elements.registrar.value,
    renewalUrl: form.elements.renewalUrl.value,
    responsible: form.elements.responsible.value,
    renewalStatus: form.elements.renewalStatus.value,
    invoiceUrl: form.elements.invoiceUrl.value,
    autoRenew: form.elements.autoRenew.value === "" ? null : form.elements.autoRenew.value === "true",
    sslMonitoringEnabled: form.elements.sslMonitoringEnabled.checked,
    registrationExpiryMonitoringEnabled: form.elements.registrationExpiryMonitoringEnabled.checked,
    reminderDays: form.elements.useGlobalReminders.checked
      ? null
      : $$('input[name="domainReminderDays"]:checked', form).map((checkbox) => Number(checkbox.value)),
    notificationChannels: form.elements.useGlobalReminders.checked
      ? null
      : $$('input[name="domainNotificationChannels"]:checked', form).map((checkbox) => checkbox.value),
    groupIds: $$('input[name="domainGroupId"]:checked', form).map((checkbox) => checkbox.value),
  };
  $("#domain-save-button").disabled = true;
  setFormError("#domain-error", "");
  try {
    await api(id ? `/api/domains/${id}` : "/api/domains", {
      method: id ? "PUT" : "POST",
      body: JSON.stringify(input),
    });
    $("#domain-dialog").close();
    await loadState();
    showToast(id ? "Domain details updated." : "Domain added to your portfolio.");
    if (input.sslMonitoringEnabled) {
      setTimeout(() => loadState().catch((error) => showToast(error.message)), 1500);
    }
    if (input.registrationExpiryMonitoringEnabled) {
      setTimeout(() => loadState().catch((error) => showToast(error.message)), 1500);
    }
  } catch (error) {
    setFormError("#domain-error", error.message);
  } finally {
    $("#domain-save-button").disabled = false;
  }
});

$("#renewal-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = $("#renewal-save-button");
  button.disabled = true;
  setFormError("#renewal-error", "");
  try {
    await api(`/api/domains/${encodeURIComponent(form.elements.id.value)}/renewals`, {
      method: "POST",
      body: JSON.stringify({
        renewedOn: form.elements.renewedOn.value,
        newExpiryDate: form.elements.newExpiryDate.value,
        cost: form.elements.cost.value,
        note: form.elements.note.value,
        invoiceUrl: form.elements.invoiceUrl.value,
        receiptUrl: form.elements.receiptUrl.value,
      }),
    });
    $("#renewal-dialog").close();
    await loadState();
    showToast("Renewal recorded.");
  } catch (error) {
    setFormError("#renewal-error", error.message);
  } finally {
    button.disabled = false;
  }
});

$("#delete-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const id = event.currentTarget.elements.id.value;
  try {
    await api(`/api/domains/${id}`, { method: "DELETE" });
    $("#delete-dialog").close();
    await loadState();
    showToast("Domain removed.");
  } catch (error) {
    showToast(error.message);
  }
});

$("#settings-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  $("#settings-save-button").disabled = true;
  setFormError("#settings-error", "");
  $("#settings-success").classList.add("hidden");
  try {
    await api("/api/settings", { method: "PUT", body: JSON.stringify(settingsPayload(form)) });
    await loadState();
    populateSettings();
    $("#settings-success").textContent = "Settings saved. Your credentials are stored on this server.";
    $("#settings-success").classList.remove("hidden");
    showToast("Notification settings saved.");
  } catch (error) {
    setFormError("#settings-error", error.message);
  } finally {
    $("#settings-save-button").disabled = false;
  }
});

$$(".test-button").forEach((button) => {
  button.addEventListener("click", async () => {
    button.disabled = true;
    const original = button.textContent;
    button.textContent = "Sending…";
    setFormError("#settings-error", "");
    try {
      await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify(settingsPayload($("#settings-form"))),
      });
      await loadState();
      populateSettings();
      await api("/api/test-notification", {
        method: "POST",
        body: JSON.stringify({ channel: button.dataset.channel }),
      });
      showToast(`Test ${button.dataset.channel} sent.`);
    } catch (error) {
      setFormError("#settings-error", error.message);
    } finally {
      button.textContent = original;
      button.disabled = false;
    }
  });
});

$("#refresh-exchange-rate-button")?.addEventListener("click", async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  const original = button.textContent;
  button.textContent = "Fetching latest…";
  setFormError("#settings-error", "");
  try {
    await api("/api/settings", {
      method: "PUT",
      body: JSON.stringify(settingsPayload($("#settings-form"))),
    });
    const result = await api("/api/exchange-rate/refresh", { method: "POST", body: "{}" });
    state.currency = result.currency || state.currency;
    state.secondaryCurrency = result.secondaryCurrency || "";
    state.exchangeRate = result.exchangeRate ?? null;
    state.exchangeRateUpdatedAt = result.exchangeRateUpdatedAt || null;
    state.exchangeRateSource = result.exchangeRateSource || null;
    if (result.settings) state.settings = result.settings;
    await loadState();
    populateSettings();
    showToast(`Latest rate: 1 ${state.currency} = ${state.exchangeRate} ${state.secondaryCurrency}`);
  } catch (error) {
    setFormError("#settings-error", error.message);
  } finally {
    button.textContent = original;
    button.disabled = false;
  }
});

$$('.channel-heading input[type="checkbox"]').forEach((input) => input.addEventListener("change", updateChannelFields));

$$(".theme-swatch").forEach((button) => {
  button.addEventListener("click", () => applyTheme(button.dataset.themeValue));
});
$("#theme-select")?.addEventListener("change", (event) => applyTheme(event.target.value));

applyTheme(savedTheme(), { save: false });
populateRegistrarOptions();

api("/api/auth/status")
  .then((result) => result.authenticated ? loadState() : showLogin())
  .catch((error) => {
    $("#empty-state").classList.add("hidden");
    showToast(`Could not connect to the server: ${error.message}`);
  });
