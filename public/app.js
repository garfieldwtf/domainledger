const REMINDER_DAYS = [30, 15, 10, 5, 3, 1, 0];
const state = {
  domains: [], settings: null, history: [], groups: [], users: [], user: null, currency: "USD",
  query: "", sortBy: "expiryDate", sortDirection: 1, selectedIds: new Set(),
  groupFilter: "", expiryFilter: "all", autoRenewFilter: "all", sslFilter: "all",
  reminderDefaults: [...REMINDER_DAYS],
};
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const dateFormatter = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
let toastTimer;

function currencyFormatter() {
  try {
    return new Intl.NumberFormat(undefined, { style: "currency", currency: state.currency });
  } catch {
    return new Intl.NumberFormat(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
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
  $("#renewal-budget").textContent = currencyFormatter().format(budget);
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
  $("#empty-add-button").classList.toggle("hidden", !canManageDomains);
  $("#empty-state h3").textContent = canManageDomains ? "Your domain list starts here" : "No domains assigned yet";
  $("#empty-state p").textContent = canManageDomains
    ? "Add your first domain and we’ll help you keep its renewal on your radar."
    : "Ask the main admin to assign your account to a group with domain access.";
  $("#settings-button").classList.toggle("hidden", !state.user?.canManageUsers);
  $("#sidebar-settings").classList.toggle("hidden", !state.user?.canManageUsers);
  $("#footer-settings").classList.toggle("hidden", !state.user?.canManageUsers);
  const roleLabel = state.user?.role === "admin" ? "Main admin" : canManageDomains ? "Group manager" : "Member";
  const initial = (state.user?.username || "D")[0].toUpperCase();
  $("#sidebar-username").textContent = state.user?.username || "Account";
  $("#sidebar-avatar").textContent = initial;
  $("#account-avatar").textContent = initial;
  $("#account-button").textContent = initial;
  $("#account-username").textContent = state.user?.username || "";
  $("#account-role").textContent = roleLabel;
  $("#admin-tools").classList.toggle("hidden", !state.user?.canManageUsers);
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
    const registrar = domain.renewalUrl
      ? `<a href="${escapeHtml(domain.renewalUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(domain.registrar || "Renew")}</a>`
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
    const expiryCell = `<span class="expiry-date">${dateFormatter.format(new Date(`${domain.expiryDate}T00:00:00Z`))}</span>${registrationExpiryNote}${applyDetectedExpiry}`;
    const actions = `<div class="row-actions">${domain.canManage ? `<button class="row-action" type="button" data-check-registration-expiry="${escapeHtml(domain.id)}">Check expiry</button><button class="row-action" type="button" data-edit="${escapeHtml(domain.id)}">Edit</button><button class="row-action" type="button" data-renew="${escapeHtml(domain.id)}">Renew</button><button class="row-action delete" type="button" data-delete="${escapeHtml(domain.id)}" aria-label="Remove ${escapeHtml(domain.name)}">Remove</button>` : ""}<button class="row-action" type="button" data-history="${escapeHtml(domain.id)}">History</button></div>`;
    return `<tr>
      <td class="select-column">${domain.canManage ? `<input class="domain-select" type="checkbox" data-select-domain="${escapeHtml(domain.id)}" aria-label="Select ${escapeHtml(domain.name)}" ${state.selectedIds.has(domain.id) ? "checked" : ""}>` : ""}</td>
      <td><div class="domain-cell"><span class="domain-favicon">${escapeHtml(domain.name[0].toUpperCase())}</span><span class="domain-name"><strong>${escapeHtml(domain.name)}</strong>${note}</span></div></td>
      <td>${registrar}</td>
      <td>${expiryCell}</td>
      <td><span class="time-badge ${tone}">${days < 0 ? "!" : "◷"} ${escapeHtml(relativeTime(days))}</span></td>
      <td><span class="renewal-price">${currencyFormatter().format(domain.price)}</span></td>
      <td><span class="auto-renew-status ${autoRenew[1]}">${autoRenew[0]}</span></td>
      <td>${sslStatus}</td>
      <td>${actions}</td>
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
  $("#breadcrumb-current").textContent = section === "domains" ? "My domains" : "Overview";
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
  $("#email-status").textContent = settings.email.configured ? "Configuration ready" : "Not configured";
  $("#telegram-status").textContent = settings.telegram.configured ? "Configuration ready" : "Not configured";
  $("#email-status").classList.toggle("configured", settings.email.configured);
  $("#telegram-status").classList.toggle("configured", settings.telegram.configured);
  $("#reminder-options").innerHTML = REMINDER_DAYS.map((days) => `
    <label class="reminder-option"><input name="reminders" type="checkbox" value="${days}" ${settings.reminders.includes(days) ? "checked" : ""}><span>${days === 0 ? "Expiry day" : `${days} days`}</span></label>
  `).join("");
  updateChannelFields();
}

function updateChannelFields() {
  $$(".channel-card").forEach((card) => {
    const enabled = $("input[type=checkbox]", card).checked;
    $(".channel-fields", card).hidden = !enabled;
  });
}

function settingsPayload(form) {
  return {
    reminders: $$('input[name="reminders"]:checked', form).map((input) => Number(input.value)),
    currency: form.elements.currency.value,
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
  };
}

function openSettings() {
  if (!state.user?.canManageUsers || !state.settings) return;
  setFormError("#settings-error", "");
  $("#settings-success").classList.add("hidden");
  populateSettings();
  $("#settings-dialog").showModal();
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
      ? "Main admin"
      : Object.entries(user.groupRoles).map(([groupId, role]) => {
        const group = state.groups.find((item) => item.id === groupId);
        return group ? `${group.name} · ${role}` : "";
      }).filter(Boolean).join(", ") || "No group access";
    const actions = user.role === "admin"
      ? '<span class="management-tag">Protected</span>'
      : `<div class="management-actions"><button type="button" class="row-action" data-user-edit="${escapeHtml(user.id)}">Edit</button><button type="button" class="row-action delete" data-user-remove="${escapeHtml(user.id)}">Remove</button></div>`;
    return `<div class="management-row">
      <span class="management-avatar">${escapeHtml(user.username[0].toUpperCase())}</span>
      <span class="management-copy"><strong>${escapeHtml(user.username)}${user.enabled ? "" : ' <span class="disabled-label">Disabled</span>'}</strong><small>${escapeHtml(access)}</small></span>
      ${actions}
    </div>`;
  }).join("") || '<p class="field-hint">No users yet.</p>';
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
  $("#user-password-hint").textContent = user
    ? "Leave the password blank to keep it unchanged; a new password must be at least 14 characters."
    : "Set an initial password; users can change it in account settings.";
  $("#user-save-button").textContent = user ? "Save user" : "Add user";
  renderUserGroupOptions(user?.groupRoles || {});
}

async function openUsers() {
  $("#account-dialog").close();
  state.users = await api("/api/users");
  resetUserForm();
  renderUsers();
  $("#users-dialog").showModal();
}

function renderGroups() {
  $("#group-list").innerHTML = state.groups.map((group) => `
    <div class="management-row">
      <span class="management-avatar group-avatar">◎</span>
      <span class="management-copy"><strong>${escapeHtml(group.name)}</strong><small>${state.domains.filter((domain) => domain.groupIds.includes(group.id)).length} visible domain(s)</small></span>
      <div class="management-actions"><button type="button" class="row-action" data-group-edit="${escapeHtml(group.id)}">Edit</button><button type="button" class="row-action delete" data-group-remove="${escapeHtml(group.id)}">Remove</button></div>
    </div>
  `).join("") || '<p class="field-hint">No groups yet. Add one to start assigning domain access.</p>';
}

async function openGroups() {
  $("#account-dialog").close();
  setFormError("#group-error", "");
  $("#group-form").reset();
  $("#group-form").elements.id.value = "";
  $("#group-save-button").textContent = "Add group";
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
  $("#renewal-domain-name").textContent = domain.name;
  $("#renewal-dialog").showModal();
}

function openRenewalHistory(domain) {
  $("#renewal-history-domain").textContent = domain.name;
  const renewals = [...(domain.renewalHistory || [])].sort((a, b) => b.renewedOn.localeCompare(a.renewedOn));
  $("#renewal-history-list").innerHTML = renewals.map((renewal) => `
    <div class="management-row">
      <span class="management-avatar group-avatar">↻</span>
      <span class="management-copy"><strong>${escapeHtml(dateFormatter.format(new Date(`${renewal.renewedOn}T00:00:00Z`)))} · ${currencyFormatter().format(renewal.cost)}</strong>
      <small>${escapeHtml(renewal.previousExpiryDate)} → ${escapeHtml(renewal.newExpiryDate)}${renewal.note ? ` · ${escapeHtml(renewal.note)}` : ""}</small>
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
$("#empty-add-button").addEventListener("click", () => openDomainDialog());
$("#settings-button").addEventListener("click", openSettings);
$("#sidebar-settings").addEventListener("click", openSettings);
$("#footer-settings").addEventListener("click", openSettings);
$("#account-side-button").addEventListener("click", () => $("#account-dialog").showModal());
$("#account-button").addEventListener("click", () => $("#account-dialog").showModal());
$("#account-signout-button").addEventListener("click", signOut);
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
  if (autoRenew !== "unchanged") input.autoRenew = autoRenew === "null" ? null : autoRenew === "true";
  if (registrar) input.registrar = registrar;
  if (Object.keys(input).length === 1) {
    showToast("Choose an auto-renew value or enter a registrar.");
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

$("#group-cancel-button").addEventListener("click", () => {
  $("#group-form").reset();
  $("#group-form").elements.id.value = "";
  $("#group-save-button").textContent = "Add group";
  setFormError("#group-error", "");
});

$("#group-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const id = form.elements.id.value;
  $("#group-save-button").disabled = true;
  setFormError("#group-error", "");
  try {
    await api(id ? `/api/groups/${encodeURIComponent(id)}` : "/api/groups", {
      method: id ? "PUT" : "POST",
      body: JSON.stringify({ name: form.elements.name.value }),
    });
    await loadState();
    renderGroups();
    form.reset();
    form.elements.id.value = "";
    $("#group-save-button").textContent = "Add group";
    showToast(id ? "Group updated." : "Group added.");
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
    $("#group-form").elements.id.value = group.id;
    $("#group-form").elements.name.value = group.name;
    $("#group-save-button").textContent = "Save group";
    setFormError("#group-error", "");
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
      }),
    });
    form.elements.password.value = "";
    $("#auth-dialog").close();
    await loadState();
    showToast("Signed in.");
  } catch (error) {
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
  if (deleteButton) {
    const domain = state.domains.find((item) => item.id === deleteButton.dataset.delete);
    $("#delete-domain-name").textContent = domain.name;
    $("#delete-form").elements.id.value = domain.id;
    $("#delete-dialog").showModal();
  }
});

$("#domain-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const id = form.elements.id.value;
  const input = {
    name: form.elements.name.value,
    expiryDate: form.elements.expiryDate.value,
    price: form.elements.price.value,
    notes: form.elements.notes.value,
    registrar: form.elements.registrar.value,
    renewalUrl: form.elements.renewalUrl.value,
    responsible: form.elements.responsible.value,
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

$$('.channel-heading input[type="checkbox"]').forEach((input) => input.addEventListener("change", updateChannelFields));

api("/api/auth/status")
  .then((result) => result.authenticated ? loadState() : showLogin())
  .catch((error) => {
    $("#empty-state").classList.add("hidden");
    showToast(`Could not connect to the server: ${error.message}`);
  });
