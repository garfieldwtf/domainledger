const REMINDER_DAYS = [30, 15, 10, 5, 3, 1, 0];
const state = { domains: [], settings: null, history: [], groups: [], users: [], user: null, currency: "USD", query: "" };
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
  const sortedDomains = [...state.domains].sort((first, second) => first.expiryDate.localeCompare(second.expiryDate));
  const filtered = sortedDomains.filter((domain) => domain.name.includes(state.query.toLowerCase()));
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
    const details = [domain.notes, domain.groupNames?.length ? `Groups: ${domain.groupNames.join(", ")}` : ""].filter(Boolean);
    const note = details.length ? `<small>${escapeHtml(details.join(" · "))}</small>` : "";
    const actions = domain.canManage
      ? `<div class="row-actions"><button class="row-action" type="button" data-edit="${domain.id}">Edit</button><button class="row-action delete" type="button" data-delete="${domain.id}" aria-label="Remove ${escapeHtml(domain.name)}">Remove</button></div>`
      : "";
    return `<tr>
      <td><div class="domain-cell"><span class="domain-favicon">${escapeHtml(domain.name[0].toUpperCase())}</span><span class="domain-name"><strong>${escapeHtml(domain.name)}</strong>${note}</span></div></td>
      <td><span class="expiry-date">${dateFormatter.format(new Date(`${domain.expiryDate}T00:00:00Z`))}</span></td>
      <td><span class="time-badge ${tone}">${days < 0 ? "!" : "◷"} ${escapeHtml(relativeTime(days))}</span></td>
      <td><span class="renewal-price">${currencyFormatter().format(domain.price)}</span></td>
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
  state.domains = result.domains;
  state.settings = result.settings;
  state.history = result.history;
  state.currency = result.settings?.currency || "USD";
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
  if (editButton) {
    openDomainDialog(state.domains.find((domain) => domain.id === editButton.dataset.edit));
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
  } catch (error) {
    setFormError("#domain-error", error.message);
  } finally {
    $("#domain-save-button").disabled = false;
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
