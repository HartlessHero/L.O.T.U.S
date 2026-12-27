"use strict";

const state = {
  csrf: "",
  session: false,
  items: [],
  agents: [],
  policies: [],
  grants: [],
  groups: [],
  assets: [],
  assetGroups: [],
  credentialGroups: [],
  agentGroups: [],
  enrollments: [],
  proposals: [],
  pendingProposalCount: 0,
  proposalFilter: "pending",
  seasons: [],
  groupSeasons: [],
  backups: null,
  events: [],
  eventNextBefore: null,
  eventView: localStorage.getItem("lotus.eventView") === "list" ? "list" : "bloom",
  tls: null,
  gui: null,
  update: null,
  updateStatus: null,
  updateBusy: false,
  updateSessionChecked: false,
  updateDismissedVersion: "",
  installResult: null,
  selected: null,
  selectedEnvironment: null,
  selectedAgentTree: null,
  selectedAsset: null,
  graftLayouts: {},
  graftOrders: {},
  expandedGraftGroups: new Set(),
  pendingGraftMember: null,
  pendingInventoryMove: null,
  status: null,
};

let pendingEnrollment = null;
let selectedProposalId = null;
const selectedProposalIds = new Set();
let selectedCredentialGroup = null;
let editingCredentialGroup = null;
let editingGroup = null;
let groupSheetMode = "graft";
let editingItem = null;
let editingAsset = null;
let editingAssetGroup = null;
let activeAgentSheetId = null;
let activeAgentEditId = null;
let agentEditSheetReturnFocus = null;
let groupDraftItems = new Set();
let groupDraftAgents = new Set();
let groupDraftAgentGroups = new Set();
let groupDraftAssets = new Set();
let groupDraftAssetGroups = new Set();
let groupDraftCredentialGroups = new Set();
let groupSheetReturnFocus = null;
let agentSheetReturnFocus = null;
let pendingCredentialGroupId = null;
let pendingAssetGroupId = null;
let pendingAgentGroupId = null;

const ENV_FOCUS_ORDER_KEY = "lotus.environment.order.v1";
let envFocusOrder = loadEnvFocusOrder();
const ENV_FOCUS_INDENT_KEY = "lotus.environment.indent.v1";
let envFocusIndent = loadEnvFocusIndent();
const ENV_FOCUS_PARENT_KEY = "lotus.environment.parent.v1";
let envFocusParents = loadEnvFocusParents();
let graftLayoutGroup = null;
let graftLayoutsLoaded = false;
let graftLayoutSaveTimer = null;
let graftUndoStack = [];
let graftRedoStack = [];
let envFocusDragging = null;
let renderingGraft = false;
const ENV_LENS_KEY = "lotus.environment.lens.v1";
let environmentLens = loadEnvironmentLens();

function loadEnvironmentLens() {
  return "all";
}

function setEnvironmentLens(lens) {
  if (!["agents", "assets", "credentials", "all"].includes(lens)) return;
  environmentLens = lens;
  try {
    localStorage.setItem(ENV_LENS_KEY, lens);
  } catch {
    // Storage can be disabled; the lens still applies for this session.
  }
  state.selectedEnvironment = environmentSelectionForLens(lens);
  renderEnvironmentFocus();
}

function loadEnvFocusOrder() {
  try {
    const parsed = JSON.parse(localStorage.getItem(ENV_FOCUS_ORDER_KEY) || "{}");
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function saveEnvFocusOrder() {
  try {
    localStorage.setItem(ENV_FOCUS_ORDER_KEY, JSON.stringify(envFocusOrder));
  } catch {
    // Storage can be disabled; ordering still works for this session.
  }
  queueGraftLayoutSave();
}

function loadEnvFocusIndent() {
  try {
    const parsed = JSON.parse(localStorage.getItem(ENV_FOCUS_INDENT_KEY) || "{}");
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function saveEnvFocusIndent() {
  try {
    localStorage.setItem(ENV_FOCUS_INDENT_KEY, JSON.stringify(envFocusIndent));
  } catch {
    // Storage can be disabled; indentation still works for this session.
  }
}

function loadEnvFocusParents() {
  try {
    const parsed = JSON.parse(localStorage.getItem(ENV_FOCUS_PARENT_KEY) || "{}");
    return sanitizeEnvFocusParents(parsed && typeof parsed === "object" ? parsed : {});
  } catch {
    return {};
  }
}

function sanitizeEnvFocusParents(entries) {
  const clean = {};
  for (const [key, parentKey] of Object.entries(entries || {})) {
    if (typeof key !== "string" || typeof parentKey !== "string" || !key.includes(":") || !parentKey.includes(":")) continue;
    if (key === parentKey) continue;
    clean[key] = parentKey;
  }
  for (const key of Object.keys(clean)) {
    const seen = new Set();
    let cursor = key;
    while (clean[cursor]) {
      if (seen.has(cursor)) {
        delete clean[key];
        break;
      }
      seen.add(cursor);
      cursor = clean[cursor];
    }
  }
  return clean;
}

function saveEnvFocusParents() {
  try {
    localStorage.setItem(ENV_FOCUS_PARENT_KEY, JSON.stringify(envFocusParents));
  } catch {
    // Storage can be disabled; hierarchy still works for this session.
  }
  queueGraftLayoutSave();
}

function graftLayoutPayload() {
  return Object.entries(envFocusParents).map(([key, parentKey], position) => {
    const separator = key.indexOf(":");
    const parentSeparator = parentKey.indexOf(":");
    return {
      node_kind: key.slice(0, separator),
      node_id: key.slice(separator + 1),
      parent_kind: parentKey.slice(0, parentSeparator),
      parent_id: parentKey.slice(parentSeparator + 1),
      position,
    };
  });
}

function applyGraftLayout(groupId) {
  if (!groupId || graftLayoutGroup === groupId) return;
  if (!graftLayoutsLoaded) return;
  const wasUnset = graftLayoutGroup === null;
  graftLayoutGroup = groupId;
  const entries = state.graftLayouts?.[groupId] || [];
  const hasLocal = Object.keys(envFocusParents).length > 0 || Object.keys(envFocusOrder).length > 0;
  if (wasUnset && !entries.length && hasLocal) {
    state.graftLayouts[groupId] = graftLayoutPayload();
    state.graftOrders[groupId] = envFocusOrder;
    saveEnvFocusParents();
    return;
  }
  envFocusParents = {};
  for (const entry of entries) {
    envFocusParents[focusNodeKey(entry.node_kind, entry.node_id)] =
      focusNodeKey(entry.parent_kind, entry.parent_id);
  }
  envFocusParents = sanitizeEnvFocusParents(envFocusParents);
  envFocusOrder = state.graftOrders?.[groupId] || {};
}

function queueGraftLayoutSave() {
  const groupId = state.selectedEnvironment?.kind === "group"
    ? state.selectedEnvironment.id
    : graftLayoutGroup;
  if (!groupId) return;
  const entries = graftLayoutPayload();
  state.graftLayouts[groupId] = entries;
  state.graftOrders[groupId] = envFocusOrder;
  clearTimeout(graftLayoutSaveTimer);
  graftLayoutSaveTimer = setTimeout(() => {
    api(`/api/groups/${groupId}/layout`, {
      method: "POST",
      body: JSON.stringify({ entries, order: envFocusOrder }),
    }).catch((error) => message(error.message, "error"));
  }, 250);
}

function snapshotFocusParents() {
  return JSON.parse(JSON.stringify(envFocusParents));
}

function updateGraftHistoryButtons() {
  const undo = el("graft-undo");
  const redo = el("graft-redo");
  if (undo) undo.disabled = graftUndoStack.length === 0;
  if (redo) redo.disabled = graftRedoStack.length === 0;
}

function recordFocusHistory(before) {
  graftUndoStack.push(before);
  if (graftUndoStack.length > 50) graftUndoStack.shift();
  graftRedoStack = [];
  updateGraftHistoryButtons();
}

function undoGraftHierarchy() {
  if (!graftUndoStack.length) return;
  graftRedoStack.push(snapshotFocusParents());
  envFocusParents = graftUndoStack.pop();
  saveEnvFocusParents();
  renderEnvironmentFocus();
  updateGraftHistoryButtons();
  message("Undid the last hierarchy change.");
}

function redoGraftHierarchy() {
  if (!graftRedoStack.length) return;
  graftUndoStack.push(snapshotFocusParents());
  envFocusParents = graftRedoStack.pop();
  saveEnvFocusParents();
  renderEnvironmentFocus();
  updateGraftHistoryButtons();
  message("Redid the hierarchy change.");
}

function focusNodeKey(kind, id) {
  return `${kind}:${id}`;
}

function ensureFocusChildList(li) {
  let list = li.querySelector(":scope > ul");
  if (!list) {
    list = document.createElement("ul");
    list.className = "env-focus-children";
    li.append(list);
  } else {
    list.classList.add("env-focus-children");
  }
  const caret = li.querySelector(":scope > .env-focus-node > .env-focus-caret");
  if (caret) {
    caret.classList.remove("empty");
    caret.textContent = "▾";
    caret.setAttribute("aria-label", "Collapse branch");
    if (caret.dataset.branchWired !== "1") {
      caret.dataset.branchWired = "1";
      caret.addEventListener("click", (event) => {
        event.stopPropagation();
        const open = list.hidden;
        list.hidden = !open;
        caret.textContent = open ? "▾" : "▸";
        caret.setAttribute("aria-label", open ? "Collapse branch" : "Expand branch");
      });
    }
  }
  li.classList.add("env-focus-has-children");
  return list;
}

function setFocusIndent(li, kind, id, delta) {
  const key = focusNodeKey(kind, id);
  const before = snapshotFocusParents();
  if (li.dataset.policyRoot === "1") {
    message("Policy roots stay at the top level.", "error");
    return;
  }
  if (delta > 0) {
    let parentLi = li.previousElementSibling;
    while (parentLi && !parentLi.classList.contains("env-focus-item")) parentLi = parentLi.previousElementSibling;
    if (!parentLi) {
      message("There is no row above this one to nest it under.", "error");
      return;
    }
    const parentKey = focusNodeKey(parentLi.dataset.kind, parentLi.dataset.nodeId);
    if (parentKey === key || parentLi.contains(li) || li.contains(parentLi)) return;
    if (focusDescendantKeys(key).includes(parentKey)) {
      message("That row is already inside this branch.", "error");
      return;
    }
    const childList = ensureFocusChildList(parentLi);
    childList.hidden = false;
    state.expandedGraftGroups.add(parentKey);
    if (focusBranchStartsClosed(parentLi)) state.expandedGraftGroups.add(parentKey);
    const caret = parentLi.querySelector(":scope > .env-focus-node > .env-focus-caret");
    if (caret) {
      caret.textContent = "▾";
      caret.setAttribute("aria-label", "Collapse branch");
    }
    childList.append(li);
    envFocusParents[key] = parentKey;
    saveEnvFocusParents();
    recordFocusHistory(before);
    applyNestedMembership(kind, id, parentLi.dataset.kind, parentLi.dataset.nodeId);
    message(`Nested ${li.dataset.label || "item"} under ${parentLi.dataset.label || "the row above"}.`);
    return;
  }
  const parentLi = li.parentElement.closest("li.env-focus-item");
  if (!parentLi) {
    message("Already at the top level.");
    return;
  }
  const parentList = parentLi.parentElement;
  parentList.insertBefore(li, parentLi.nextSibling);
  delete envFocusParents[key];
  saveEnvFocusParents();
  recordFocusHistory(before);
  if (!parentLi.querySelector(":scope > ul.env-focus-children li")) {
    parentLi.querySelector(":scope > ul.env-focus-children")?.remove();
    const caret = parentLi.querySelector(":scope > .env-focus-node > .env-focus-caret");
    if (caret) {
      caret.textContent = "";
      caret.classList.add("empty");
      caret.dataset.branchWired = "";
    }
    parentLi.classList.remove("env-focus-has-children");
  }
  message(`Moved ${li.dataset.label || "item"} out one level.`);
}

function applyFocusHierarchy(container) {
  const nodes = new Map();
  for (const li of container.querySelectorAll("li.env-focus-item")) {
    nodes.set(focusNodeKey(li.dataset.kind, li.dataset.nodeId), li);
  }
  for (const [key, parentKey] of Object.entries(envFocusParents)) {
    const li = nodes.get(key);
    const parentLi = nodes.get(parentKey);
    if (!li || !parentLi || li === parentLi) continue;
    if (parentLi.contains(li) || li.contains(parentLi)) continue;
    ensureFocusChildList(parentLi).append(li);
  }
}

const el = (id) => document.getElementById(id);

const show = (id, visible) => {
  el(id).hidden = !visible;
};

function setSidebarCollapsed(collapsed) {
  el("vault-view").classList.toggle("sidebar-collapsed", collapsed);
  const button = el("sidebar-toggle");
  button.setAttribute("aria-expanded", collapsed ? "false" : "true");
  button.setAttribute("aria-label", collapsed ? "Expand menu" : "Collapse menu");
  button.title = collapsed ? "Expand menu" : "Collapse menu";
  try {
    localStorage.setItem("lotus.sidebar", collapsed ? "collapsed" : "expanded");
  } catch {
    // Storage can be disabled; the control still works for this session.
  }
}

function initSidebar() {
  let collapsed = true;
  try {
    collapsed = localStorage.getItem("lotus.sidebar") !== "expanded";
  } catch {
    collapsed = true;
  }
  setSidebarCollapsed(collapsed);
}

el("sidebar-toggle").addEventListener("click", () => {
  setSidebarCollapsed(!el("vault-view").classList.contains("sidebar-collapsed"));
});
initSidebar();

const TAB_TITLES = {
  environment: "Graft",
  credentials: "Credentials",
  assets: "Assets",
  agents: "Agents",
  proposals: "Proposals",
  schedules: "Schedules",
  requests: "Requests",
  activity: "Activity",
  backups: "Backups",
  settings: "Settings",
};

const TAB_SUBTITLES = {
  environment: "Manage access groups and see exactly what each agent can reach.",
  credentials: "Build and organize the credential inventory. Align in Graft.",
  assets: "Build the asset inventory. Align credentials in Graft.",
  agents: "Build the agent inventory. Manage access in Graft.",
  proposals: "Review proposed changes and prior decisions.",
  schedules: "Control when agents and groups may act.",
  requests: "One-time grants and narrow proxy routes.",
  activity: "Every vault change, request, and decision.",
  backups: "Encrypted vault and audit-chain snapshots.",
  settings: "Updates, remote access and security configuration.",
};

const ACTION_LABELS = {
  "vault.created": "created the vault",
  "vault.unlock": "unlocked the vault",
  "vault.lock": "locked the vault",
  "item.create": "added a credential",
  "item.update": "edited a credential",
  "item.delete": "deleted a credential",
  "item.reveal": "revealed a secret",
  "item.metadata_read": "read credential metadata",
  "item.assets": "changed credential targets",
  "exec.request": "used brokered SSH",
  "agent.enroll": "added an agent",
  "agent.update": "renamed an agent",
  "agent.disable": "disabled an agent",
  "agent.enable": "enabled an agent",
  "agent.revoke": "revoked an agent",
  "agent.delete": "deleted an agent",
  "agent.autoprune": "auto-deleted an agent",
  "agent.seed_claim": "an agent claimed its seed",
  "season.set": "set an access schedule",
  "season.delete": "cleared an access schedule",
  "tls.enable": "turned on remote access",
  "tls.disable": "turned off remote access",
  "group.create": "created an access group",
  "group.update": "edited an access group",
  "group.delete": "deleted an access group",
  "group.apply": "applied group access",
  "asset.group.create": "created an asset group",
  "asset.group.update": "edited an asset group",
  "asset.group.delete": "deleted an asset group",
  "credential.group.create": "created a credential group",
  "credential.group.update": "edited a credential group",
  "credential.group.delete": "deleted a credential group",
  "policy.create": "created a proxy route",
  "policy.update": "edited a proxy route",
  "policy.delete": "deleted a proxy route",
  "grant.request": "requested a grant",
  "grant.issue": "issued a grant",
  "grant.redeem": "redeemed a grant",
  "grant.approve": "approved a grant",
  "grant.deny": "denied a grant",
  "grant.revoke": "revoked a grant",
  "proxy.request": "requested a proxy call",
  "proxy.route": "stood up an automatic proxy route",
  "proxy.allow": "allowed a proxy call",
  "proxy.deny": "denied a proxy call",
  "proposal.create": "staged a proposal",
  "proposal.withdraw": "withdrew a proposal",
  "proposal.approve": "approved a proposal",
  "proposal.apply": "applied a proposal",
  "proposal.reject": "rejected a proposal",
  "proposal.delete": "moved a proposal to Deleted",
  "update.install": "installed a verified update",
};

function activateTab(name) {
  const title = TAB_TITLES[name] ? name : "environment";
  state.pendingInventoryMove = null;
  for (const button of document.querySelectorAll("[data-tab]")) {
    button.setAttribute("aria-selected", button.dataset.tab === title ? "true" : "false");
  }
  for (const panel of document.querySelectorAll(".tab-panel")) {
    panel.hidden = panel.id !== `tab-${title}`;
  }
  el("tab-title").textContent = TAB_TITLES[title];
  const subtitle = el("tab-subtitle");
  if (subtitle) subtitle.textContent = TAB_SUBTITLES[title] || "";
  const pageActions = {
    environment: [
      "env-focus-add-credential",
      "env-focus-new-agent",
      "env-focus-new-asset",
    ],
    credentials: ["credential-add", "credential-new-group"],
    agents: ["agent-add", "agent-new-group"],
    assets: ["asset-focus-new-asset", "asset-new-group"],
  };
  const visibleActions = new Set(pageActions[title] || []);
  for (const button of document.querySelectorAll("#page-actions button")) {
    button.hidden = !visibleActions.has(button.id);
  }
  if (title === "environment") {
    renderEnvironmentFocus();
  }
  if (title === "activity") {
    loadEvents().catch((error) => message(error.message, "error"));
  } else if (title === "proposals") {
    renderProposals();
    refreshProposals();
  } else {
    bloomStop();
  }
}

for (const button of document.querySelectorAll("[data-tab]")) {
  button.addEventListener("click", () => activateTab(button.dataset.tab));
}

const tabButtons = [...document.querySelectorAll("[data-tab]")];
for (const [index, button] of tabButtons.entries()) {
  button.tabIndex = button.getAttribute("aria-selected") === "true" ? 0 : -1;
  button.addEventListener("keydown", (event) => {
    const key = event.key;
    if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(key)) return;
    event.preventDefault();
    const nextIndex =
      key === "Home"
        ? 0
        : key === "End"
          ? tabButtons.length - 1
          : (index + (key === "ArrowRight" ? 1 : -1) + tabButtons.length) %
            tabButtons.length;
    const next = tabButtons[nextIndex];
    activateTab(next.dataset.tab);
    next.focus();
    next.tabIndex = 0;
    for (const other of tabButtons) {
      if (other !== next) other.tabIndex = -1;
    }
  });
}
for (const button of tabButtons) {
  button.addEventListener("click", () => {
    for (const other of tabButtons) other.tabIndex = other === button ? 0 : -1;
  });
}

let messageTimer = null;
let secretTimer = null;
let revealedItem = null;
let recoveryPhrase = "";
let recoveryChecks = [];

const message = (text, kind = "info") => {
  const toast = el("message");
  const content = el("message-text");
  if (!text) {
    toast.hidden = true;
    return;
  }
  content.textContent = text;
  toast.dataset.kind = kind;
  toast.hidden = false;
  clearTimeout(messageTimer);
  messageTimer = setTimeout(() => {
    toast.hidden = true;
  }, kind === "error" ? 8000 : 5000);
};

el("message-close").addEventListener("click", () => {
  el("message").hidden = true;
});

function wirePasswordToggle(buttonId, inputId) {
  const button = el(buttonId);
  const input = el(inputId);
  if (!button || !input) return;
  button.addEventListener("click", () => {
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    button.textContent = showing ? "Show" : "Hide";
    button.setAttribute("aria-pressed", showing ? "false" : "true");
  });
}

wirePasswordToggle("toggle-setup-passphrase", "setup-passphrase");
wirePasswordToggle("toggle-unlock-passphrase", "unlock-passphrase");

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body !== undefined) {
    headers.set("Content-Type", "application/json");
  }
  if (state.csrf) {
    headers.set("X-Lotus-CSRF", state.csrf);
  }
  const response = await fetch(path, {
    ...options,
    headers,
    credentials: "same-origin",
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error || `request failed (${response.status})`);
    error.status = response.status;
    throw error;
  }
  return data;
}

function renderAccessLabel() {
  const label = el("access-label");
  if (!label) return;
  const host = (window.location.hostname || "").replace(/^\[|\]$/g, "");
  const local = host === "127.0.0.1" || host === "::1" || host === "localhost";
  const endpoint = state.gui && state.gui.enabled ? state.gui.endpoint : "";
  label.textContent = endpoint
    ? `Network · ${endpoint}`
    : local
      ? "Local only · 127.0.0.1"
      : `Network · ${window.location.host}`;
}

async function refreshStatus({ full = true } = {}) {
  const status = await api("/api/status");
  const previous = state.status;
  state.status = status;
  if (status.locked) {
    state.csrf = status.login_csrf;
    state.session = false;
    closeGroupSheet();
    closeAgentSheet();
  }
  if (!status.locked && !state.session) {
    try {
      const session = await api("/api/session");
      state.csrf = session.csrf_token;
      state.session = true;
    } catch {
      state.csrf = status.login_csrf;
      state.session = false;
    }
  }
  const needsSession = status.initialized && !status.locked && !state.session;
  renderAccessLabel();
  el("version-label").textContent = `v${status.version}`;
  el("status-pill").textContent = status.locked ? "locked" : "unlocked";
  el("status-pill").className = `pill ${status.locked ? "locked" : "unlocked"}`;

  show("setup-view", !status.initialized);
  show("unlock-view", status.initialized && (status.locked || needsSession));
  show("vault-view", status.initialized && !status.locked && !needsSession);
  if (!el("setup-view").hidden) {
    el("setup-passphrase").focus();
  } else if (!el("unlock-view").hidden) {
    el("unlock-passphrase").focus();
  }
  if (needsSession) {
    el("unlock-hint").textContent =
      "The vault was unlocked by an agent. Enter the passphrase to open this management session.";
  } else {
    el("unlock-hint").textContent =
      "The vault is locked. Nothing is served until it is unlocked.";
  }
  if (status.initialized && !status.locked && !needsSession
    && (full || !previous || previous.locked || !previous.initialized)) {
    await loadItems();
    await loadManagement();
    await loadTlsStatus();
    await loadGuiStatus();
    if (!state.updateSessionChecked) {
      state.updateSessionChecked = true;
      loadUpdateStatus({ check: true }).catch(() => {});
    }
  } else if (status.initialized && !status.locked && state.session) {
    await refreshPendingProposalCount();
  }
  if (!status.initialized || status.locked || needsSession) {
    state.updateSessionChecked = false;
    state.updateStatus = null;
    state.installResult = null;
    state.updateBusy = false;
    state.updateDismissedVersion = "";
    state.pendingProposalCount = 0;
    renderProposalBadge();
    renderUpdateBanner();
  }
  return status;
}

async function loadItems() {
  const data = await api("/api/items");
  state.items = data.items || [];
  renderItems();
  renderAlignments();
}

function credentialGroupById(id) {
  return state.credentialGroups.find((group) => group.id === id) || null;
}

function agentGroupById(id) {
  return state.agentGroups.find((group) => group.id === id) || null;
}

function agentGroupsForAgent(agentId) {
  return state.agentGroups.filter((group) => group.agent_ids.includes(agentId));
}

function inventoryTools(node) {
  let tools = node.querySelector(".env-focus-tools");
  if (!tools) {
    tools = document.createElement("div");
    tools.className = "env-focus-tools";
    node.append(tools);
  }
  return tools;
}

function appendInventoryTool(node, className, title, ariaLabel, svg, handler, toolsEl = null) {
  const tools = toolsEl || inventoryTools(node);
  const button = focusToolButton(className, title, ariaLabel, svg);
  button.addEventListener("click", (event) => {
    event.stopPropagation();
    handler(event);
  });
  tools.append(button);
  return button;
}

function copyName(name) {
  const base = (name || "Untitled").trim() || "Untitled";
  const suffix = " (copy)";
  return `${base.slice(0, 128 - suffix.length)}${suffix}`;
}

async function duplicateCredential(id) {
  const source = itemById(id);
  if (!source) return;
  const data = await api(`/api/items/${id}/reveal`, { method: "POST" });
  const item = data.item;
  const name = copyName(source.name || item.name);
  const created = await api("/api/items", {
    method: "POST",
    body: JSON.stringify({
      type: item.type,
      name,
      username: item.username || null,
      url: item.url || null,
      notes: item.notes || null,
      secret: data.secret,
      public_key: item.public_key || null,
      header: item.header || null,
      prefix: item.prefix || null,
      fields: item.fields || {},
    }),
  });
  await loadItems();
  await loadManagement();
  await selectItem(created.id);
  message(`Copied credential to “${name}”.`);
}

async function duplicateCredentialGroup(id) {
  const group = credentialGroupById(id);
  if (!group) return;
  const name = copyName(group.name);
  const saved = await api("/api/credential-groups", {
    method: "POST",
    body: JSON.stringify({
      name,
      description: group.description || null,
      item_ids: [...group.item_ids],
    }),
  });
  selectedCredentialGroup = saved.credential_group?.id || null;
  state.selected = null;
  await loadManagement();
  message(`Copied credential group to “${name}”.`);
}

async function duplicateAsset(id) {
  const asset = assetById(id);
  if (!asset) return;
  resetAssetForm();
  el("asset-name").value = copyName(asset.name);
  el("asset-kind").value = asset.kind === "domain" ? "domain" : "network";
  el("asset-address").value = "";
  el("asset-port").value = "0";
  el("asset-allow-private").checked = Boolean(asset.allow_private);
  el("asset-notes").value = asset.notes || "";
  el("asset-form-title").textContent = "Copy asset";
  el("asset-sheet-meta").textContent = "Enter a new address for the copy.";
  el("asset-submit").textContent = "Add asset";
  syncAssetFields();
  openAssetSheet();
  message("Enter a new address for the copied asset.");
}

async function duplicateAssetGroup(id) {
  const group = assetGroupById(id);
  if (!group) return;
  const name = copyName(group.name);
  const saved = await api("/api/asset-groups", {
    method: "POST",
    body: JSON.stringify({
      name,
      description: group.description || null,
      asset_ids: [...group.asset_ids],
    }),
  });
  state.selectedAsset = { kind: "assetgroup", id: saved.asset_group?.id };
  await loadManagement();
  message(`Copied asset group to “${name}”.`);
}

async function duplicateAgent(id) {
  const agent = agentById(id);
  if (!agent) return;
  const name = copyName(agent.name);
  const saved = await api("/api/agents", {
    method: "POST",
    body: JSON.stringify({ name, public_key: agent.public_key }),
  });
  state.selectedAgentTree = { kind: "agent", id: saved.id };
  await loadManagement();
  message(`Copied agent record to “${name}” (same public key).`);
}

async function duplicateAgentGroup(id) {
  const group = agentGroupById(id);
  if (!group) return;
  const name = copyName(group.name);
  const saved = await api("/api/agent-groups", {
    method: "POST",
    body: JSON.stringify({
      name,
      description: group.description || null,
      agent_ids: [...group.agent_ids],
    }),
  });
  state.selectedAgentTree = { kind: "group", id: saved.agent_group?.id };
  await loadManagement();
  message(`Copied agent group to “${name}”.`);
}

async function duplicateInventory(kind, id) {
  if (kind === "credential") return duplicateCredential(id);
  if (kind === "credentialgroup") return duplicateCredentialGroup(id);
  if (kind === "asset") return duplicateAsset(id);
  if (kind === "assetgroup") return duplicateAssetGroup(id);
  if (kind === "agent") return duplicateAgent(id);
  if (kind === "group" || kind === "agentgroup") return duplicateAgentGroup(id);
}

function appendInventoryCopy(node, kind, id, title, toolsEl = null) {
  appendInventoryTool(
    node,
    "copy-inventory-item",
    `Copy ${title}`,
    `Copy ${title}`,
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>',
    () => duplicateInventory(kind, id).catch((error) => message(error.message, "error")),
    toolsEl,
  );
}

function appendInventoryGroupAdd(node, groupKind, groupId, title, toolsEl = null) {
  const noun = groupKind === "credentialgroup"
    ? "credential"
    : groupKind === "assetgroup"
      ? "asset"
      : "agent";
  appendInventoryTool(
    node,
    "add-inventory-item",
    `Add a new ${noun} to ${title}`,
    `Add a new ${noun} to ${title}`,
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>',
    (event) => {
      if (groupKind === "credentialgroup") openNewCredentialInGroup(groupId, event.currentTarget);
      else if (groupKind === "assetgroup") openNewAssetInGroup(groupId, event.currentTarget);
      else openNewAgentInGroup(groupId, event.currentTarget);
    },
    toolsEl,
  );
}

function setPendingInventoryMove(kind, id, label) {
  if (state.pendingInventoryMove?.kind === kind && state.pendingInventoryMove?.id === id) {
    state.pendingInventoryMove = null;
    message("Selection cleared.");
    return;
  }
  state.pendingInventoryMove = { kind, id, label };
  message(`Selected ${label}. Click a group to add it.`);
}

async function addCredentialToGroup(groupId, itemId) {
  const group = credentialGroupById(groupId);
  const item = itemById(itemId);
  if (!group || !item) return;
  if (group.item_ids.includes(itemId)) {
    message(`${item.name || "Credential"} is already in ${group.name}.`);
    return;
  }
  await api(`/api/credential-groups/${groupId}`, {
    method: "POST",
    body: JSON.stringify({
      name: group.name,
      description: group.description || null,
      item_ids: [...group.item_ids, itemId],
    }),
  });
  selectedCredentialGroup = groupId;
  state.selected = null;
  await loadManagement();
  message(`${item.name || "Credential"} added to ${group.name}.`);
}

async function addAssetToGroup(groupId, assetId) {
  const group = assetGroupById(groupId);
  const asset = assetById(assetId);
  if (!group || !asset) return;
  if (group.asset_ids.includes(assetId)) {
    message(`${asset.name || "Asset"} is already in ${group.name}.`);
    return;
  }
  await api(`/api/asset-groups/${groupId}`, {
    method: "POST",
    body: JSON.stringify({
      name: group.name,
      description: group.description || null,
      asset_ids: [...group.asset_ids, assetId],
    }),
  });
  state.selectedAsset = { kind: "assetgroup", id: groupId };
  await loadManagement();
  message(`${asset.name || "Asset"} added to ${group.name}.`);
}

async function addAgentToGroup(groupId, agentId) {
  const group = agentGroupById(groupId);
  const agent = agentById(agentId);
  if (!group || !agent) return;
  if (group.agent_ids.includes(agentId)) {
    message(`${agent.name || "Agent"} is already in ${group.name}.`);
    return;
  }
  await api(`/api/agent-groups/${groupId}`, {
    method: "POST",
    body: JSON.stringify({
      name: group.name,
      description: group.description || null,
      agent_ids: [...group.agent_ids, agentId],
    }),
  });
  state.selectedAgentTree = { kind: "group", id: groupId };
  await loadManagement();
  message(`${agent.name || "Agent"} added to ${group.name}.`);
}

function appendInventoryDelete(node, allowedKinds, kind, id, title) {
  if (!allowedKinds.includes(kind)) return;
  const tools = inventoryTools(node);
  const remove = focusToolButton(
    "delete-inventory-item",
    `Delete ${title}`,
    `Delete ${title} from inventory`,
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 15H6L5 6"/><path d="M10 11v6M14 11v6"/></svg>',
  );
  remove.addEventListener("click", (event) => {
    event.stopPropagation();
    Promise.resolve(deleteInventoryNode(kind, id, title))
      .catch((error) => message(error.message, "error"));
  });
  tools.append(remove);
}

function credentialFocusNode(kind, id, title, subtitle, badge = "") {
  const li = document.createElement("li");
  li.className = `env-focus-item env-focus-${kind}`;
  li.dataset.kind = kind;
  li.dataset.nodeId = id;
  li.dataset.label = title;
  const node = document.createElement("div");
  node.className = "env-focus-node";
  node.tabIndex = 0;
  node.dataset.kind = kind;
  node.dataset.id = id;
  const isSelected = kind === "root"
    ? !selectedCredentialGroup && !state.selected
    : kind === "credentialgroup"
      ? selectedCredentialGroup === id
      : state.selected?.id === id;
  if (isSelected) node.classList.add("selected");
  const caret = document.createElement("button");
  caret.type = "button";
  caret.className = "env-focus-caret empty";
  caret.textContent = "";
  caret.tabIndex = -1;
  const mark = document.createElement("span");
  mark.className = "env-focus-mark";
  mark.setAttribute("aria-hidden", "true");
  mark.append(graftTypeIcon(kind === "root" ? "group" : kind, "env-focus-mark-icon"));
  const main = document.createElement("div");
  main.className = "env-focus-main";
  const titleRow = document.createElement("div");
  titleRow.className = "env-focus-title";
  const strong = document.createElement("strong");
  strong.textContent = title;
  titleRow.append(strong);
  if (badge) {
    const badgeNode = document.createElement("span");
    badgeNode.className = "env-focus-badge";
    badgeNode.textContent = badge;
    titleRow.append(badgeNode);
  }
  const sub = document.createElement("div");
  sub.className = "env-focus-sub";
  sub.textContent = subtitle || "";
  main.append(titleRow, sub);
  node.append(caret, mark, main);
  if (kind === "credentialgroup") appendInventoryGroupAdd(node, "credentialgroup", id, title);
  appendInventoryCopy(node, kind, id, title);
  appendInventoryDelete(node, ["credential", "credentialgroup"], kind, id, title);
  const select = () => {
    if (kind === "root") {
      selectedCredentialGroup = null;
      state.selected = null;
      show("detail", false);
      show("detail-empty", true);
      renderCredentialFocus();
    } else if (kind === "credentialgroup") {
      if (state.pendingInventoryMove?.kind === "credential") {
        const pending = state.pendingInventoryMove;
        state.pendingInventoryMove = null;
        addCredentialToGroup(id, pending.id).catch((error) => message(error.message, "error"));
        return;
      }
      selectedCredentialGroup = id;
      state.selected = null;
      show("detail", false);
      show("detail-empty", true);
      renderCredentialFocus();
    } else {
      selectedCredentialGroup = null;
      selectItem(id).catch((error) => message(error.message, "error"));
      setPendingInventoryMove("credential", id, title);
    }
  };
  node.addEventListener("click", (event) => {
    if (event.target.closest("button")) return;
    select();
  });
  node.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      select();
    }
  });
  li.append(node);
  return { li, node };
}

function renderCredentialGroupMembersList(group) {
  const list = el("credential-group-members-list");
  if (!list) return;
  list.textContent = "";
  const members = group.item_ids.map((id) => itemById(id)).filter(Boolean);
  for (const item of members) {
    const row = document.createElement("li");
    row.className = "group-row";
    const name = document.createElement("span");
    name.className = "group-name";
    name.textContent = item.name || item.id;
    const meta = document.createElement("span");
    meta.className = "group-meta";
    meta.textContent = `${itemTypeLabel(item.type)} · ${hostForItem(item)}`;
    row.append(name, meta);
    list.append(row);
  }
  if (!members.length) {
    const row = document.createElement("li");
    row.className = "muted";
    row.textContent = "No credentials in this group yet.";
    list.append(row);
  }
}

function addCredentialGroupAction(label, className, handler) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className;
  button.textContent = label;
  button.addEventListener("click", handler);
  el("credential-group-actions").append(button);
}

function renderCredentialFocusInspector() {
  const group = selectedCredentialGroup ? credentialGroupById(selectedCredentialGroup) : null;
  const item = state.selected && itemById(state.selected.id) ? state.selected : null;
  if (!group && !item) {
    selectedCredentialGroup = null;
    state.selected = null;
  }
  const title = el("credential-focus-title");
  const kind = el("credential-focus-kind");
  const meta = el("credential-focus-meta");
  const detail = el("detail");
  const detailEmpty = el("detail-empty");
  const groupDetail = el("credential-group-detail");
  const rootDetail = el("credential-root-detail");
  detail.hidden = true;
  detailEmpty.hidden = true;
  groupDetail.hidden = true;
  rootDetail.hidden = true;

  if (group) {
    const members = group.item_ids.map((id) => itemById(id)).filter(Boolean);
    title.textContent = group.name;
    kind.textContent = "Credential group";
    meta.textContent = `${plural(members.length, "credential", "credentials")} · organization only`;
    el("credential-group-focus-description").textContent = group.description || "No description.";
    el("credential-group-note").textContent = "Group membership is a label. It does not grant access; Graft and asset alignment still decide use.";
    renderCredentialGroupMembersList(group);
    el("credential-group-actions").textContent = "";
    addCredentialGroupAction("Edit group", "", () => beginCredentialGroupEdit(group.id));
    addCredentialGroupAction("Delete group", "danger", () => deleteCredentialGroupFromTree(group.id));
    groupDetail.hidden = false;
    return;
  }

  if (item) {
    title.textContent = item.name || item.id;
    kind.textContent = "Credential";
    meta.textContent = `${itemTypeLabel(item.type)} · ${hostForItem(item)}`;
    detail.hidden = false;
    return;
  }

  const grouped = new Set(state.credentialGroups.flatMap((entry) => entry.item_ids));
  const ungrouped = state.items.filter((entry) => !grouped.has(entry.id));
  title.textContent = "Credentials";
  kind.textContent = "Scope";
  meta.textContent = `${plural(state.items.length, "credential", "credentials")} · ${plural(state.credentialGroups.length, "group", "groups")} · ${plural(ungrouped.length, "ungrouped", "ungrouped")}`;
  detailEmpty.textContent = "Select a credential group or credential.";
  detailEmpty.hidden = false;
}

function renderCredentialFocus() {
  const container = el("credential-focus-tree");
  if (!container) return;
  const query = (el("item-search")?.value || "").trim().toLowerCase();
  const matches = (item) =>
    !query || `${item.name || ""} ${item.type} ${itemTypeLabel(item.type)} ${hostForItem(item)}`.toLowerCase().includes(query);
  const items = state.items.filter(matches);
  const groups = state.credentialGroups
    .map((group) => ({
      group,
      members: group.item_ids.map((id) => itemById(id)).filter((item) => item && matches(item)),
    }))
    .filter(({ group, members }) => !query || group.name.toLowerCase().includes(query) || members.length);
  const grouped = new Set(state.credentialGroups.flatMap((group) => group.item_ids));
  const ungrouped = items.filter((item) => !grouped.has(item.id));
  el("credential-focus-item-count").textContent = String(state.items.length);
  el("credential-focus-group-count").textContent = String(state.credentialGroups.length);
  el("credential-focus-ungrouped-count").textContent = String(state.items.filter((item) => !grouped.has(item.id)).length);
  el("credential-focus-item-label").textContent = state.items.length === 1 ? "credential" : "credentials";
  el("credential-focus-group-label").textContent = state.credentialGroups.length === 1 ? "group" : "groups";
  const empty = el("credential-focus-empty");
  empty.hidden = items.length + groups.length > 0;
  empty.textContent = state.items.length + state.credentialGroups.length
    ? "No credentials match that filter."
    : "No credentials or credential groups yet. Add a credential or create a group to begin.";

  if (selectedCredentialGroup && !credentialGroupById(selectedCredentialGroup)) selectedCredentialGroup = null;
  if (state.selected && !itemById(state.selected.id)) state.selected = null;

  if (!selectedCredentialGroup && !state.selected) {
    if (state.credentialGroups.length) selectedCredentialGroup = state.credentialGroups[0].id;
    else if (items.length) state.selected = items[0];
  }
  const children = document.createElement("ul");
  children.className = "tree";
  for (const { group, members } of groups) {
    const groupNode = credentialFocusNode(
      "credentialgroup",
      group.id,
      group.name,
      plural(group.item_ids.length, "credential", "credentials"),
      "group",
    );
    const groupChildren = document.createElement("ul");
    groupChildren.className = "tree";
    for (const item of members) {
      groupChildren.append(
        credentialFocusNode(
          "credential",
          item.id,
          item.name || item.id,
          `${itemTypeLabel(item.type)} · ${hostForItem(item)}`,
          item.type,
        ).li,
      );
    }
    attachAssetFocusChildren(groupNode.li, groupNode.node, groupChildren);
    children.append(groupNode.li);
  }
  for (const item of ungrouped) {
    children.append(
      credentialFocusNode(
        "credential",
        item.id,
        item.name || item.id,
        `${itemTypeLabel(item.type)} · ${hostForItem(item)}`,
        item.type,
      ).li,
    );
  }
  container.textContent = "";
  container.append(children);
  renderCredentialFocusInspector();
}

function renderItems() {
  const list = el("item-list");
  if (!list) {
    renderCredentialFocus();
    return;
  }
  list.textContent = "";
  const query = (el("item-search")?.value || "").trim().toLowerCase();
  const visible = state.items.filter((item) =>
    !query || `${item.name || ""} ${item.type} ${itemTypeLabel(item.type)} ${hostForItem(item)}`.toLowerCase().includes(query),
  );
  const empty = el("empty-state");
  if (empty) {
    empty.hidden = visible.length !== 0;
    empty.textContent = state.items.length
      ? "No credentials match that filter."
      : "No credentials yet. Use + New credential to create your first one.";
  }
  const count = el("item-count");
  if (count) count.textContent = `${state.items.length} total`;

  for (const item of visible) {
    const row = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.id = item.id;
    if (state.selected && state.selected.id === item.id) {
      button.className = "selected";
    }
    const name = document.createElement("span");
    name.textContent = item.name || "(unnamed)";
    const type = document.createElement("span");
    type.className = "type";
    type.textContent = `${itemTypeLabel(item.type)} · ${hostForItem(item)}`;
    button.append(name, type);
    button.addEventListener("click", () => selectItem(item.id));
    row.append(button);
    list.append(row);
  }
  renderCredentialFocus();
}

async function loadManagement() {
  const layoutRequest = graftLayoutsLoaded
    ? Promise.resolve({ layouts: state.graftLayouts })
    : api("/api/layouts");
  const [agents, policies, grants, groups, agentGroups, seasons, groupSeasons, backups, enrollments, assets, assetGroups, credentialGroups, items, proposals, layouts] =
    await Promise.all(
      [
        api("/api/agents"),
        api("/api/policies"),
        api("/api/grants"),
        api("/api/groups"),
        api("/api/agent-groups"),
        api("/api/seasons"),
        api("/api/group-seasons"),
        api("/api/backups"),
        api("/api/enrollments"),
        api("/api/assets"),
        api("/api/asset-groups"),
        api("/api/credential-groups"),
        api("/api/items"),
        api("/api/proposals"),
        layoutRequest,
      ].map((request) => request.catch((error) => ({ __loadError: error }))),
    );
  const failed = [agents, policies, grants, groups, agentGroups, seasons, groupSeasons, backups, enrollments, assets, assetGroups, credentialGroups, items, proposals, layouts]
    .find((entry) => entry && entry.__loadError);
  if (failed) {
    message(`Some data did not load: ${failed.__loadError.message || "request failed"}`, "error");
  }
  state.agents = agents.agents || [];
  state.policies = policies.policies || [];
  state.grants = grants.grants || [];
  state.groups = groups.groups || [];
  state.agentGroups = agentGroups.agent_groups || [];
  state.seasons = seasons.seasons || [];
  state.groupSeasons = groupSeasons.seasons || [];
  state.backups = backups;
  state.enrollments = enrollments.enrollments || [];
  state.assets = assets.assets || [];
  state.assetGroups = assetGroups.asset_groups || [];
  state.credentialGroups = credentialGroups.credential_groups || [];
  state.items = items.items || [];
  state.proposals = proposals.proposals || [];
  state.pendingProposalCount = Number.isInteger(proposals.pending)
    ? proposals.pending
    : state.proposals.filter((proposal) => proposal.status === "pending").length;
  renderProposalBadge();
  if (!graftLayoutsLoaded) {
    state.graftLayouts = layouts.layouts || {};
    state.graftOrders = layouts.orders || {};
    graftLayoutsLoaded = true;
  }
  renderAgents();
  renderProposals();
  renderPolicies();
  renderGrants();
  renderGroups();
  renderSeasons();
  renderBackups();
  renderEnrollments();
  renderAssetFocus();
  renderItems();
  renderAlignments();
  renderEnvironment();
  renderEvents();
  renderBloom();
  renderBrokerWarning();
  updateEnrollmentState();
}

function proposalValue(value, field = "") {
  if (field === "secret" || field.endsWith(".secret")) {
    if (value === null || value === undefined || value === "") return "—";
    return value === "not set" ? "not set" : "***";
  }
  if (value === null || value === undefined) return "—";
  if (Array.isArray(value)) {
    if (!value.length) return "none";
    return value.map((entry) => (typeof entry === "string" ? entry : JSON.stringify(entry))).join(", ");
  }
  if (typeof value === "object") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (value === "") return "—";
  return String(value);
}

function proposalFieldLabel(field) {
  return field.split(".").map((part) => part.replaceAll("_", " ")).join(" · ");
}

function renderProposalDetail() {
  const proposal = state.proposals.find((entry) => entry.id === selectedProposalId) || null;
  const placeholder = el("proposal-placeholder");
  const detail = el("proposal-detail");
  if (!proposal) {
    placeholder.hidden = false;
    detail.hidden = true;
    return;
  }
  placeholder.hidden = true;
  detail.hidden = false;
  el("proposal-title").textContent = proposal.title || "Proposal";
  el("proposal-meta").textContent = [
    proposal.agent_name ? `From ${proposal.agent_name}` : "Agent proposal",
    proposal.kind,
    proposal.created_at ? new Date(proposal.created_at).toLocaleString() : "",
  ].filter(Boolean).join(" · ");
  const status = el("proposal-status");
  status.textContent = proposal.status;
  status.className = `pill proposal-status ${proposal.status}`;
  const summary = el("proposal-summary");
  const secretNote = proposal.secret_payload
    ? " This proposal includes a secret; it is encrypted and never displayed."
    : "";
  const hostKeyNote = proposal.kind === "host_key.trust"
    ? " Compare this fingerprint with the host console before approving."
    : "";
  summary.textContent = proposal.target_error
    ? `Target issue: ${proposal.target_error}`
    : proposal.status === "pending"
      ? `This change is waiting for your decision. Nothing has been applied.${secretNote}${hostKeyNote}`
      : proposal.error
        ? `Last error: ${proposal.error}`
        : `This proposal is no longer pending.${secretNote}${hostKeyNote}`;
  const rows = el("proposal-diff");
  rows.textContent = "";
  if (!proposal.changes || !proposal.changes.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 3;
    cell.className = "muted";
    cell.textContent = proposal.target_error || "No field changes were detected.";
    row.append(cell);
    rows.append(row);
  } else {
    for (const change of proposal.changes) {
      const row = document.createElement("tr");
      row.dataset.change = change.change;
      const field = document.createElement("th");
      field.scope = "row";
      field.textContent = proposalFieldLabel(change.field);
      const before = document.createElement("td");
      before.textContent = proposalValue(change.before, change.field);
      const after = document.createElement("td");
      after.textContent = proposalValue(change.after, change.field);
      row.append(field, before, after);
      rows.append(row);
    }
  }
  const actions = el("proposal-actions");
  const pending = proposal.status === "pending";
  const canDelete = state.proposalFilter !== "deleted" && proposal.status !== "deleted";
  actions.hidden = !pending && !canDelete;
  el("proposal-approve").hidden = !pending;
  el("proposal-reject").hidden = !pending;
  el("proposal-delete").hidden = !canDelete;
  el("proposal-approve").disabled = false;
  el("proposal-reject").disabled = false;
  el("proposal-delete").disabled = false;
}

function proposalMatchesFilter(proposal, filter = state.proposalFilter) {
  if (filter === "pending") return proposal.status === "pending";
  if (filter === "approved") return proposal.status === "approved";
  return ["deleted", "rejected", "withdrawn", "failed"].includes(proposal.status);
}

function visibleProposals() {
  return state.proposals.filter((proposal) => proposalMatchesFilter(proposal));
}

function proposalCounts() {
  return {
    pending: state.proposals.filter((proposal) => proposalMatchesFilter(proposal, "pending")).length,
    approved: state.proposals.filter((proposal) => proposalMatchesFilter(proposal, "approved")).length,
    deleted: state.proposals.filter((proposal) => proposalMatchesFilter(proposal, "deleted")).length,
  };
}

function renderProposalBadge() {
  const badge = el("proposals-badge");
  if (!badge) return;
  const count = state.pendingProposalCount;
  badge.hidden = count === 0;
  badge.textContent = count > 0 ? String(count) : "";
  badge.setAttribute("aria-label", count > 0 ? `${count} open proposal${count === 1 ? "" : "s"}` : "");
  const tab = document.querySelector('[data-tab="proposals"]');
  if (tab) tab.title = count > 0 ? `Proposals (${count} open)` : "Proposals";
}

let proposalsRefreshing = false;

async function refreshProposals() {
  if (proposalsRefreshing) return;
  if (!state.session || !state.status || !state.status.initialized || state.status.locked) {
    return;
  }
  proposalsRefreshing = true;
  try {
    const data = await api("/api/proposals");
    state.proposals = data.proposals || [];
    state.pendingProposalCount = Number.isInteger(data.pending)
      ? data.pending
      : state.proposals.filter((proposal) => proposal.status === "pending").length;
    renderProposalBadge();
    renderProposals();
  } catch {
    // The next poll tries again.
  } finally {
    proposalsRefreshing = false;
  }
}

async function refreshPendingProposalCount() {
  if (!state.session || !state.status || !state.status.initialized || state.status.locked) {
    state.pendingProposalCount = 0;
    renderProposalBadge();
    return;
  }
  try {
    const data = await api("/api/proposals/pending-count");
    const pending = Number.isInteger(data.pending) ? data.pending : 0;
    const changed = pending !== state.pendingProposalCount;
    state.pendingProposalCount = pending;
    renderProposalBadge();
    if (changed) await refreshProposals();
  } catch {
    // The next status poll updates the session state.
  }
}

function setProposalFilter(filter) {
  if (!["pending", "approved", "deleted"].includes(filter)) return;
  state.proposalFilter = filter;
  selectedProposalIds.clear();
  selectedProposalId = null;
  renderProposals();
}

function syncProposalSelection() {
  const visible = visibleProposals();
  const selectable = state.proposalFilter !== "deleted";
  const selected = visible.filter((proposal) => selectedProposalIds.has(proposal.id)).length;
  const selectAll = el("proposal-select-all");
  if (selectAll) {
    selectAll.disabled = !selectable || visible.length === 0;
    selectAll.checked = selectable && visible.length > 0 && selected === visible.length;
    selectAll.indeterminate = selectable && selected > 0 && selected < visible.length;
    const label = selectAll.closest("label");
    if (label) label.hidden = !selectable;
  }
  const bulk = el("proposal-bulk");
  if (bulk) bulk.hidden = !selectable || selected === 0;
  const count = el("proposal-selected-count");
  if (count) count.textContent = `${selected} selected`;
  const approve = el("proposal-bulk-approve");
  if (approve) approve.hidden = state.proposalFilter !== "pending";
}

function renderProposals() {
  const list = el("proposal-list");
  list.textContent = "";
  const visible = visibleProposals();
  const visibleIds = new Set(visible.map((proposal) => proposal.id));
  for (const id of [...selectedProposalIds]) {
    if (!visibleIds.has(id)) selectedProposalIds.delete(id);
  }
  const counts = proposalCounts();
  el("proposal-proposed-count").textContent = String(counts.pending);
  el("proposal-approved-count").textContent = String(counts.approved);
  el("proposal-deleted-count").textContent = String(counts.deleted);
  el("proposal-count").textContent = `${counts.pending} pending`;
  for (const button of document.querySelectorAll("[data-proposal-filter]")) {
    button.setAttribute("aria-selected", button.dataset.proposalFilter === state.proposalFilter ? "true" : "false");
  }
  const emptyText = {
    pending: "No proposals waiting.",
    approved: "No approved proposals.",
    deleted: "No deleted proposals.",
  }[state.proposalFilter];
  el("proposal-empty").textContent = emptyText;
  el("proposal-empty").hidden = visible.length > 0;
  if (selectedProposalId && !visibleIds.has(selectedProposalId)) {
    selectedProposalId = null;
  }
  if (!selectedProposalId && visible.length) {
    selectedProposalId = visible[0].id;
  }
  const selectable = state.proposalFilter !== "deleted";
  for (const proposal of visible) {
    const item = document.createElement("li");
    item.className = selectable ? "proposal-item" : "proposal-item proposal-item-archived";
    if (selectable) {
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.className = "proposal-select";
      checkbox.checked = selectedProposalIds.has(proposal.id);
      checkbox.setAttribute("aria-label", `Select ${proposal.title || "proposal"}`);
      checkbox.addEventListener("click", (event) => event.stopPropagation());
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) selectedProposalIds.add(proposal.id);
        else selectedProposalIds.delete(proposal.id);
        syncProposalSelection();
      });
      item.append(checkbox);
    }
    const button = document.createElement("button");
    button.type = "button";
    button.className = "proposal-row";
    button.dataset.selected = proposal.id === selectedProposalId ? "true" : "false";
    const title = document.createElement("span");
    title.className = "proposal-row-title";
    title.textContent = proposal.title || "Proposal";
    const meta = document.createElement("span");
    meta.className = "proposal-row-meta";
    meta.textContent = `${proposal.kind} · ${proposal.agent_name || "agent"} · ${proposal.status}`;
    button.append(title, meta);
    button.addEventListener("click", () => {
      selectedProposalId = proposal.id;
      renderProposals();
    });
    item.append(button);
    list.append(item);
  }
  syncProposalSelection();
  renderProposalDetail();
}

async function approveSelectedProposals() {
  const chosen = state.proposals.filter((proposal) => selectedProposalIds.has(proposal.id));
  const pending = chosen.filter((proposal) => proposal.status === "pending");
  if (!pending.length) {
    message("No pending proposals are selected.", "error");
    return;
  }
  const skipped = chosen.length - pending.length;
  const secrets = pending.filter((proposal) => proposal.secret_payload).length;
  const skipNote = skipped ? ` ${skipped} selected proposal${skipped === 1 ? "" : "s"} will be skipped.` : "";
  const secretNote = secrets ? ` ${secrets} secret${secrets === 1 ? "" : "s"} will be stored.` : "";
  if (!window.confirm(`Approve and apply ${pending.length} pending proposal${pending.length === 1 ? "" : "s"}?${skipNote}${secretNote}`)) return;
  const approveButton = el("proposal-bulk-approve");
  approveButton.disabled = true;
  let applied = 0;
  let firstError = "";
  const failed = [];
  for (const proposal of pending) {
    try {
      await api(`/api/proposals/${encodeURIComponent(proposal.id)}/approve`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      applied += 1;
    } catch (error) {
      failed.push(proposal.id);
      if (!firstError) firstError = error.message;
    }
  }
  selectedProposalIds.clear();
  for (const id of failed) selectedProposalIds.add(id);
  selectedProposalId = null;
  try {
    await loadItems();
    await loadManagement();
  } catch (error) {
    message(error.message, "error");
    approveButton.disabled = false;
    renderProposals();
    return;
  }
  renderProposals();
  if (!failed.length) {
    message(`${applied} proposal${applied === 1 ? "" : "s"} approved and applied.`);
  } else {
    message(`${applied} of ${pending.length} approved. ${firstError}`, "error");
  }
  approveButton.disabled = false;
}

async function deleteSelectedProposals() {
  const ids = [...selectedProposalIds];
  if (!ids.length) return;
  const chosen = state.proposals.filter((proposal) => selectedProposalIds.has(proposal.id));
  const pending = chosen.filter((proposal) => proposal.status === "pending").length;
  const approved = chosen.filter((proposal) => proposal.status === "approved").length;
  const note = pending ? ` ${pending} pending change${pending === 1 ? "" : "s"} will be discarded.` : "";
  const appliedNote = approved ? " Applied changes stay." : "";
  if (!window.confirm(`Delete ${ids.length} proposal${ids.length === 1 ? "" : "s"}?${note}${appliedNote}`)) return;
  const deleteButton = el("proposal-bulk-delete");
  deleteButton.disabled = true;
  let deleted = 0;
  let firstError = "";
  for (const id of ids) {
    try {
      await api(`/api/proposals/${encodeURIComponent(id)}/delete`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      deleted += 1;
    } catch (error) {
      if (!firstError) firstError = error.message;
    }
  }
  selectedProposalIds.clear();
  selectedProposalId = null;
  try {
    await loadManagement();
  } catch (error) {
    message(error.message, "error");
    deleteButton.disabled = false;
    renderProposals();
    return;
  }
  renderProposals();
  if (deleted === ids.length) {
    message(`${deleted} proposal${deleted === 1 ? "" : "s"} moved to Deleted.`);
  } else {
    message(`${deleted} of ${ids.length} moved to Deleted. ${firstError}`, "error");
  }
  deleteButton.disabled = false;
}

async function decideProposal(action) {
  if (!selectedProposalId) return;
  const proposal = state.proposals.find((entry) => entry.id === selectedProposalId);
  if (!proposal) return;
  const verb = action === "approve" ? "approve and apply" : "reject";
  const secretWarning = proposal.secret_payload
    ? " This will store the proposed secret."
    : "";
  if (!window.confirm(`${verb[0].toUpperCase()}${verb.slice(1)} “${proposal.title}”?${secretWarning}`)) return;
  el("proposal-approve").disabled = true;
  el("proposal-reject").disabled = true;
  try {
    await api(`/api/proposals/${encodeURIComponent(proposal.id)}/${action}`, {
      method: "POST",
      body: JSON.stringify({}),
    });
    message(action === "approve" ? "Proposal applied." : "Proposal rejected.");
    await loadItems();
    await loadManagement();
    selectedProposalId = proposal.id;
    renderProposals();
  } catch (error) {
    message(error.message, "error");
    el("proposal-approve").disabled = false;
    el("proposal-reject").disabled = false;
  }
}

async function deleteProposal() {
  if (!selectedProposalId) return;
  const proposal = state.proposals.find((entry) => entry.id === selectedProposalId);
  if (!proposal) return;
  const note = proposal.status === "approved"
    ? " The applied change stays."
    : proposal.status === "pending"
      ? " This pending change will be discarded."
      : "";
  if (!window.confirm(`Delete “${proposal.title}”?${note}`)) return;
  el("proposal-approve").disabled = true;
  el("proposal-reject").disabled = true;
  el("proposal-delete").disabled = true;
  try {
    await api(`/api/proposals/${encodeURIComponent(proposal.id)}/delete`, {
      method: "POST",
      body: JSON.stringify({}),
    });
    message("Proposal moved to Deleted.");
    selectedProposalId = null;
    await loadManagement();
    renderProposals();
  } catch (error) {
    message(error.message, "error");
    el("proposal-approve").disabled = false;
    el("proposal-reject").disabled = false;
    el("proposal-delete").disabled = false;
  }
}

el("proposal-approve").addEventListener("click", () => decideProposal("approve"));
el("proposal-reject").addEventListener("click", () => decideProposal("reject"));
el("proposal-delete").addEventListener("click", deleteProposal);
for (const button of document.querySelectorAll("[data-proposal-filter]")) {
  button.addEventListener("click", () => setProposalFilter(button.dataset.proposalFilter));
}
el("proposal-select-all").addEventListener("change", (event) => {
  selectedProposalIds.clear();
  if (event.target.checked) {
    for (const proposal of visibleProposals()) selectedProposalIds.add(proposal.id);
  }
  renderProposals();
});
el("proposal-bulk-approve").addEventListener("click", approveSelectedProposals);
el("proposal-bulk-delete").addEventListener("click", deleteSelectedProposals);
el("proposal-bulk-clear").addEventListener("click", () => {
  selectedProposalIds.clear();
  renderProposals();
});

function fillSelect(select, values, label) {
  select.textContent = "";
  for (const value of values) {
    const option = document.createElement("option");
    option.value = value.id;
    option.textContent = label(value);
    select.append(option);
  }
}

function assetById(id) {
  return state.assets.find((asset) => asset.id === id) || null;
}

function assetGroupById(id) {
  return state.assetGroups.find((group) => group.id === id) || null;
}

function assetKindLabel(kind) {
  if (kind === "network") return "IP/subnet";
  if (kind === "domain") return "Domain";
  if (kind === "url") return "URL";
  return "Host";
}

function assetLabel(asset) {
  if (!asset) return "Unknown asset";
  const address = asset.kind === "host" && asset.port !== 22
    ? `${asset.address}:${asset.port}`
    : asset.address;
  return `${asset.name} · ${assetKindLabel(asset.kind)} · ${address}`;
}

function checkList(container, entries, selected, name) {
  if (!container) return;
  container.textContent = "";
  if (!entries.length) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "Nothing available yet.";
    container.append(empty);
    return;
  }
  for (const entry of entries) {
    const label = document.createElement("label");
    label.className = "check-row";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.name = name;
    input.value = entry.value;
    input.checked = selected.has(entry.value);
    const text = document.createElement("span");
    text.textContent = entry.label;
    label.append(input, text);
    container.append(label);
  }
}

function renderAssetGroupMembers() {
  const container = el("asset-group-members");
  if (!container) return;
  const selected = editingAssetGroup
    ? new Set(assetGroupById(editingAssetGroup)?.asset_ids || [])
    : new Set();
  checkList(
    container,
    state.assets.map((asset) => ({ value: asset.id, label: assetLabel(asset) })),
    selected,
    "asset-group-members",
  );
}

function alignedCredentialGroupRows(targetKind, targetId) {
  return state.credentialGroups
    .map((group) => {
      const members = group.item_ids.map((id) => itemById(id)).filter(Boolean);
      const aligned = members.filter((item) => targetKind === "asset"
        ? (item.asset_ids || []).includes(targetId)
        : (item.asset_group_ids || []).includes(targetId));
      return { group, total: members.length, aligned: aligned.length };
    })
    .filter((row) => row.total > 0);
}

function renderAlignedCredentialGroups(listId, countId, emptyId, targetKind, targetId) {
  const list = el(listId);
  const count = el(countId);
  const empty = el(emptyId);
  if (!list || !count || !empty) return;
  list.textContent = "";
  const rows = alignedCredentialGroupRows(targetKind, targetId);
  const complete = rows.filter((row) => row.aligned === row.total).length;
  count.textContent = `${complete} aligned`;
  empty.hidden = rows.length > 0;
  empty.textContent = state.credentialGroups.length
    ? "No credential groups aligned."
    : "No credential groups yet.";
  for (const row of rows) {
    const item = document.createElement("li");
    const text = document.createElement("div");
    const name = document.createElement("strong");
    name.textContent = row.group.name;
    const meta = document.createElement("span");
    meta.className = "muted";
    meta.textContent = `${row.aligned} of ${row.total} credentials aligned`;
    text.append(name, meta);
    item.append(text);
    list.append(item);
  }
}

function assetFocusNode(kind, id, title, subtitle, badge = "") {
  const li = document.createElement("li");
  li.className = `env-focus-item env-focus-${kind}`;
  li.dataset.kind = kind;
  li.dataset.nodeId = id;
  li.dataset.label = title;
  const node = document.createElement("div");
  node.className = "env-focus-node";
  node.tabIndex = 0;
  node.dataset.kind = kind;
  node.dataset.id = id;
  if (state.selectedAsset?.kind === kind && state.selectedAsset?.id === id) {
    node.classList.add("selected");
  }
  const caret = document.createElement("button");
  caret.type = "button";
  caret.className = "env-focus-caret empty";
  caret.textContent = "";
  caret.tabIndex = -1;
  const mark = document.createElement("span");
  mark.className = "env-focus-mark";
  mark.setAttribute("aria-hidden", "true");
  mark.append(graftTypeIcon(kind, "env-focus-mark-icon"));
  const main = document.createElement("div");
  main.className = "env-focus-main";
  const titleRow = document.createElement("div");
  titleRow.className = "env-focus-title";
  const strong = document.createElement("strong");
  strong.textContent = title;
  titleRow.append(strong);
  if (badge) {
    const badgeNode = document.createElement("span");
    badgeNode.className = "env-focus-badge";
    badgeNode.textContent = badge;
    titleRow.append(badgeNode);
  }
  const sub = document.createElement("div");
  sub.className = "env-focus-sub";
  sub.textContent = subtitle || "";
  main.append(titleRow, sub);
  node.append(caret, mark, main);
  if (kind === "assetgroup" && id !== "ungrouped") {
    appendInventoryGroupAdd(node, "assetgroup", id, title);
    appendInventoryCopy(node, kind, id, title);
  } else if (kind !== "assetgroup") {
    appendInventoryCopy(node, kind, id, title);
  }
  appendInventoryDelete(node, ["asset", "assetgroup"], kind, id, title);
  const select = () => {
    if (kind === "assetgroup" && id !== "ungrouped"
      && state.pendingInventoryMove?.kind === "asset") {
      const pending = state.pendingInventoryMove;
      state.pendingInventoryMove = null;
      addAssetToGroup(id, pending.id).catch((error) => message(error.message, "error"));
      return;
    }
    state.selectedAsset = { kind, id };
    renderAssetFocus();
    if (kind === "asset") setPendingInventoryMove("asset", id, title);
  };
  node.addEventListener("click", (event) => {
    if (event.target.closest("button")) return;
    select();
  });
  node.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      select();
    }
  });
  li.append(node);
  return { li, node };
}

function attachAssetFocusChildren(li, node, children) {
  if (!children.children.length) return;
  li.append(children);
  const caret = node.querySelector(".env-focus-caret");
  if (!caret) return;
  caret.classList.remove("empty");
  caret.textContent = "▾";
  caret.setAttribute("aria-label", "Collapse branch");
  caret.addEventListener("click", (event) => {
    event.stopPropagation();
    const hidden = children.hidden;
    children.hidden = !hidden;
    caret.textContent = hidden ? "▾" : "▸";
    caret.setAttribute("aria-label", hidden ? "Collapse branch" : "Expand branch");
  });
}

function assetFocusPathFrom(li) {
  const path = [];
  let cursor = li;
  while (cursor && cursor.id !== "asset-focus-tree") {
    if (cursor.dataset?.label) path.unshift(cursor.dataset.label);
    cursor = cursor.parentElement?.closest("li");
  }
  return path;
}

function renderAssetFocusRelated(entries) {
  const section = el("asset-focus-related-section");
  const list = el("asset-focus-related");
  if (!section || !list) return;
  list.textContent = "";
  section.hidden = !entries.length;
  for (const entry of entries) {
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.textContent = entry;
    list.append(chip);
  }
}

function addAssetFocusAction(label, className, handler) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className;
  button.textContent = label;
  button.addEventListener("click", handler);
  el("asset-focus-actions").append(button);
}

function assetAddressLabel(asset) {
  return asset.kind === "host" && asset.port !== 22
    ? `${asset.address}:${asset.port}`
    : asset.address;
}

function renderAssetFocusInspector() {
  const selected = state.selectedAsset;
  const node = document.querySelector("#asset-focus-tree .env-focus-node.selected");
  const li = node?.closest("li");
  const kind = selected?.kind || "none";
  const title = li?.dataset.label || (kind === "none" ? "Select an asset" : "Selected");
  const path = li ? assetFocusPathFrom(li) : [];
  const pathNode = el("asset-focus-path");
  pathNode.textContent = "";
  path.forEach((part, index) => {
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.textContent = part;
    pathNode.append(chip);
    if (index < path.length - 1) {
      const arrow = document.createElement("span");
      arrow.className = "arrow";
      arrow.textContent = "→";
      pathNode.append(arrow);
    }
  });

  const group = kind === "assetgroup" ? assetGroupById(selected.id) : null;
  const asset = kind === "asset" ? assetById(selected.id) : null;
  el("asset-focus-title").textContent = title;
  el("asset-focus-kind").textContent = kind === "none" ? "Scope" : kind === "assetgroup" ? "Asset group" : kind;
  el("asset-focus-meta").textContent = "";
  el("asset-focus-note").textContent = "";
  el("asset-focus-actions").textContent = "";
  renderAssetFocusRelated([]);

  if (group) {
    const members = group.asset_ids.map((id) => assetById(id)).filter(Boolean);
    el("asset-focus-meta").textContent = plural(members.length, "asset", "assets");
    el("asset-focus-note").textContent = "A reusable bundle of targets. Membership is a view over the assets, not a copy.";
    renderAssetFocusRelated(members.map((entry) => entry.name));
    addAssetFocusAction("Edit asset group", "", () => beginAssetGroupEdit(group.id));
    addAssetFocusAction("Delete asset group", "danger", () => deleteAssetGroupFromTree(group.id));
    const ungroupedCount = state.assets.filter(
      (entry) => !state.assetGroups.some((candidate) => candidate.asset_ids.includes(entry.id)),
    ).length;
    if (ungroupedCount) {
      addAssetFocusAction("Show ungrouped", "quiet", () => {
        state.selectedAsset = { kind: "assetgroup", id: "ungrouped" };
        renderAssetFocus();
      });
    }
  } else if (kind === "assetgroup" && selected?.id === "ungrouped") {
    const ungrouped = state.assets.filter(
      (entry) => !state.assetGroups.some((candidate) => candidate.asset_ids.includes(entry.id)),
    );
    el("asset-focus-meta").textContent = plural(ungrouped.length, "asset", "assets");
    el("asset-focus-note").textContent = "Assets that do not belong to an asset group yet. Graft still authorizes them.";
    renderAssetFocusRelated(ungrouped.map((entry) => entry.name));
    addAssetFocusAction("New asset", "", () => {
      resetAssetForm();
      openAssetSheet(el("asset-focus-actions"));
    });
  } else if (asset) {
    el("asset-focus-meta").textContent = `${assetKindLabel(asset.kind)} · ${assetAddressLabel(asset)}`;
    el("asset-focus-note").textContent = asset.kind === "network"
      ? "A network is a grouping scope. It does not authorize every address in the CIDR for SSH."
      : "A target asset. Credential alignment and Graft membership are managed in Graft.";
    addAssetFocusAction("Edit asset", "", () => beginAssetEdit(asset.id));
    addAssetFocusAction("Delete asset", "danger", () => deleteAssetFromTree(asset.id));
  }
}

function renderAssetFocus() {
  const container = el("asset-focus-tree");
  if (!container) return;
  const grouped = new Set(state.assetGroups.flatMap((group) => group.asset_ids));
  const ungrouped = state.assets.filter((asset) => !grouped.has(asset.id));
  el("asset-focus-asset-count").textContent = `${state.assets.length}`;
  el("asset-focus-group-count").textContent = `${state.assetGroups.length}`;
  el("asset-focus-ungrouped-count").textContent = `${ungrouped.length}`;
  el("asset-focus-asset-label").textContent = state.assets.length === 1 ? "asset" : "assets";
  el("asset-focus-group-label").textContent = state.assetGroups.length === 1 ? "group" : "groups";
  el("asset-focus-empty").hidden = state.assets.length + state.assetGroups.length > 0;

  const valid = (state.selectedAsset?.kind === "assetgroup" && state.selectedAsset.id === "ungrouped")
    || (state.selectedAsset?.kind === "assetgroup" && assetGroupById(state.selectedAsset.id))
    || (state.selectedAsset?.kind === "asset" && assetById(state.selectedAsset.id));
  if (!valid) {
    state.selectedAsset = state.assetGroups.length
      ? { kind: "assetgroup", id: state.assetGroups[0].id }
      : state.assets.length
        ? { kind: "asset", id: state.assets[0].id }
        : null;
  }

  const children = document.createElement("ul");
  children.className = "tree";
  for (const group of state.assetGroups) {
    const members = group.asset_ids.map((id) => assetById(id)).filter(Boolean);
    const groupNode = assetFocusNode(
      "assetgroup",
      group.id,
      group.name,
      plural(members.length, "asset", "assets"),
      "asset group",
    );
    const groupChildren = document.createElement("ul");
    groupChildren.className = "tree";
    for (const asset of members) {
      const assetNode = assetFocusNode(
        "asset",
        asset.id,
        asset.name,
        `${assetKindLabel(asset.kind)} · ${assetAddressLabel(asset)}`,
        assetKindLabel(asset.kind),
      );
      groupChildren.append(assetNode.li);
    }
    attachAssetFocusChildren(groupNode.li, groupNode.node, groupChildren);
    children.append(groupNode.li);
  }
  if (ungrouped.length) {
    const branch = assetFocusNode(
      "assetgroup",
      "ungrouped",
      "Ungrouped",
      plural(ungrouped.length, "asset", "assets"),
      "ungrouped",
    );
    const inner = document.createElement("ul");
    inner.className = "tree";
    for (const asset of ungrouped) {
      const assetNode = assetFocusNode(
        "asset",
        asset.id,
        asset.name,
        `${assetKindLabel(asset.kind)} · ${assetAddressLabel(asset)}`,
        assetKindLabel(asset.kind),
      );
      inner.append(assetNode.li);
    }
    attachAssetFocusChildren(branch.li, branch.node, inner);
    children.append(branch.li);
  }
  container.textContent = "";
  container.append(children);
  renderAssetFocusInspector();
}

async function deleteAssetFromTree(id) {
  const asset = assetById(id);
  if (!asset) return;
  if (!confirm(`Delete ${asset.name}? Credential and environment alignments to it are removed.`)) return;
  try {
    await api(`/api/assets/${id}/delete`, { method: "POST" });
    resetAssetForm();
    state.selectedAsset = null;
    await loadManagement();
    message("Asset deleted.");
  } catch (error) {
    message(error.message, "error");
  }
}

async function deleteAssetGroupFromTree(id) {
  const group = assetGroupById(id);
  if (!group) return;
  if (!confirm(`Delete ${group.name}? Graft and credential references to it are removed.`)) return;
  try {
    await api(`/api/asset-groups/${id}/delete`, { method: "POST" });
    resetAssetGroupForm();
    state.selectedAsset = null;
    await loadManagement();
    message("Asset group deleted.");
  } catch (error) {
    message(error.message, "error");
  }
}

function renderAlignments() {
  const select = el("alignment-item");
  if (!select) return;
  const current = select.value;
  fillSelect(select, state.items, (item) => item.name || item.id);
  if ([...select.options].some((option) => option.value === current)) {
    select.value = current;
  }
  checkList(
    el("alignment-assets"),
    state.assets.map((asset) => ({ value: asset.id, label: assetLabel(asset) })),
    new Set(),
    "alignment-assets",
  );
  checkList(
    el("alignment-groups"),
    state.assetGroups.map((group) => ({
      value: group.id,
      label: `${group.name} · ${plural(group.asset_ids.length, "asset", "assets")}`,
    })),
    new Set(),
    "alignment-groups",
  );
  if (select.value) loadAlignmentSelection();
}

async function loadAlignmentSelection() {
  const itemId = el("alignment-item")?.value;
  if (!itemId) return;
  try {
    const links = await api(`/api/items/${itemId}/assets`);
    const assets = new Set(links.asset_ids || []);
    const groups = new Set(links.asset_group_ids || []);
    for (const input of document.querySelectorAll("#alignment-assets input")) {
      input.checked = assets.has(input.value);
    }
    for (const input of document.querySelectorAll("#alignment-groups input")) {
      input.checked = groups.has(input.value);
    }
  } catch (error) {
    message(error.message, "error");
  }
}

function syncAssetFields() {
  const kind = el("asset-kind").value;
  const host = kind === "host";
  el("asset-port").disabled = !host;
  if (!host) el("asset-port").value = "0";
  else if (el("asset-port").value === "0") el("asset-port").value = "22";
  el("asset-address").placeholder = kind === "network"
    ? "192.0.2.0/24 or 192.0.2.10"
    : "app.example or *.example";
  el("asset-private-field").hidden = kind !== "domain";
  el("asset-hint").textContent = kind === "network"
    ? "An IP or subnet authorizes any IP and any port inside it for aligned credentials."
    : "A domain authorizes that name on any port. Use *.example.com to include subdomains.";
}

let assetSheetReturnFocus = null;
let assetGroupSheetReturnFocus = null;
let credentialGroupSheetReturnFocus = null;
let alignmentSheetReturnFocus = null;

function anySheetOpen() {
  return ["group-sheet", "agent-sheet", "agent-edit-sheet", "asset-sheet", "asset-group-sheet", "credential-group-sheet", "credential-group-align-sheet", "alignment-sheet", "credential-sheet", "agent-enroll-sheet"]
    .some((id) => el(id) && !el(id).hidden);
}

function closeSheetScrim() {
  if (anySheetOpen()) return;
  el("sheet-scrim").hidden = true;
  document.body.classList.remove("sheet-open");
}

function openCredentialGroupSheet(opener = null) {
  credentialGroupSheetReturnFocus = opener || document.activeElement;
  closeAssetSheet();
  closeAssetGroupSheet();
  closeAlignmentSheet();
  closeCredentialGroupAlignSheet();
  closeCredentialSheet();
  closeAgentEnrollSheet();
  closeAgentEditSheet();
  el("sheet-scrim").hidden = false;
  el("credential-group-sheet").hidden = false;
  document.body.classList.add("sheet-open");
  el("credential-group-name").focus();
}

function closeCredentialGroupSheet() {
  if (!el("credential-group-sheet") || el("credential-group-sheet").hidden) return;
  el("credential-group-sheet").hidden = true;
  closeSheetScrim();
  if (credentialGroupSheetReturnFocus && !credentialGroupSheetReturnFocus.hidden) {
    credentialGroupSheetReturnFocus.focus();
  }
  credentialGroupSheetReturnFocus = null;
}

function renderCredentialGroupMembers() {
  const container = el("credential-group-members");
  if (!container) return;
  const selected = editingCredentialGroup
    ? new Set(credentialGroupById(editingCredentialGroup)?.item_ids || [])
    : new Set();
  checkList(
    container,
    state.items.map((item) => ({ value: item.id, label: `${item.name || item.id} · ${itemTypeLabel(item.type)}` })),
    selected,
    "credential-group-members",
  );
}

function resetCredentialGroupForm() {
  editingCredentialGroup = null;
  el("credential-group-form").reset();
  el("credential-group-form-title").textContent = "New credential group";
  el("credential-group-submit").textContent = "Create group";
  if (el("credential-group-delete")) el("credential-group-delete").hidden = true;
  renderCredentialGroupMembers();
}

function beginCredentialGroupEdit(id) {
  const group = credentialGroupById(id);
  if (!group) return;
  editingCredentialGroup = id;
  el("credential-group-name").value = group.name;
  el("credential-group-description").value = group.description || "";
  el("credential-group-form-title").textContent = "Edit credential group";
  el("credential-group-submit").textContent = "Save group";
  if (el("credential-group-delete")) el("credential-group-delete").hidden = false;
  renderCredentialGroupMembers();
  openCredentialGroupSheet();
}

async function deleteCredentialGroupFromTree(id) {
  const group = credentialGroupById(id);
  if (!group) return;
  if (!confirm(`Delete credential group “${group.name}”? Credentials stay in the vault; only this grouping is removed.`)) {
    return;
  }
  try {
    await api(`/api/credential-groups/${id}/delete`, { method: "POST" });
    if (selectedCredentialGroup === id) selectedCredentialGroup = null;
    await loadManagement();
    message("Credential group deleted.");
  } catch (error) {
    message(error.message, "error");
  }
}

function openAssetSheet(opener = null) {
  assetSheetReturnFocus = opener || document.activeElement;
  closeAssetGroupSheet();
  closeAlignmentSheet();
  closeCredentialGroupAlignSheet();
  closeCredentialSheet();
  closeCredentialGroupSheet();
  closeAgentEnrollSheet();
  closeAgentEditSheet();
  el("sheet-scrim").hidden = false;
  el("asset-sheet").hidden = false;
  document.body.classList.add("sheet-open");
  el("asset-name").focus();
}

function openNewAssetInGroup(groupId, opener = null) {
  const group = assetGroupById(groupId);
  if (!group) return;
  resetAssetForm();
  pendingAssetGroupId = groupId;
  el("asset-form-title").textContent = `Add an asset to ${group.name}`;
  openAssetSheet(opener);
}

function closeAssetSheet() {
  if (!el("asset-sheet") || el("asset-sheet").hidden) return;
  el("asset-sheet").hidden = true;
  closeSheetScrim();
  if (assetSheetReturnFocus && !assetSheetReturnFocus.hidden) assetSheetReturnFocus.focus();
  assetSheetReturnFocus = null;
}

function openAssetGroupSheet(opener = null) {
  assetGroupSheetReturnFocus = opener || document.activeElement;
  closeAssetSheet();
  closeAlignmentSheet();
  closeCredentialGroupAlignSheet();
  closeCredentialSheet();
  closeCredentialGroupSheet();
  closeAgentEnrollSheet();
  closeAgentEditSheet();
  el("sheet-scrim").hidden = false;
  el("asset-group-sheet").hidden = false;
  document.body.classList.add("sheet-open");
  el("asset-group-name").focus();
}

function closeAssetGroupSheet() {
  if (!el("asset-group-sheet") || el("asset-group-sheet").hidden) return;
  el("asset-group-sheet").hidden = true;
  closeSheetScrim();
  if (assetGroupSheetReturnFocus && !assetGroupSheetReturnFocus.hidden) assetGroupSheetReturnFocus.focus();
  assetGroupSheetReturnFocus = null;
}

function openAlignmentSheet(opener = null) {
  alignmentSheetReturnFocus = opener || document.activeElement;
  closeCredentialSheet();
  closeCredentialGroupSheet();
  closeAgentEnrollSheet();
  closeAgentEditSheet();
  renderAlignments();
  el("sheet-scrim").hidden = false;
  el("alignment-sheet").hidden = false;
  document.body.classList.add("sheet-open");
  el("alignment-item").focus();
}

function closeAlignmentSheet() {
  if (!el("alignment-sheet") || el("alignment-sheet").hidden) return;
  el("alignment-sheet").hidden = true;
  closeSheetScrim();
  if (alignmentSheetReturnFocus && !alignmentSheetReturnFocus.hidden) alignmentSheetReturnFocus.focus();
  alignmentSheetReturnFocus = null;
}

let credentialGroupAlignTarget = null;
let credentialGroupAlignSelection = new Set();
let credentialGroupAlignReturnFocus = null;

function openCredentialGroupAlignSheet(targetId, targetKind = "asset", opener = null) {
  const target = targetKind === "assetgroup" ? assetGroupById(targetId) : assetById(targetId);
  if (!target) return;
  credentialGroupAlignTarget = { kind: targetKind, id: targetId };
  credentialGroupAlignSelection = new Set();
  credentialGroupAlignReturnFocus = opener || document.activeElement;
  closeAlignmentSheet();
  closeCredentialSheet();
  closeCredentialGroupSheet();
  closeAgentEnrollSheet();
  closeAgentEditSheet();
  el("credential-group-align-title").textContent = targetKind === "assetgroup"
    ? "Align credential group to asset group"
    : "Align credential group";
  el("credential-group-align-meta").textContent = targetKind === "assetgroup"
    ? `${target.name} · ${plural(target.asset_ids.length, "asset", "assets")}`
    : `${target.name} · ${assetAddressLabel(target)}`;
  checkList(
    el("credential-group-align-list"),
    state.credentialGroups.map((group) => ({
      value: group.id,
      label: `${group.name} · ${plural(group.item_ids.length, "credential", "credentials")}`,
    })),
    credentialGroupAlignSelection,
    "credential-group-align",
  );
  el("sheet-scrim").hidden = false;
  el("credential-group-align-sheet").hidden = false;
  document.body.classList.add("sheet-open");
  el("credential-group-align-list").querySelector("input")?.focus();
}

function closeCredentialGroupAlignSheet() {
  if (!el("credential-group-align-sheet") || el("credential-group-align-sheet").hidden) return;
  el("credential-group-align-sheet").hidden = true;
  closeSheetScrim();
  if (credentialGroupAlignReturnFocus && !credentialGroupAlignReturnFocus.hidden) {
    credentialGroupAlignReturnFocus.focus();
  }
  credentialGroupAlignReturnFocus = null;
  credentialGroupAlignTarget = null;
  credentialGroupAlignSelection = new Set();
}

function resetAssetForm() {
  editingAsset = null;
  pendingAssetGroupId = null;
  el("asset-form").reset();
  el("asset-kind").value = "network";
  el("asset-port").value = "0";
  el("asset-allow-private").checked = false;
  el("asset-form-title").textContent = "Add asset";
  el("asset-sheet-meta").textContent = "An IP, subnet, or domain that a credential can open.";
  el("asset-submit").textContent = "Add asset";
  if (el("asset-delete")) el("asset-delete").hidden = true;
  show("asset-alignment-section", false);
  syncAssetFields();
}

function beginAssetEdit(id) {
  const asset = assetById(id);
  if (!asset) return;
  editingAsset = id;
  el("asset-name").value = asset.name;
  let kind = asset.kind;
  let address = asset.address;
  if (kind === "host") {
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(asset.address)) {
      kind = "network";
      address = `${asset.address}/32`;
    } else {
      kind = "domain";
    }
  } else if (kind === "url") {
    try {
      kind = "domain";
      address = new URL(asset.address).hostname;
    } catch {
      kind = "domain";
    }
  }
  el("asset-kind").value = kind;
  el("asset-address").value = address;
  el("asset-port").value = String(asset.port || 0);
  el("asset-allow-private").checked = Boolean(asset.allow_private);
  el("asset-notes").value = asset.notes || "";
  el("asset-form-title").textContent = "Edit asset";
  el("asset-sheet-meta").textContent = `${assetKindLabel(asset.kind)} · ${assetAddressLabel(asset)}`;
  el("asset-submit").textContent = "Save asset";
  if (el("asset-delete")) el("asset-delete").hidden = false;
  show("asset-alignment-section", false);
  show("asset-group-alignment-section", false);
  renderAlignedCredentialGroups(
    "asset-aligned-groups",
    "asset-aligned-groups-count",
    "asset-aligned-groups-empty",
    "asset",
    id,
  );
  syncAssetFields();
  openAssetSheet();
}

function resetAssetGroupForm() {
  editingAssetGroup = null;
  el("asset-group-form").reset();
  el("asset-group-form-title").textContent = "Add asset group";
  el("asset-group-submit").textContent = "Add asset group";
  if (el("asset-group-delete")) el("asset-group-delete").hidden = true;
  show("asset-group-alignment-section", false);
  renderAssetGroupMembers();
}

function beginAssetGroupEdit(id) {
  const group = assetGroupById(id);
  if (!group) return;
  editingAssetGroup = id;
  el("asset-group-name").value = group.name;
  el("asset-group-description").value = group.description || "";
  el("asset-group-form-title").textContent = "Edit asset group";
  el("asset-group-submit").textContent = "Save asset group";
  if (el("asset-group-delete")) el("asset-group-delete").hidden = false;
  show("asset-group-alignment-section", false);
  renderAlignedCredentialGroups(
    "asset-group-aligned-groups",
    "asset-group-aligned-groups-count",
    "asset-group-aligned-groups-empty",
    "assetgroup",
    id,
  );
  renderAssetGroupMembers();
  openAssetGroupSheet();
}

function renderEnrollments() {
  const pending = state.enrollments.filter((entry) => entry.status === "pending");
  const card = el("pending-enrollments-card");
  card.hidden = pending.length === 0;
  el("enrollment-count").textContent = `${pending.length} pending`;
  const list = el("enrollment-list");
  list.textContent = "";
  for (const enrollment of pending) {
    const row = document.createElement("li");
    const body = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = enrollment.name;
    const code = document.createElement("span");
    code.className = "enrollment-code";
    code.textContent = enrollment.code;
    const meta = document.createElement("p");
    meta.className = "muted";
    meta.textContent = `ML-DSA ${enrollment.public_key.slice(0, 16)}… · ML-KEM ${enrollment.kem_public_key.slice(0, 16)}… · expires ${new Date(enrollment.expires_at).toLocaleTimeString()}`;
    body.append(title, code, meta);

    const actions = document.createElement("div");
    actions.className = "row-actions";
    const approve = document.createElement("button");
    approve.type = "button";
    approve.textContent = "Approve";
    approve.addEventListener("click", () => approveEnrollment(enrollment.id));
    const deny = document.createElement("button");
    deny.type = "button";
    deny.className = "danger";
    deny.textContent = "Deny";
    deny.addEventListener("click", () => denyEnrollment(enrollment.id));
    actions.append(approve, deny);
    row.append(body, actions);
    list.append(row);
  }
}

async function approveEnrollment(id) {
  try {
    await api(`/api/enrollments/${id}/approve`, {
      method: "POST",
      body: JSON.stringify({}),
    });
    await loadManagement();
    message("Agent approved.");
  } catch (error) {
    message(error.message, "error");
  }
}

async function denyEnrollment(id) {
  try {
    await api(`/api/enrollments/${id}/deny`, { method: "POST" });
    await loadManagement();
    message("Enrollment denied.");
  } catch (error) {
    message(error.message, "error");
  }
}

function agentFocusPathFrom(li) {
  const path = [];
  let cursor = li;
  while (cursor && cursor.id !== "agent-focus-tree") {
    if (cursor.dataset?.label) path.unshift(cursor.dataset.label);
    cursor = cursor.parentElement?.closest("li");
  }
  return path;
}

function setAgentFocusSelection(kind, id) {
  state.selectedAgentTree = { kind, id };
  renderAgentFocus();
}

function addAgentFocusAction(label, className, handler) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className;
  button.textContent = label;
  button.addEventListener("click", handler);
  el("agent-focus-actions").append(button);
}

function renderAgentFocusRelated(entries) {
  const section = el("agent-focus-related-section");
  const list = el("agent-focus-related");
  if (!section || !list) return;
  list.textContent = "";
  section.hidden = !entries.length;
  for (const entry of entries) {
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.textContent = entry;
    list.append(chip);
  }
}

function renderAgentFocusInspector() {
  const selected = state.selectedAgentTree;
  const node = document.querySelector("#agent-focus-tree .env-focus-node.selected");
  const li = node?.closest("li");
  const kind = selected?.kind || "none";
  const title = li?.dataset.label || (kind === "none" ? "Select an agent" : "Selected");
  const path = li ? agentFocusPathFrom(li) : [];
  const pathNode = el("agent-focus-path");
  pathNode.textContent = "";
  path.forEach((part, index) => {
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.textContent = part;
    pathNode.append(chip);
    if (index < path.length - 1) {
      const arrow = document.createElement("span");
      arrow.className = "arrow";
      arrow.textContent = "→";
      pathNode.append(arrow);
    }
  });

  const group = kind === "group" ? agentGroupById(selected.id) : null;
  const agent = kind === "agent" ? agentById(selected.id) : null;
  el("agent-focus-title").textContent = title;
  el("agent-focus-kind").textContent = kind === "group" ? "Agent group" : kind === "agent" ? "Agent" : "Scope";
  el("agent-focus-meta").textContent = "";
  if (el("agent-focus-lifecycle")) el("agent-focus-lifecycle").textContent = "";
  el("agent-focus-note").textContent = "";
  el("agent-focus-actions").textContent = "";
  renderAgentFocusRelated([]);

  if (group) {
    const members = group.agent_ids.map((id) => agentById(id)).filter(Boolean);
    el("agent-focus-meta").textContent = `${plural(members.length, "agent", "agents")} · inventory group · ${group.can_unlock ? "can unlock the vault" : "vault unlock off"}`;
    el("agent-focus-note").textContent = "An agent group. It only groups agents in the inventory; credentials and targets are aligned in Graft.";
    renderAgentFocusRelated(members.map((entry) => entry.name));
    addAgentFocusAction("Edit group", "", () => beginAgentGroupEdit(group.id));
    addAgentFocusAction("Delete group", "danger", () => deleteAgentGroupFromTree(group.id));
    addAgentFocusAction("Open in Graft", "", () => {
      const graft = state.groups.find((entry) => (entry.agent_group_ids || []).includes(group.id));
      if (!graft) {
        message(`${group.name} is not used by a Graft yet. Drag it from the Graft inventory.`);
        return;
      }
      activateTab("environment");
      setEnvironmentSelection("group", graft.id);
    });
  } else if (agent) {
    const groups = groupsForAgent(agent.id);
    const inventoryGroups = agentGroupsForAgent(agent.id);
    const direct = directItemsForAgent(agent.id);
    el("agent-focus-meta").textContent = `${agent.status} · ${plural(inventoryGroups.length, "agent group", "agent groups")} · ${plural(direct.length, "direct credential", "direct credentials")} · ${agentCanUnlock(agent.id) ? "can unlock the vault" : "vault unlock off"}`;
    if (el("agent-focus-lifecycle")) {
      el("agent-focus-lifecycle").textContent = agentLifecycleText(agent);
    }
    el("agent-focus-note").textContent = agent.status === "revoked"
      ? "This agent is revoked. Credentials and targets are managed through its access groups and Graft."
      : "A machine identity. Credentials and targets are managed through its access groups and Graft.";
    renderAgentFocusRelated([
      ...inventoryGroups.map((entry) => entry.name),
      ...groups.map((entry) => entry.name),
      ...direct.map((entry) => entry.name || entry.id),
    ]);
    addAgentFocusAction("Open in Graft", "", () => {
      state.selectedEnvironment = { kind: "agent", id: agent.id };
      activateTab("environment");
      setEnvironmentSelection("agent", agent.id);
    });
    if (agent.status !== "revoked") {
      addAgentFocusAction("Edit agent", "", () => beginAgentEdit(agent.id));
      addAgentFocusAction(agent.status === "active" ? "Disable" : "Enable", "quiet", () => setAgentEnabled(agent.id, agent.status !== "active"));
    }
    if (agent.status === "active") {
      addAgentFocusAction("Revoke", "quiet", () => revokeAgent(agent.id));
    }
    addAgentFocusAction("Delete", "danger", () => deleteAgent(agent.id, agent.name));
  } else {
    el("agent-focus-note").textContent = "Select an agent in the tree to inspect its inventory.";
  }
}

function renderAgentFocus() {
  const container = el("agent-focus-tree");
  if (!container) return;
  const entries = state.agentGroups.map((group) => ({
    group,
    agents: group.agent_ids.map((id) => agentById(id)).filter(Boolean),
  }));
  const grouped = new Set(entries.flatMap((entry) => entry.agents.map((agent) => agent.id)));
  const ungrouped = state.agents.filter((agent) => !grouped.has(agent.id));
  const active = state.agents.filter((agent) => agent.status === "active").length;

  el("agent-focus-agent-count").textContent = `${state.agents.length}`;
  el("agent-focus-group-count").textContent = `${state.agentGroups.length}`;
  el("agent-focus-active-count").textContent = `${active}`;
  el("agent-focus-agent-label").textContent = state.agents.length === 1 ? "agent" : "agents";
  el("agent-focus-group-label").textContent = state.agentGroups.length === 1 ? "group" : "groups";
  el("agent-focus-empty").hidden = state.agents.length > 0;

  const valid = (state.selectedAgentTree?.kind === "group" && agentGroupById(state.selectedAgentTree.id))
    || (state.selectedAgentTree?.kind === "agent" && agentById(state.selectedAgentTree.id));
  if (!valid) {
    const firstAgent = entries.flatMap((entry) => entry.agents)[0] || ungrouped[0];
    state.selectedAgentTree = firstAgent
      ? { kind: "agent", id: firstAgent.id }
      : state.agentGroups.length
        ? { kind: "group", id: state.agentGroups[0].id }
        : null;
  }

  const children = document.createElement("ul");
  children.className = "tree";
  for (const { group, agents } of entries) {
    const groupNode = focusNode(
      "group",
      group.id,
      group.name,
      plural(agents.length, "agent", "agents"),
      group.can_unlock ? "agent group · unlock" : "agent group",
      {
        selection: "agent",
        movable: false,
        draggable: false,
        badgeClass: group.can_unlock ? "lock" : "",
        unlockIcon: group.can_unlock,
      },
    );
    const groupChildren = document.createElement("ul");
    groupChildren.className = "tree";
    for (const agent of agents) {
      groupChildren.append(focusNode(
        "agent",
        agent.id,
        agent.name,
        `${agent.status} · ${plural(agentGroupsForAgent(agent.id).length, "agent group", "agent groups")}`,
        agent.status,
        { selection: "agent", movable: false, draggable: false, unlockIcon: agentCanUnlock(agent.id) },
      ).li);
    }
    if (groupChildren.children.length) attachFocusChildren(groupNode.li, groupNode.node, groupChildren);
    children.append(groupNode.li);
  }
  if (ungrouped.length) {
    const branch = focusNode("direct", "agent:ungrouped", "Ungrouped agents", plural(ungrouped.length, "agent", "agents"), "exceptions", {
      selection: "agent", movable: false, draggable: false, badgeClass: "direct",
    });
    const inner = document.createElement("ul");
    inner.className = "tree";
    ungrouped.forEach((agent) => inner.append(focusNode(
      "agent",
      agent.id,
      agent.name,
      agent.status,
      agent.status,
      { selection: "agent", movable: false, draggable: false, unlockIcon: agentCanUnlock(agent.id) },
    ).li));
    attachFocusChildren(branch.li, branch.node, inner);
    children.append(branch.li);
  }
  container.textContent = "";
  container.append(children);
  renderAgentFocusInspector();
}

function renderAgents() {
  renderAgentFocus();
}

async function loadTlsStatus() {
  try {
    state.tls = await api("/api/tls");
    renderTls();
  } catch (error) {
    state.tls = null;
    renderTls();
  }
}

function renderTls() {
  const tls = state.tls || { enabled: false, ca_available: false };
  el("tls-pill").textContent = tls.enabled ? "on" : "off";
  el("tls-pill").className = `status-pill ${tls.enabled ? "active" : "disabled"}`;
  el("tls-summary").textContent = tls.enabled
    ? "Remote access is on. Give each agent the CA certificate below."
    : "Remote access is off. Turn it on to let agents connect over TLS without an SSH tunnel.";
  el("tls-details").hidden = !tls.enabled;
  el("tls-enable").hidden = tls.enabled;
  el("tls-disable").hidden = !tls.enabled;
  el("tls-endpoint").textContent = tls.endpoint || "https://vault.example.com:9443";
}

async function setTls(enabled) {
  try {
    await api(enabled ? "/api/tls/enable" : "/api/tls/disable", { method: "POST" });
    await loadTlsStatus();
    message(enabled ? "Remote access is on. Download the CA for each agent." : "Remote access is off.");
  } catch (error) {
    message(error.message, "error");
  }
}

async function loadGuiStatus() {
  try {
    state.gui = await api("/api/gui");
    renderGui();
  } catch (error) {
    state.gui = null;
    renderGui();
  }
}

function guiHostOnly(value) {
  const text = String(value || "").trim();
  if (text.startsWith("[")) {
    const close = text.indexOf("]");
    return close > 0 ? text.slice(0, close + 1) : text;
  }
  const match = /^(.*):(\d+)$/.exec(text);
  return match ? match[1] : text;
}

function guiPortOf(value) {
  const text = String(value || "").trim();
  const match = /:(\d+)$/.exec(text);
  return match ? Number(match[1]) : 8710;
}

function renderGui() {
  const gui = state.gui || { enabled: false, bind: "127.0.0.1:8710", allowed_ips: [] };
  const enabled = Boolean(gui.enabled);
  renderAccessLabel();
  const pill = el("gui-pill");
  if (pill) {
    pill.textContent = enabled ? "network" : "local";
    pill.className = `status-pill ${enabled ? "active" : "disabled"}`;
  }
  const summary = el("gui-summary");
  if (summary) {
    summary.textContent = enabled
      ? "The GUI is available on the network endpoint below. Only sources in the IP allowlist can connect."
      : "The GUI is available on this machine only. Enable network access to reach it from another device.";
  }
  const checkbox = el("gui-enabled");
  if (checkbox) checkbox.checked = enabled;
  const bind = el("gui-bind");
  if (bind) {
    const host = guiHostOnly(gui.bind || gui.local_bind || "127.0.0.1:8710");
    bind.value = host === "127.0.0.1" || host === "[::1]" ? "" : host;
  }
  const port = el("gui-port");
  if (port) port.value = String(guiPortOf(gui.bind || gui.local_bind || "127.0.0.1:8710"));
  const allowed = el("gui-allowed");
  if (allowed) {
    allowed.value = (gui.allowed_ips || [])
      .filter((entry) => entry !== "127.0.0.1/32" && entry !== "::1/128")
      .join("\n");
  }
  const endpointRow = el("gui-endpoint-row");
  if (endpointRow) endpointRow.hidden = !enabled;
  const endpoint = el("gui-endpoint");
  if (endpoint) endpoint.textContent = gui.endpoint || "";
  const disable = el("gui-disable");
  if (disable) disable.hidden = !enabled;
}

async function saveGui(enabled) {
  const allowedIps = el("gui-allowed")
    .value.split(/[\n,]/)
    .map((entry) => entry.trim())
    .filter(Boolean);
  const payload = {
    enabled: Boolean(enabled),
    bind: el("gui-bind").value.trim(),
    port: Number(el("gui-port").value) || 8710,
    allowed_ips: allowedIps,
  };
  try {
    const result = await api("/api/gui", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    state.gui = result;
    renderGui();
    message(
      result.enabled
        ? `Network GUI enabled at ${result.endpoint}. Install the CA certificate on the device you use.`
        : "Web GUI is local only.",
    );
  } catch (error) {
    message(error.message, "error");
  }
}

async function loadUpdateStatus({ check = false } = {}) {
  try {
    state.update = await api("/api/updates");
    renderUpdateSettings();
    if (check && state.update.enabled) await checkForUpdates({ login: true });
  } catch {
    state.update = null;
    renderUpdateSettings();
  }
}

function renderUpdateSettings() {
  const card = el("update-pill");
  if (!card) return;
  const update = state.update || { enabled: false, current_version: state.status?.version || "" };
  const enabled = Boolean(update.enabled);
  card.textContent = enabled ? "on" : "off";
  card.className = `status-pill ${enabled ? "active" : "disabled"}`;
  el("update-summary").textContent = enabled
    ? "Lotus checks GitHub for a newer version when you sign in."
    : "Check GitHub for a newer version when you sign in. This is off by default.";
  el("update-enabled").checked = enabled;
  el("update-save").disabled = state.updateBusy;
  el("update-check").disabled = !enabled || state.updateBusy;
  let text = enabled ? "Update checks are on." : "Update checks are off.";
  let kind = "";
  if (state.installResult) {
    text = state.installResult.message;
    kind = "success";
  } else if (state.updateStatus) {
    const result = state.updateStatus;
    if (result.error) {
      text = `Could not check for updates: ${result.error}`;
      kind = "error";
    } else if (result.update_available) {
      text = result.signed_update
        ? `Update available: v${result.latest_version}.`
        : `Newer GitHub version available: v${result.latest_version}. No signed release is published yet; follow the repository update steps.`;
    } else {
      text = `Lotus v${result.current_version} is up to date${result.latest_version ? ` (GitHub: v${result.latest_version})` : ""}.`;
    }
  }
  const output = el("update-result");
  output.textContent = text;
  output.dataset.kind = kind;
}

function renderUpdateBanner() {
  const banner = el("update-banner");
  if (!banner) return;
  const action = el("update-banner-action");
  const link = el("update-banner-link");
  const result = state.updateStatus;
  if (state.installResult) {
    banner.hidden = false;
    el("update-banner-title").textContent = `Update v${state.installResult.version} verified`;
    el("update-banner-text").textContent = state.installResult.message;
    action.hidden = true;
    link.hidden = true;
    return;
  }
  if (!result || !result.update_available || state.updateDismissedVersion === result.latest_version) {
    banner.hidden = true;
    return;
  }
  banner.hidden = false;
  el("update-banner-title").textContent = `Update available: v${result.latest_version}`;
  el("update-banner-text").textContent = result.signed_update
    ? `A newer signed release is available on GitHub. You are running v${result.current_version}.`
    : `The main branch on GitHub is at v${result.latest_version}. You are running v${result.current_version}; no signed release is published yet.`;
  action.hidden = !result.signed_update;
  action.disabled = state.updateBusy;
  action.textContent = state.updateBusy ? "Updating…" : "Update now";
  if (result.release_url) {
    link.href = result.release_url;
    link.hidden = false;
  } else {
    link.hidden = true;
  }
}

async function checkForUpdates({ manual = false, login = false } = {}) {
  if (state.updateBusy) return;
  if (!state.update) {
    try {
      state.update = await api("/api/updates");
    } catch (error) {
      if (manual) message(error.message, "error");
      return;
    }
  }
  if (!state.update.enabled) {
    renderUpdateSettings();
    if (manual) message("Turn on update checks first.", "error");
    return;
  }
  state.updateBusy = true;
  state.installResult = null;
  renderUpdateSettings();
  renderUpdateBanner();
  try {
    const result = await api("/api/updates/check", { method: "POST" });
    state.updateStatus = result;
    state.updateBusy = false;
    renderUpdateSettings();
    renderUpdateBanner();
    if (!login) {
      if (result.error) message(result.error, "error");
      else if (!result.update_available) message(`Lotus v${result.current_version} is up to date.`);
      else if (!result.signed_update) message(`v${result.latest_version} is on GitHub; no signed release is published yet.`);
      else message(`Update v${result.latest_version} is available.`);
    }
  } catch (error) {
    state.updateBusy = false;
    renderUpdateSettings();
    renderUpdateBanner();
    if (!login) message(error.message, "error");
  }
}

async function installUpdate() {
  if (state.updateBusy) return;
  state.updateBusy = true;
  state.installResult = null;
  renderUpdateSettings();
  renderUpdateBanner();
  message("Downloading and verifying the update…");
  try {
    const result = await api("/api/updates/install", { method: "POST" });
    state.installResult = result;
    state.updateBusy = false;
    renderUpdateSettings();
    renderUpdateBanner();
    message(
      result.installed
        ? "Update verified and installed. Restart lotusd to finish."
        : "Update verified and staged for an administrator.",
      "success",
    );
  } catch (error) {
    state.updateBusy = false;
    renderUpdateSettings();
    renderUpdateBanner();
    message(error.message, "error");
  }
}

async function setAgentEnabled(id, enabled) {
  try {
    await api(`/api/agents/${id}/enabled`, {
      method: "POST",
      body: JSON.stringify({ enabled }),
    });
    await loadManagement();
    message(enabled ? "Agent enabled." : "Agent disabled.");
  } catch (error) {
    message(error.message, "error");
  }
}

async function deleteAgent(id, name) {
  if (!confirm(`Delete agent ${name}? Its group memberships and grants will be removed.`)) {
    return;
  }
  try {
    await api(`/api/agents/${id}/delete`, { method: "POST" });
    await loadManagement();
    message("Agent deleted.");
  } catch (error) {
    message(error.message, "error");
  }
}

const UNGROUPED_CREDENTIALS = "__ungrouped_credentials__";
const UNGROUPED_ASSETS = "__ungrouped_assets__";

function ungroupedCredentialItems() {
  const grouped = new Set(state.credentialGroups.flatMap((credentialGroup) => credentialGroup.item_ids));
  return state.items.filter((item) => !grouped.has(item.id));
}

function ungroupedAssets() {
  const grouped = new Set(state.assetGroups.flatMap((assetGroup) => assetGroup.asset_ids));
  return state.assets.filter((asset) => !grouped.has(asset.id));
}

function credentialGroupMemberIds(id) {
  return id === UNGROUPED_CREDENTIALS
    ? ungroupedCredentialItems().map((item) => item.id)
    : credentialGroupById(id)?.item_ids || [];
}

function assetGroupMemberIds(id) {
  return id === UNGROUPED_ASSETS
    ? ungroupedAssets().map((asset) => asset.id)
    : assetGroupById(id)?.asset_ids || [];
}

function toggleCredentialGroup(id) {
  const wasSelected = id === UNGROUPED_CREDENTIALS
    ? credentialGroupMemberIds(id).every((member) => groupDraftItems.has(member))
    : groupDraftCredentialGroups.has(id);
  if (id === UNGROUPED_CREDENTIALS) {
    if (wasSelected) groupDraftCredentialGroups.delete(id);
    else groupDraftCredentialGroups.add(id);
  } else if (wasSelected) {
    groupDraftCredentialGroups.delete(id);
  } else {
    groupDraftCredentialGroups.add(id);
  }
  for (const member of credentialGroupMemberIds(id)) {
    if (wasSelected) groupDraftItems.delete(member);
    else groupDraftItems.add(member);
  }
  renderGroups();
}

function toggleAssetGroup(id) {
  const wasSelected = id === UNGROUPED_ASSETS
    ? assetGroupMemberIds(id).every((member) => groupDraftAssets.has(member))
    : groupDraftAssetGroups.has(id);
  if (id === UNGROUPED_ASSETS) {
    if (wasSelected) groupDraftAssetGroups.delete(id);
    else groupDraftAssetGroups.add(id);
  } else if (wasSelected) {
    groupDraftAssetGroups.delete(id);
  } else {
    groupDraftAssetGroups.add(id);
  }
  for (const member of assetGroupMemberIds(id)) {
    if (wasSelected) groupDraftAssets.delete(member);
    else groupDraftAssets.add(member);
  }
  renderGroups();
}

function toggleGroupDraftItem(id) {
  if (groupDraftItems.has(id)) groupDraftItems.delete(id);
  else groupDraftItems.add(id);
  renderGroups();
}

function toggleGroupDraftAsset(id) {
  if (groupDraftAssets.has(id)) groupDraftAssets.delete(id);
  else groupDraftAssets.add(id);
  renderGroups();
}

function transferGroupShell(label, selected, hintLabel, onToggle, members) {
  const shell = document.createElement("li");
  shell.className = "transfer-group-shell";
  const head = document.createElement("div");
  head.className = "transfer-item transfer-group-head";
  const text = document.createElement("span");
  text.textContent = label;
  const hint = document.createElement("span");
  hint.className = "transfer-hint";
  hint.textContent = selected ? "Remove" : hintLabel;
  head.append(text, hint);
  head.addEventListener("click", onToggle);
  shell.append(head);
  if (members.length) {
    const children = document.createElement("ul");
    children.className = "transfer-child-list";
    for (const member of members) {
      const child = document.createElement("li");
      child.className = "transfer-item transfer-child";
      const childText = document.createElement("span");
      childText.textContent = member.label;
      const childHint = document.createElement("span");
      childHint.className = "transfer-hint";
      childHint.textContent = member.selected ? "Remove" : "Add";
      child.append(childText, childHint);
      child.addEventListener("click", member.onToggle);
      children.append(child);
    }
    shell.append(children);
  }
  return shell;
}

function transferItem(kind, id, label, selected) {
  const item = document.createElement("li");
  item.className = "transfer-item";
  item.draggable = true;
  const text = document.createElement("span");
  text.textContent = label;
  const hint = document.createElement("span");
  hint.className = "transfer-hint";
  hint.textContent = selected ? "Remove" : "Add";
  item.append(text, hint);
  item.addEventListener("click", () => {
    if (kind === "items") toggleGroupDraftItem(id);
    else if (kind === "credentialgroups") toggleCredentialGroup(id);
    else {
      if (groupDraftAgents.has(id)) groupDraftAgents.delete(id);
      else groupDraftAgents.add(id);
      renderGroups();
    }
  });
  item.addEventListener("dragstart", (event) => {
    event.dataTransfer.setData("text/plain", `${kind}:${id}`);
    event.dataTransfer.effectAllowed = "move";
  });
  return item;
}

function transferAssetItem(kind, id, label, selected) {
  const item = document.createElement("li");
  item.className = "transfer-item";
  const text = document.createElement("span");
  text.textContent = label;
  const hint = document.createElement("span");
  hint.className = "transfer-hint";
  hint.textContent = selected ? "Remove" : "Add";
  item.append(text, hint);
  item.addEventListener("click", () => {
    if (kind === "asset") toggleGroupDraftAsset(id);
    else toggleAssetGroup(id);
  });
  return item;
}

function fillAssetTransferList(list, selected, entries, query) {
  list.textContent = "";
  const needle = query.trim().toLowerCase();
  const ordered = [...entries].sort((left, right) => {
    if (left.kind !== right.kind) return left.kind === "assetgroup" ? -1 : 1;
    return left.label.localeCompare(right.label, undefined, { numeric: true });
  });
  for (const entry of ordered) {
    if (needle && !entry.label.toLowerCase().includes(needle)) continue;
    list.append(transferAssetItem(entry.kind, entry.id, entry.label, selected.has(entry.id)));
  }
  if (!list.children.length) {
    const empty = document.createElement("li");
    empty.className = "transfer-empty";
    empty.textContent = needle ? "No matches." : "No targets.";
    list.append(empty);
  }
}

function fillAssetSelectedList(list, selected, entries) {
  list.textContent = "";
  for (const entry of entries) {
    if (!selected.has(entry.id)) continue;
    list.append(transferAssetItem(entry.kind, entry.id, entry.label, true));
  }
  if (!list.children.length) {
    const empty = document.createElement("li");
    empty.className = "transfer-empty";
    empty.textContent = "No targets authorized.";
    list.append(empty);
  }
}

function fillCredentialGroupTransferList(list, query) {
  list.textContent = "";
  const needle = query.trim().toLowerCase();
  const groups = [...state.credentialGroups].sort((left, right) =>
    left.name.localeCompare(right.name, undefined, { numeric: true }),
  );
  for (const credentialGroup of groups) {
    const members = credentialGroup.item_ids.map((id) => itemById(id)).filter(Boolean);
    const label = `${credentialGroup.name} · ${plural(members.length, "credential", "credentials")}`;
    const haystack = [label, ...members.map((item) => item.name || item.id)].join(" ").toLowerCase();
    if (needle && !haystack.includes(needle)) continue;
    list.append(transferGroupShell(
      label,
      groupDraftCredentialGroups.has(credentialGroup.id),
      "Add all",
      () => toggleCredentialGroup(credentialGroup.id),
      members.map((item) => ({
        label: item.name || item.id,
        selected: groupDraftItems.has(item.id),
        onToggle: () => toggleGroupDraftItem(item.id),
      })),
    ));
  }
  const ungrouped = ungroupedCredentialItems();
  if (ungrouped.length) {
    const label = `Ungrouped credentials · ${plural(ungrouped.length, "credential", "credentials")}`;
    if (!needle || label.toLowerCase().includes(needle)) {
      list.append(transferGroupShell(
        label,
        ungrouped.every((item) => groupDraftItems.has(item.id)),
        "Add all",
        () => toggleCredentialGroup(UNGROUPED_CREDENTIALS),
        ungrouped.map((item) => ({
          label: item.name || item.id,
          selected: groupDraftItems.has(item.id),
          onToggle: () => toggleGroupDraftItem(item.id),
        })),
      ));
    }
  }
  if (!list.children.length) {
    const empty = document.createElement("li");
    empty.className = "transfer-empty";
    empty.textContent = needle ? "No matches." : "No credential groups.";
    list.append(empty);
  }
}

function fillAssetGroupTransferList(list, query) {
  list.textContent = "";
  const needle = query.trim().toLowerCase();
  const groups = [...state.assetGroups].sort((left, right) =>
    left.name.localeCompare(right.name, undefined, { numeric: true }),
  );
  for (const assetGroup of groups) {
    const members = assetGroup.asset_ids.map((id) => assetById(id)).filter(Boolean);
    const label = `${assetGroup.name} · ${plural(members.length, "asset", "assets")}`;
    const haystack = [label, ...members.map((asset) => assetLabel(asset))].join(" ").toLowerCase();
    if (needle && !haystack.includes(needle)) continue;
    list.append(transferGroupShell(
      label,
      groupDraftAssetGroups.has(assetGroup.id),
      "Add all",
      () => toggleAssetGroup(assetGroup.id),
      members.map((asset) => ({
        label: assetLabel(asset),
        selected: groupDraftAssets.has(asset.id),
        onToggle: () => toggleGroupDraftAsset(asset.id),
      })),
    ));
  }
  const ungrouped = ungroupedAssets();
  if (ungrouped.length) {
    const label = `Ungrouped assets · ${plural(ungrouped.length, "asset", "assets")}`;
    if (!needle || label.toLowerCase().includes(needle)) {
      list.append(transferGroupShell(
        label,
        ungrouped.every((asset) => groupDraftAssets.has(asset.id)),
        "Add all",
        () => toggleAssetGroup(UNGROUPED_ASSETS),
        ungrouped.map((asset) => ({
          label: assetLabel(asset),
          selected: groupDraftAssets.has(asset.id),
          onToggle: () => toggleGroupDraftAsset(asset.id),
        })),
      ));
    }
  }
  if (!list.children.length) {
    const empty = document.createElement("li");
    empty.className = "transfer-empty";
    empty.textContent = needle ? "No matches." : "No asset groups.";
    list.append(empty);
  }
}

function fillTransferList(list, kind, selected, values, label, query) {
  list.textContent = "";
  const needle = query.trim().toLowerCase();
  const ordered = [...values].sort((left, right) =>
    label(left).localeCompare(label(right), undefined, { numeric: true }),
  );
  for (const value of ordered) {
    const isSelected = selected.has(value.id);
    const text = label(value);
    if (needle && !text.toLowerCase().includes(needle)) continue;
    list.append(transferItem(kind, value.id, text, isSelected));
  }
  if (!list.children.length) {
    const empty = document.createElement("li");
    empty.className = "transfer-empty";
    empty.textContent = needle ? "No matches." : "Nothing to show.";
    list.append(empty);
  }
}

function plural(count, one, many) {
  return `${count} ${count === 1 ? one : many}`;
}

function itemById(id) {
  return state.items.find((entry) => entry.id === id) || null;
}

function agentById(id) {
  return state.agents.find((entry) => entry.id === id) || null;
}

function groupById(id) {
  return state.groups.find((entry) => entry.id === id) || null;
}

function itemLabel(id) {
  const item = itemById(id);
  return item ? item.name || item.id : "Credential";
}

function agentLabel(id) {
  const agent = agentById(id);
  return agent ? agent.name : "Agent";
}

function agentIdValue(id) {
  const raw = String(id || "");
  return raw.startsWith("agent:") ? raw.slice(6) : raw;
}

function agentDisplayName(id, prefix = "Agent ") {
  const key = agentIdValue(id);
  const agent = agentById(key);
  if (agent && agent.name) return agent.name;
  return key ? `${prefix}${key.slice(0, 8)}…` : prefix.trim();
}

function eventActorLabel(event) {
  const surface = event.source && event.source.surface;
  if (event.actor_type === "human" || surface === "gui") return "Admin GUI";
  if (event.actor_type === "system") return "Vault";
  return agentDisplayName(event.actor_id);
}

function eventTargetLabel(event) {
  const target = String(event.target || "");
  if (!target) return "";
  if (target.startsWith("agent:")) {
    const id = target.slice(6).split(":")[0];
    return agentDisplayName(id);
  }
  if (target.startsWith("host:")) return target.slice(5);
  if (target.startsWith("asset:")) {
    const id = target.split(":")[1] || "";
    const asset = (state.assets || []).find((entry) => entry.id === id);
    return asset && asset.name ? asset.name : id ? `asset ${id.slice(0, 8)}…` : "asset";
  }
  if (target.startsWith("item:")) {
    const id = target.slice(5).split(":")[0];
    return itemLabel(id);
  }
  if (target.startsWith("grant:")) return `grant ${target.slice(6, 14)}…`;
  return target.length > 34 ? `${target.slice(0, 31)}…` : target;
}

function hostForItem(item) {
  const listed = (item?.host || "").trim();
  if (listed) return listed;
  const raw = (item?.url || "").trim();
  if (!raw) return "No host";
  try {
    const value = raw.includes("://") ? raw : `https://${raw}`;
    const parsed = new URL(value);
    return parsed.hostname || "No host";
  } catch {
    return raw.split("/")[0] || "No host";
  }
}

function itemTypeLabel(type) {
  return {
    password: "Login",
    token: "API token",
    ssh: "SSH key",
    cisco: "Cisco device",
    snmp: "SNMP",
    recovery: "Recovery code",
    note: "Secure note",
  }[type] || type || "Credential";
}

function groupsForAgent(agentId) {
  return state.groups.filter((group) => group.agent_ids.includes(agentId));
}

function agentCanUnlock(agentId) {
  const agent = agentById(agentId);
  return (
    agent?.unlock_mode === "allowed" ||
    (agent?.unlock_mode !== "denied" &&
      (groupsForAgent(agentId).some((group) => group.can_unlock) ||
        agentGroupsForAgent(agentId).some((group) => group.can_unlock)))
  );
}

function relativeTime(iso) {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const seconds = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

function agentLifecycleText(agent) {
  const parts = [];
  if (agent.last_seen_at) parts.push(`Last seen ${relativeTime(agent.last_seen_at)}`);
  else parts.push("No authenticated request yet");
  const created = new Date(agent.created_at);
  if (!Number.isNaN(created.getTime())) {
    const days = Math.max(0, Math.floor((Date.now() - created.getTime()) / 86400000));
    parts.push(`Key age ${days}d`);
  }
  const dates = [];
  const season = agentSchedule(agent.id);
  if (season?.expires_at) dates.push(season.expires_at);
  if (season?.auto_delete_at) dates.push(season.auto_delete_at);
  for (const group of groupsForAgent(agent.id)) {
    const groupSeason = groupSchedule(group.id);
    if (groupSeason?.expires_at) dates.push(groupSeason.expires_at);
    if (groupSeason?.auto_delete_at) dates.push(groupSeason.auto_delete_at);
  }
  const next = dates
    .map((value) => new Date(value))
    .filter((date) => !Number.isNaN(date.getTime()) && date.getTime() > Date.now())
    .sort((left, right) => left - right)[0];
  if (next) parts.push(`Next expiry ${next.toLocaleDateString()}`);
  return parts.join(" · ");
}

function agentSchedule(agentId) {
  return state.seasons.find((entry) => entry.agent_id === agentId) || null;
}

function groupSchedule(groupId) {
  return state.groupSeasons.find((entry) => entry.group_id === groupId) || null;
}

function groupHasTimeLock(groupId) {
  const season = groupSchedule(groupId);
  return Boolean(
    season &&
      (season.mode === "window" || season.expires_at || season.auto_delete_at),
  );
}

function agentHasTimeLock(agentId) {
  const season = agentSchedule(agentId);
  if (
    season &&
    (season.mode === "window" || season.expires_at || season.auto_delete_at)
  ) {
    return true;
  }
  return groupsForAgent(agentId).some((group) => groupHasTimeLock(group.id));
}

function agentTimeLockTitle(agentId) {
  const season = agentSchedule(agentId);
  if (
    season &&
    (season.mode === "window" || season.expires_at || season.auto_delete_at)
  ) {
    return `Time-locked: ${season.summary}`;
  }
  const group = groupsForAgent(agentId).find((entry) => groupHasTimeLock(entry.id));
  return group
    ? `Time-locked by group ${group.name}: ${groupSchedule(group.id)?.summary || "access schedule"}`
    : "Time-locked";
}

function directItemsForAgent(agentId) {
  const inherited = new Set(
    groupsForAgent(agentId).flatMap((group) => group.item_ids),
  );
  return state.policies
    .filter((policy) => policy.agent_id === agentId && policy.mode === "grant")
    .map((policy) => policy.item_id)
    .filter((id, index, all) => !inherited.has(id) && all.indexOf(id) === index);
}

function unlockBadgeIcon() {
  const namespace = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(namespace, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "tree-icon");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Can unlock the vault");
  const shackle = document.createElementNS(namespace, "path");
  shackle.setAttribute("d", "M7 10V7a5 5 0 0 1 9.6-2");
  const body = document.createElementNS(namespace, "rect");
  body.setAttribute("x", "5");
  body.setAttribute("y", "10");
  body.setAttribute("width", "14");
  body.setAttribute("height", "10");
  body.setAttribute("rx", "2");
  svg.append(shackle, body);
  return svg;
}

function keyBadgeIcon(titleText = "No brokered credential access") {
  const namespace = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(namespace, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "tree-icon key-icon");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", titleText);
  const bow = document.createElementNS(namespace, "circle");
  bow.setAttribute("cx", "8");
  bow.setAttribute("cy", "12");
  bow.setAttribute("r", "4");
  const shaft = document.createElementNS(namespace, "path");
  shaft.setAttribute("d", "M12 12h9m-3 0v3m-3-3v2");
  const title = document.createElementNS(namespace, "title");
  title.textContent = titleText;
  svg.append(title, bow, shaft);
  return svg;
}

function timeLockBadgeIcon(titleText = "Time-locked") {
  const namespace = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(namespace, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "tree-icon time-icon");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", titleText);
  const shackle = document.createElementNS(namespace, "path");
  shackle.setAttribute("d", "M9 8V6a3 3 0 0 1 6 0v2");
  const face = document.createElementNS(namespace, "circle");
  face.setAttribute("cx", "12");
  face.setAttribute("cy", "13");
  face.setAttribute("r", "6");
  const hands = document.createElementNS(namespace, "path");
  hands.setAttribute("d", "M12 10v3l2 1");
  const title = document.createElementNS(namespace, "title");
  title.textContent = titleText;
  svg.append(title, shackle, face, hands);
  return svg;
}

function stateBadge(kind, active, label) {
  const badge = document.createElement("span");
  badge.className = `state-badge ${kind}${active ? " active" : ""}`;
  badge.title = `${label}: ${active ? "active" : "inactive"}`;
  let icon;
  if (kind === "time") icon = timeLockBadgeIcon(label);
  else if (kind === "unlock") icon = unlockBadgeIcon();
  else icon = keyBadgeIcon(label);
  icon.setAttribute("aria-label", `${label}: ${active ? "active" : "inactive"}`);
  badge.append(icon);
  return badge;
}

function badgeStrip(states) {
  const strip = document.createElement("span");
  strip.className = "state-badges";
  for (const state of states) {
    strip.append(stateBadge(state.kind, state.active, state.label));
  }
  return strip;
}

function agentDisclosureState(agent) {
  if (agent.access_mode === "brokered") return "brokered";
  const modes = groupsForAgent(agent.id).map((group) => groupAccessModeValue(group));
  return modes.includes("brokered") ? "brokered" : "inherit";
}

function agentBadgeStates(agent) {
  const disclosure = agentDisclosureState(agent);
  return [
    {
      kind: "time",
      active: agentHasTimeLock(agent.id),
      label: agentHasTimeLock(agent.id) ? agentTimeLockTitle(agent.id) : "Time lock",
    },
    {
      kind: "unlock",
      active: agentCanUnlock(agent.id),
      label: "Vault unlock",
    },
    { kind: "brokered", active: disclosure === "brokered", label: "Brokered use" },
  ];
}

function groupBadgeStates(group) {
  return [
    {
      kind: "time",
      active: groupHasTimeLock(group.id),
      label: groupHasTimeLock(group.id)
        ? `Time-locked: ${groupSchedule(group.id)?.summary || "access schedule"}`
        : "Time lock",
    },
    {
      kind: "unlock",
      active: Boolean(group.can_unlock),
      label: "Vault unlock",
    },
    { kind: "brokered", active: true, label: "Brokered use" },
  ];
}

function itemHasAssetAlignment(itemId) {
  const item = itemById(itemId);
  return item ? item.has_asset_alignment === true : false;
}

function itemSupportsSsh(itemId) {
  const item = itemById(itemId);
  return Array.isArray(item?.use_modes) && item.use_modes.includes("ssh_exec");
}

function itemSupportsBrokered(itemId) {
  const item = itemById(itemId);
  return (
    Array.isArray(item?.use_modes) &&
    (item.use_modes.includes("proxy") ||
      item.use_modes.includes("ssh_exec") ||
      item.use_modes.includes("snmp"))
  );
}

function policyNeedsUsePolicy(policy) {
  return (
    policy.mode === "grant" &&
    itemSupportsBrokered(policy.item_id) &&
    !itemHasAssetAlignment(policy.item_id)
  );
}

function agentPolicies(agentId) {
  return state.policies.filter((policy) => policy.agent_id === agentId);
}

function agentHasBrokeredAccess(agentId) {
  return agentPolicies(agentId).some(
    (policy) =>
      policy.mode === "proxy" ||
      (policy.mode === "grant" &&
        itemSupportsBrokered(policy.item_id) &&
        itemHasAssetAlignment(policy.item_id)),
  );
}

function agentBrokerProblem(agentId) {
  const policies = agentPolicies(agentId);
  if (!policies.length) return "";
  const stranded = policies.filter(policyNeedsUsePolicy);
  if (stranded.length) {
    const names = [...new Set(stranded.map((policy) => itemLabel(policy.item_id)))];
    return `Brokered access needs an asset alignment: ${names.join(", ")}`;
  }
  return agentHasBrokeredAccess(agentId) ? "" : "No brokered credential access";
}

function agentNeedsKeyIcon(agentId) {
  return agentPolicies(agentId).length > 0 && Boolean(agentBrokerProblem(agentId));
}

function strandedBrokerRules() {
  return state.policies
    .filter(policyNeedsUsePolicy)
    .map((policy) => `${agentLabel(policy.agent_id)} — ${itemLabel(policy.item_id)}`);
}

function renderBrokerWarning() {
  const warning = el("broker-warning");
  if (!warning) return;
  const stranded = strandedBrokerRules();
  warning.hidden = stranded.length === 0;
  warning.textContent = "";
  if (!stranded.length) return;
  const text = document.createElement("span");
  text.textContent = `No target: ${stranded.join("; ")}. Align the credential to an asset for brokered use.`;
  const action = document.createElement("button");
  action.type = "button";
  action.className = "quiet";
  action.textContent = "Align credentials";
  action.addEventListener("click", () => {
    activateTab("environment");
    openAlignmentSheet(action);
  });
  warning.append(text, action);
}

function treeNode(label, kind, children = [], badge = "", icon = "") {
  const li = document.createElement("li");
  const line = document.createElement("span");
  line.className = "tree-label";
  if (icon === "unlock") line.append(unlockBadgeIcon());
  const text = document.createElement("span");
  text.textContent = label;
  line.append(text);
  if (kind) {
    const kindLabel = document.createElement("span");
    kindLabel.className = "tree-kind";
    kindLabel.textContent = kind;
    line.append(kindLabel);
  }
  if (badge) {
    const badgeLabel = document.createElement("span");
    badgeLabel.className = "tree-badge";
    badgeLabel.textContent = badge;
    line.append(badgeLabel);
  }
  li.append(line);
  if (children.length) {
    const list = document.createElement("ul");
    for (const child of children) list.append(child);
    li.append(list);
  }
  return li;
}

function treeList(root) {
  const list = document.createElement("ul");
  list.className = "tree";
  list.append(root);
  return list;
}

function groupTreeRoot(group) {
  const agents = group.agent_ids.map((id) => agentById(id)).filter(Boolean);
  const items = group.item_ids.map((id) => itemById(id)).filter(Boolean);
  const agentNodes = agents.map((agent) =>
    treeNode(agent.name, "agent", [], agent.status, agentCanUnlock(agent.id) ? "unlock" : ""),
  );
  const itemNode = (item) => treeNode(item.name || item.id, itemTypeLabel(item.type), [
    treeNode(hostForItem(item), "host"),
  ]);
  const credentialGroups = state.credentialGroups
    .map((credentialGroup) => ({
      credentialGroup,
      members: credentialGroup.item_ids
        .map((id) => itemById(id))
        .filter((item) => item && group.item_ids.includes(item.id)),
    }))
    .filter((entry) => entry.members.length > 0);
  const groupedItemIds = new Set(credentialGroups.flatMap((entry) => entry.members.map((item) => item.id)));
  const ungroupedItems = items.filter((item) => !groupedItemIds.has(item.id));
  const itemNodes = [
    ...credentialGroups.map(({ credentialGroup, members }) => treeNode(
      credentialGroup.name,
      "credential group",
      members.map(itemNode),
    )),
    ...(ungroupedItems.length
      ? [treeNode(
        credentialGroups.length ? `Ungrouped (${ungroupedItems.length})` : `Credentials (${ungroupedItems.length})`,
        "branch",
        ungroupedItems.map(itemNode),
      )]
      : []),
  ];
  const directAssetNodes = (group.direct_asset_ids || group.asset_ids || [])
    .map((id) => assetById(id))
    .filter(Boolean)
    .map((asset) => treeNode(assetLabel(asset), "asset"));
  const groupAssetNodes = (group.asset_group_ids || [])
    .map((id) => assetGroupById(id))
    .filter(Boolean)
    .map((assetGroup) => treeNode(
      assetGroup.name,
      "assetgroup",
      assetGroup.asset_ids.map((id) => assetById(id)).filter(Boolean)
        .map((asset) => treeNode(assetLabel(asset), "asset")),
    ));
  return treeNode(group.name, "group", [
    treeNode(`Agents (${agents.length})`, "branch", agentNodes),
    treeNode(`Assets (${directAssetNodes.length + groupAssetNodes.length})`, "branch", [
      ...groupAssetNodes,
      ...directAssetNodes,
    ]),
    treeNode(`Credentials (${items.length})`, "branch", itemNodes),
  ], "", group.can_unlock ? "unlock" : "");
}

function renderGroupTree(groupId) {
  const panel = el("group-tree-panel");
  const container = el("group-tree");
  const summary = el("group-tree-summary");
  if (!panel || !container) return;
  const group = groupById(groupId);
  if (!group) {
    panel.hidden = true;
    if (summary) summary.textContent = "";
    return;
  }
  panel.hidden = false;
  if (summary) {
    summary.textContent = `${plural(group.agent_ids.length, "agent", "agents")} · ${plural(group.item_ids.length, "credential", "credentials")}`;
  }
  container.textContent = "";
  container.append(treeList(groupTreeRoot(group)));
}

function agentTreeRoot(agentId) {
  const agent = agentById(agentId);
  if (!agent) return null;
  const groups = groupsForAgent(agentId);
  const direct = directItemsForAgent(agentId);
  const groupNodes = groups.map((group) => {
    const items = group.item_ids.map((id) => itemById(id)).filter(Boolean);
    return treeNode(group.name, "group", items.map((item) =>
      treeNode(item.name || item.id, itemTypeLabel(item.type), [
        treeNode(hostForItem(item), "host"),
      ]),
    ), "", group.can_unlock ? "unlock" : "");
  });
  const directNodes = direct.map((id) => {
    const item = itemById(id);
    return item
      ? treeNode(item.name || item.id, itemTypeLabel(item.type), [treeNode(hostForItem(item), "host")], "direct")
      : null;
  }).filter(Boolean);
  return treeNode(agent.name, "agent", [
    treeNode(`Via groups (${groups.length})`, "inherited", groupNodes),
    treeNode(`Direct (${directNodes.length})`, "direct", directNodes),
  ], "", agentCanUnlock(agentId) ? "unlock" : "");
}

function renderAgentDirectEditor(agentId) {
  const list = el("agent-direct-list");
  const empty = el("agent-direct-empty");
  const count = el("agent-direct-count");
  const select = el("agent-direct-select");
  const add = el("agent-direct-add");
  if (!list || !empty || !count || !select || !add) return;
  const agent = agentById(agentId);
  if (!agent) return;
  const direct = directItemsForAgent(agentId);
  const inherited = new Set(
    groupsForAgent(agentId).flatMap((group) => group.item_ids),
  );
  const available = state.items.filter(
    (item) => !direct.includes(item.id) && !inherited.has(item.id),
  );
  count.textContent = `${direct.length}`;
  empty.hidden = direct.length > 0;
  list.textContent = "";
  for (const id of direct) {
    const item = itemById(id);
    if (!item) continue;
    const row = document.createElement("li");
    const text = document.createElement("div");
    const name = document.createElement("strong");
    name.textContent = item.name || item.id;
    const meta = document.createElement("span");
    meta.className = "muted";
    meta.textContent = `${itemTypeLabel(item.type)} · ${hostForItem(item)} · brokered`;
    text.append(name, meta);
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "danger";
    remove.textContent = "Remove";
    remove.addEventListener("click", () => {
      removeDirectAccess(agent, item).catch((error) => message(error.message));
    });
    row.append(text, remove);
    list.append(row);
  }
  fillSelect(select, available, (item) => item.name || item.id);
  select.disabled = available.length === 0;
  add.disabled = available.length === 0;
}

async function removeDirectAccess(agent, item) {
  if (!window.confirm(`Remove ${agent.name}'s direct access to ${item.name || "this credential"}?`)) return;
  await api("/api/policies/delete", {
    method: "POST",
    body: JSON.stringify({ agent_id: agent.id, item_id: item.id }),
  });
  await loadManagement();
  renderAgentSheet(agent.id);
  message(`Direct access removed: ${agent.name} can no longer use ${item.name || "that credential"}.`);
}

async function grantDirectAccess() {
  const agent = agentById(activeAgentSheetId);
  const item = itemById(el("agent-direct-select").value);
  if (!agent || !item) return;
  await api("/api/policies", {
    method: "POST",
    body: JSON.stringify({
      agent_id: agent.id,
      item_id: item.id,
      mode: "grant",
      high_risk: false,
    }),
  });
  await loadManagement();
  renderAgentSheet(agent.id);
  message(`Direct access granted: ${agent.name} can use ${item.name || "that credential"}.`);
}

async function saveAgentAccessSettings() {
  const agent = agentById(activeAgentSheetId);
  if (!agent) return;
  const button = el("agent-access-save");
  button.disabled = true;
  try {
    await api(`/api/agents/${agent.id}/access`, {
      method: "POST",
      body: JSON.stringify({
        unlock_mode: el("agent-unlock-mode").value,
      }),
    });
    await loadManagement();
    renderAgentSheet(agent.id);
    message("Agent access settings saved.");
  } catch (error) {
    message(error.message, "error");
  } finally {
    button.disabled = false;
  }
}

function renderAgentSheet(agentId) {
  const container = el("agent-tree");
  const title = el("agent-sheet-title");
  const meta = el("agent-sheet-meta");
  const agent = agentById(agentId);
  const root = agentTreeRoot(agentId);
  if (!container || !title || !agent || !root) return;
  activeAgentSheetId = agentId;
  title.textContent = agent.name;
  if (meta) {
    const groups = groupsForAgent(agentId);
    const direct = directItemsForAgent(agentId);
    meta.textContent = `${agent.status} · ${plural(groups.length, "group", "groups")} · ${plural(direct.length, "direct credential", "direct credentials")}`;
    if (el("agent-sheet-lifecycle")) {
      el("agent-sheet-lifecycle").textContent = agentLifecycleText(agent);
    }
  }
  const unlockMode = el("agent-unlock-mode");
  if (unlockMode) unlockMode.value = agent.unlock_mode || "inherit";
  const scheduleSummary = el("agent-schedule-summary");
  if (scheduleSummary) {
    const season = agentSchedule(agentId);
    const group = groupsForAgent(agentId).find((entry) => groupHasTimeLock(entry.id));
    if (season) {
      scheduleSummary.textContent = `${season.summary} · ${season.active_now ? "open now" : "closed now"}`;
    } else if (group) {
      const groupSeason = groupSchedule(group.id);
      scheduleSummary.textContent = `Group ${group.name}: ${groupSeason?.summary || "access schedule"} · ${groupSeason?.active_now ? "open now" : "closed now"}`;
    } else {
      scheduleSummary.textContent = "No schedule — always open.";
    }
  }
  container.textContent = "";
  container.append(treeList(root));
  renderAgentDirectEditor(agentId);
}

function graftTypeCategory(kind) {
  if (kind === "agent" || kind === "agents") return "agent";
  if (kind === "agentgroup") return "group";
  if (kind === "asset" || kind === "assetgroup" || kind === "assets" || kind === "host") return "asset";
  if (kind === "credential" || kind === "credentialgroup" || kind === "credentials" || kind === "direct") return "credential";
  return "group";
}

function graftTypeIconSvg(kind) {
  const category = graftTypeCategory(kind);
  if (kind === "credentialgroup" || kind === "assetgroup" || kind === "group" || kind === "agentgroup" || kind === "agents") {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 3 8l9 5 9-5-9-5Z"/><path d="m3 12 9 5 9-5"/><path d="m3 16 9 5 9-5"/></svg>';
  }
  if (category === "agent") {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="7" width="16" height="12" rx="3"/><path d="M12 3v4"/><circle cx="9" cy="13" r="1"/><circle cx="15" cy="13" r="1"/><path d="M9 17h6"/></svg>';
  }
  if (category === "asset") {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/></svg>';
  }
  if (category === "credential") {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14.8 3.2a5.8 5.8 0 0 0-5.4 7.9L3 17.5V21h3.5v-2.2h2.2v-2.2h2.2l1.5-1.5a5.8 5.8 0 1 0 2.4-11.9Z"/><circle cx="16" cy="8" r="1.3"/></svg>';
  }
  return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 3 8l9 5 9-5-9-5Z"/><path d="m3 12 9 5 9-5"/><path d="m3 16 9 5 9-5"/></svg>';
}

function graftTypeIcon(kind, className = "graft-type-icon") {
  const icon = document.createElement("span");
  icon.className = `${className} ${graftTypeCategory(kind)}`;
  icon.innerHTML = graftTypeIconSvg(kind);
  return icon;
}

function chooseGraftInventory(kind, id, label, chip) {
  if (state.pendingGraftMember?.kind === kind && state.pendingGraftMember?.id === id) {
    state.pendingGraftMember = null;
    chip?.classList.remove("pending");
    message("Selection cleared.");
    return;
  }
  state.pendingGraftMember = { kind, id, label };
  document.querySelectorAll(".graft-inventory-chip.pending").forEach((entry) => entry.classList.remove("pending"));
  chip?.classList.add("pending");
  message(`Selected ${label}. Click an access group to add it.`);
}

document.addEventListener("click", (event) => {
  const chip = event.target.closest(".graft-inventory-chip");
  if (!chip || event.target.closest("button, a, input, select, textarea")) return;
  event.preventDefault();
  event.stopPropagation();
  chooseGraftInventory(chip.dataset.kind, chip.dataset.id, chip.dataset.label || chip.textContent.trim(), chip);
}, true);

function graftInventoryChip(kind, id, label, meta) {
  const chip = document.createElement("div");
  chip.className = `graft-inventory-chip ${kind}`;
  chip.setAttribute("role", "button");
  chip.tabIndex = 0;
  chip.draggable = true;
  chip.dataset.kind = kind;
  chip.dataset.id = id;
  chip.dataset.label = label;
  chip.title = `Drag ${label} onto an access group, or click to select it`;
  chip.append(graftTypeIcon(kind));
  const name = document.createElement("span");
  name.className = "graft-inventory-name";
  name.textContent = label;
  chip.append(name);
  if (meta) {
    const detail = document.createElement("span");
    detail.className = "graft-inventory-meta";
    detail.textContent = meta;
    chip.append(detail);
  }
  chip.addEventListener("dragstart", (event) => {
    const payload = JSON.stringify({ kind, id, label });
    try {
      event.dataTransfer.setData("text/plain", `${kind}:${id}`);
    } catch {
      // Keep the custom payload as a fallback.
    }
    try {
      event.dataTransfer.setData("application/x-lotus-graft-member", payload);
    } catch {
      // Some browsers reject custom MIME types.
    }
    event.dataTransfer.effectAllowed = "copy";
    chip.classList.add("dragging");
  });
  chip.addEventListener("dragend", () => chip.classList.remove("dragging"));
  const choose = () => {
    if (state.pendingGraftMember?.kind === kind && state.pendingGraftMember?.id === id) {
      state.pendingGraftMember = null;
      chip.classList.remove("pending");
      message("Selection cleared.");
      return;
    }
    state.pendingGraftMember = { kind, id, label };
    document.querySelectorAll(".graft-inventory-chip.pending").forEach((entry) => entry.classList.remove("pending"));
    chip.classList.add("pending");
    message(`Selected ${label}. Click an access group to add it.`);
  };
  chip.addEventListener("click", choose);
  chip.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      choose();
    }
  });
  return chip;
}

function graftInventorySubsection(title, entries, kind) {
  const section = document.createElement("div");
  section.className = "graft-inventory-subsection";
  if (title) {
    const head = document.createElement("h4");
    head.append(graftTypeIcon(kind), document.createTextNode(title));
    section.append(head);
  }
  if (!entries.length) {
    const empty = document.createElement("p");
    empty.className = "graft-inventory-empty";
    empty.textContent = "None";
    section.append(empty);
    return section;
  }
  const list = document.createElement("div");
  list.className = "graft-inventory-list";
  entries.forEach((entry) => list.append(entry));
  section.append(list);
  return section;
}

function graftInventoryBox(title, kind, subsections) {
  const box = document.createElement("section");
  box.className = `graft-inventory-box ${graftTypeCategory(kind)}`;
  const head = document.createElement("div");
  head.className = "graft-inventory-box-head";
  const heading = document.createElement("h3");
  heading.append(graftTypeIcon(kind), document.createTextNode(title));
  const total = subsections.reduce((count, subsection) => count + subsection.entries.length, 0);
  const count = document.createElement("span");
  count.className = "graft-inventory-box-count";
  count.textContent = String(total);
  head.append(heading, count);
  const body = document.createElement("div");
  body.className = "graft-inventory-box-body";
  subsections.forEach((subsection) => body.append(
    graftInventorySubsection(subsection.title, subsection.entries, subsection.kind),
  ));
  box.append(head, body);
  return box;
}

function renderGraftInventory() {
  const host = el("env-focus-inventory");
  if (!host) return;
  host.textContent = "";
  const agents = state.agents
    .map((agent) => graftInventoryChip("agent", agent.id, agent.name, agent.status));
  const assets = state.assets
    .map((asset) => graftInventoryChip("asset", asset.id, asset.name, assetKindLabel(asset.kind)));
  const assetGroups = state.assetGroups
    .map((group) => graftInventoryChip("assetgroup", group.id, group.name, plural(group.asset_ids.length, "asset", "assets")));
  const credentialGroups = state.credentialGroups
    .map((group) => graftInventoryChip("credentialgroup", group.id, group.name, plural(group.item_ids.length, "credential", "credentials")));
  const credentials = state.items
    .map((item) => graftInventoryChip("credential", item.id, item.name || item.id, itemTypeLabel(item.type)));
  const agentGroups = state.agentGroups
    .map((group) => graftInventoryChip("agentgroup", group.id, group.name, plural(group.agent_ids.length, "agent", "agents")));
  host.append(
    graftInventoryBox("Agents", "agent", [
      { title: "Agent groups", entries: agentGroups, kind: "agentgroup" },
      { title: "Agents", entries: agents, kind: "agent" },
    ]),
    graftInventoryBox("Assets", "asset", [
      { title: "Asset groups", entries: assetGroups, kind: "assetgroup" },
      { title: "Assets", entries: assets, kind: "asset" },
    ]),
    graftInventoryBox("Credentials", "credential", [
      { title: "Credential groups", entries: credentialGroups, kind: "credentialgroup" },
      { title: "Credentials", entries: credentials, kind: "credential" },
    ]),
  );
}

function graftDragPayload(event) {
  const custom = event.dataTransfer?.getData("application/x-lotus-graft-member");
  if (custom) {
    try {
      const parsed = JSON.parse(custom);
      if (parsed?.kind && parsed?.id) return parsed;
    } catch {
      // Fall through to the plain text payload.
    }
  }
  const raw = event.dataTransfer?.getData("text/plain") || "";
  try {
    const parsed = JSON.parse(raw);
    if (parsed?.kind && parsed?.id) return parsed;
  } catch {
    // Fall through to the colon-delimited payload.
  }
  if (raw.startsWith("focus:")) {
    const [, kind, ...rest] = raw.split(":");
    const id = rest.join(":");
    if (kind && id) return { kind, id };
  }
  const [kind, ...rest] = raw.split(":");
  const id = rest.join(":");
  return kind && id ? { kind, id } : null;
}

function likeItemLabel(kind) {
  return kind === "agent" ? "Agent" : kind === "asset" ? "Asset" : "Credential";
}

function likeItemName(kind, id) {
  if (kind === "agent") return agentById(id)?.name;
  if (kind === "asset") return assetById(id)?.name;
  return itemById(id)?.name || id;
}

async function createLikeItemGroup(kind, firstId, secondId) {
  const first = likeItemName(kind, firstId) || "Item";
  const second = likeItemName(kind, secondId) || "Item";
  const label = likeItemLabel(kind);
  const name = window.prompt(`Name for the new ${label.toLowerCase()} group`, `${first} + ${second}`);
  if (!name || !name.trim()) return;
  const groupName = name.trim().slice(0, 128);
  if (kind === "agent") {
    await api("/api/agent-groups", {
      method: "POST",
      body: JSON.stringify({ name: groupName, description: null, agent_ids: [firstId, secondId] }),
    });
  } else if (kind === "asset") {
    await api("/api/asset-groups", {
      method: "POST",
      body: JSON.stringify({ name: groupName, description: null, asset_ids: [firstId, secondId] }),
    });
  } else {
    await api("/api/credential-groups", {
      method: "POST",
      body: JSON.stringify({ name: groupName, description: null, item_ids: [firstId, secondId] }),
    });
  }
  await loadManagement();
  message(`${label} group “${groupName}” created with ${first} and ${second}.`);
}

function makeLikeItemDropTarget(node, kind, id) {
  if (!["agent", "asset", "credential"].includes(kind)) return;
  node.classList.add("graft-drop-target");
  node.addEventListener("dragenter", (event) => {
    if (!(event.dataTransfer?.types || []).includes("application/x-lotus-graft-member")
      && !(event.dataTransfer?.types || []).includes("text/plain")) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "copy";
    node.classList.add("drop-over");
  });
  node.addEventListener("dragover", (event) => {
    if (!(event.dataTransfer?.types || []).includes("application/x-lotus-graft-member")
      && !(event.dataTransfer?.types || []).includes("text/plain")) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "copy";
    node.classList.add("drop-over");
  });
  node.addEventListener("dragleave", () => node.classList.remove("drop-over"));
  node.addEventListener("drop", (event) => {
    const payload = graftDragPayload(event);
    if (!payload || payload.kind !== kind || payload.id === id) return;
    event.preventDefault();
    event.stopPropagation();
    node.classList.remove("drop-over");
    createLikeItemGroup(kind, id, payload.id)
      .catch((error) => message(error.message, "error"));
  });
}

function makeCredentialAssetDropTarget(node, kind, id) {
  if (!["asset", "assetgroup"].includes(kind)) return;
  const accepts = (event) => (event.dataTransfer?.types || []).includes("application/x-lotus-graft-member")
    || (event.dataTransfer?.types || []).includes("text/plain");
  node.addEventListener("dragenter", (event) => {
    if (!accepts(event)) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "link";
    node.classList.add("drop-over");
  });
  node.addEventListener("dragover", (event) => {
    if (!accepts(event)) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "link";
    node.classList.add("drop-over");
  });
  node.addEventListener("dragleave", () => node.classList.remove("drop-over"));
  node.addEventListener("drop", (event) => {
    const payload = graftDragPayload(event);
    if (!payload || !["credential", "credentialgroup"].includes(payload.kind)) return;
    event.preventDefault();
    event.stopPropagation();
    node.classList.remove("drop-over");
    applyNestedMembership(payload.kind, payload.id, kind, id, node.closest("li.env-focus-item"));
  });
}

function graftPolicyRootId(kind, id, targetLi = null) {
  if (kind === "group") return groupById(id) ? id : null;
  if (["agents", "assets", "credentials"].includes(kind)) {
    const raw = id.startsWith("group:") ? id.slice("group:".length) : id;
    const root = raw.split(":")[0];
    return groupById(root) ? root : null;
  }
  const node = targetLi || document.querySelector(
    `#env-focus-tree li.env-focus-item[data-kind="${CSS.escape(kind)}"][data-node-id="${CSS.escape(id)}"]`,
  );
  return node?.closest('li.env-focus-group[data-kind="group"]')?.dataset.nodeId || null;
}

async function addPolicyRootMember(groupId, kind, id, label = "") {
  const group = groupById(groupId);
  if (!group) return;
  const overrides = {};
  if (kind === "agent") overrides.agent_ids = [...new Set([...(group.direct_agent_ids || []), id])];
  if (kind === "agentgroup") overrides.agent_group_ids = [...new Set([...(group.agent_group_ids || []), id])];
  if (kind === "asset") overrides.asset_ids = [...new Set([...(group.asset_ids || []), id])];
  if (kind === "assetgroup") overrides.asset_group_ids = [...new Set([...(group.asset_group_ids || []), id])];
  if (kind === "credential") overrides.item_ids = [...new Set([...groupDirectItemIds(group), id])];
  if (kind === "credentialgroup") overrides.credential_group_ids = [...new Set([...(group.credential_group_ids || []), id])];
  if (!Object.keys(overrides).length) return;
  await saveGroupPayload(group, overrides);
  message(`${label || "Item"} added to ${group.name}.`);
}

async function scopeCredentialToTarget(groupId, payload, targetKind, targetId, targetLi = null) {
  if (!groupId) {
    message("Could not find a policy for that placement.", "error");
    return;
  }
  const itemIds = payload.kind === "credentialgroup"
    ? (credentialGroupById(payload.id)?.item_ids || [])
    : [payload.id];
  if (!itemIds.length) return;
  const agentId = targetLi?.closest?.('li.env-focus-item[data-kind="agent"]')?.dataset.nodeId || null;
  const agentGroupId = agentId
    ? null
    : targetLi?.closest?.('li.env-focus-item[data-kind="agentgroup"]')?.dataset.nodeId || null;
  for (const itemId of itemIds) {
    // Alignment is part of the Graft placement: putting a credential under an
    // asset or asset group makes it usable there, then the scope narrows the
    // authorization to that branch.
    const links = await api(`/api/items/${itemId}/assets`);
    const assetIds = new Set(links.asset_ids || []);
    const assetGroupIds = new Set(links.asset_group_ids || []);
    if (targetKind === "asset") assetIds.add(targetId);
    if (targetKind === "assetgroup") assetGroupIds.add(targetId);
    await api(`/api/items/${itemId}/assets`, {
      method: "POST",
      body: JSON.stringify({
        asset_ids: [...assetIds],
        asset_group_ids: [...assetGroupIds],
      }),
    });
    await api(`/api/groups/${groupId}/scopes`, {
      method: "POST",
      body: JSON.stringify({
        item_id: itemId,
        target_kind: targetKind,
        target_id: targetId,
        ...(agentId ? { agent_id: agentId } : {}),
        ...(agentGroupId ? { agent_group_id: agentGroupId } : {}),
      }),
    });
  }
  await loadManagement();
  const target = targetKind === "asset" ? assetById(targetId)?.name : assetGroupById(targetId)?.name;
  const scopeOwner = agentId
    ? agentById(agentId)?.name || "one agent"
    : agentGroupId
      ? agentGroupById(agentGroupId)?.name || "one agent group"
      : null;
  message(`Aligned and scoped ${plural(itemIds.length, "credential", "credentials")} to ${target || "that target"}${scopeOwner ? ` for ${scopeOwner}` : ""} in this policy.`);
}

async function applyNestedMembership(kind, id, parentKind, parentId, targetLi = null) {
  try {
    if (kind !== "graft") {
      const policyId = graftPolicyRootId(parentKind, parentId, targetLi);
      if (policyId) {
        await api(`/api/groups/${policyId}/include`, {
          method: "POST",
          body: JSON.stringify({ kind, id }),
        }).catch(() => {});
      }
    }
    if (kind === "graft") {
      const rootId = graftPolicyRootId(parentKind, parentId, targetLi);
      if (!rootId) {
        message("Could not find a policy for that placement.", "error");
        return;
      }
      if (rootId === id) {
        message("A policy cannot contain itself.", "error");
        return;
      }
      await api(`/api/groups/${rootId}/refs`, {
        method: "POST",
        body: JSON.stringify({ child_group_id: id }),
      });
      try {
        await api(`/api/groups/${rootId}/apply`, { method: "POST" });
      } catch {
        // The reference is saved; applying can wait for the next save.
      }
      await loadManagement();
      message(`${groupById(id)?.name || "Policy"} added as a branch of ${groupById(rootId)?.name || "the policy"}.`);
      return;
    }
    if (["agents", "assets", "credentials"].includes(parentKind)) {
      const prefix = `${parentKind}:`;
      const branchGroupId = parentId.startsWith("group:")
        ? parentId.slice("group:".length)
        : parentId.startsWith(prefix)
          ? parentId.slice(prefix.length)
          : "";
      if (branchGroupId && groupById(branchGroupId)) {
        parentKind = "group";
        parentId = branchGroupId;
      }
    }
    if (["asset", "assetgroup"].includes(parentKind) && ["credential", "credentialgroup"].includes(kind)) {
      const rootId = graftPolicyRootId(parentKind, parentId, targetLi);
      if (rootId) {
        const group = groupById(rootId);
        if (group && parentKind === "asset" && !assetsForGroup(group).some((asset) => asset.id === parentId)) {
          await addPolicyRootMember(rootId, "asset", parentId);
        }
        if (group && parentKind === "assetgroup" && !(group.asset_group_ids || []).includes(parentId)) {
          await addPolicyRootMember(rootId, "assetgroup", parentId);
        }
        if (group && kind === "credential" && !group.item_ids.includes(id)) {
          await addPolicyRootMember(rootId, "credential", id);
        }
        if (group && kind === "credentialgroup" && !(group.credential_group_ids || []).includes(id)) {
          await addPolicyRootMember(rootId, "credentialgroup", id);
        }
      }
      await scopeCredentialToTarget(rootId, { kind, id }, parentKind, parentId, targetLi);
      return;
    }
    if (["assetgroup", "credentialgroup"].includes(parentKind)) {
      const targetNode = targetLi || document.querySelector(
        `#env-focus-tree li.env-focus-item[data-kind="${CSS.escape(parentKind)}"][data-node-id="${CSS.escape(parentId)}"]`,
      );
      const graftLi = targetNode?.closest('li.env-focus-group[data-kind="group"]');
      if (!graftLi) {
        message("Group membership is managed on the inventory page; Graft only builds policy.", "error");
        return;
      }
      parentKind = "group";
      parentId = graftLi.dataset.nodeId;
    }
    if (parentKind === "agent" && ["credential", "credentialgroup"].includes(kind)) {
      const itemIds = kind === "credentialgroup" ? (credentialGroupById(id)?.item_ids || []) : [id];
      for (const itemId of itemIds) {
        await api("/api/policies", {
          method: "POST",
          body: JSON.stringify({
            agent_id: parentId,
            item_id: itemId,
            mode: "grant",
            high_risk: false,
          }),
        });
      }
      await loadManagement();
      message(`Granted ${plural(itemIds.length, "credential", "credentials")} to ${agentById(parentId)?.name || "the agent"}.`);
      return;
    }
    if (parentKind === "group" && kind === "group") {
      // A nested group is a layout placement, not a copy. Group membership is
      // owned by the Agents page; Graft must never union members into a group.
      message("Placed in the Graft layout. Group membership stays on the Agents page.");
      return;
    }
    if (parentKind === "group" && ["agent", "agentgroup", "asset", "credential", "assetgroup", "credentialgroup"].includes(kind)) {
      const group = groupById(parentId);
      if (!group) return;
      const overrides = {};
      if (kind === "agent") overrides.agent_ids = [...new Set([...group.direct_agent_ids, id])];
      if (kind === "agentgroup") overrides.agent_group_ids = [...new Set([...group.agent_group_ids, id])];
      if (kind === "asset") overrides.asset_ids = [...new Set([...group.asset_ids, id])];
      if (kind === "credential") overrides.item_ids = [...new Set([...groupDirectItemIds(group), id])];
      if (kind === "assetgroup") overrides.asset_group_ids = [...new Set([...group.asset_group_ids, id])];
      if (kind === "credentialgroup") overrides.credential_group_ids = [...new Set([...group.credential_group_ids, id])];
      await api(`/api/groups/${group.id}/include`, {
        method: "POST",
        body: JSON.stringify({ kind, id }),
      }).catch(() => {});
      await saveGroupPayload(group, overrides);
      message("Nested item added to the access group.");
      return;
    }
    if (parentKind === "agentgroup" && ["credential", "credentialgroup"].includes(kind)) {
      const group = agentGroupById(parentId);
      const itemIds = kind === "credentialgroup" ? (credentialGroupById(id)?.item_ids || []) : [id];
      const agentIds = group?.agent_ids || [];
      for (const agentId of agentIds) {
        for (const itemId of itemIds) {
          await api("/api/policies", {
            method: "POST",
            body: JSON.stringify({
              agent_id: agentId,
              item_id: itemId,
              mode: "grant",
              high_risk: false,
            }),
          });
        }
      }
      await loadManagement();
      message(`Granted ${plural(itemIds.length, "credential", "credentials")} to ${plural(agentIds.length, "agent", "agents")} in ${group?.name || "the group"}.`);
      return;
    }
    const rootId = graftPolicyRootId(parentKind, parentId, targetLi);
    if (rootId) {
      await api(`/api/groups/${rootId}/include`, {
        method: "POST",
        body: JSON.stringify({ kind, id }),
      }).catch(() => {});
      await addPolicyRootMember(rootId, kind, id);
    } else {
      message("Could not find a policy for that placement.", "error");
    }
  } catch (error) {
    message(error.message, "error");
  }
}

function installGraftDropFallback() {
  const tree = el("env-focus-tree");
  if (!tree || tree.dataset.dropFallback) return;
  tree.dataset.dropFallback = "1";
  const accepts = (event) => !envFocusDragging
    && ((event.dataTransfer?.types || []).includes("application/x-lotus-graft-member")
      || (event.dataTransfer?.types || []).includes("text/plain"));
  tree.addEventListener("dragenter", (event) => {
    if (!event.target.closest("li.env-focus-item") || !accepts(event)) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "move";
  });
  tree.addEventListener("dragover", (event) => {
    if (!event.target.closest("li.env-focus-item") || !accepts(event)) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "move";
  });
  tree.addEventListener("drop", (event) => {
    if (event.defaultPrevented || envFocusDragging) return;
    const target = event.target.closest("li.env-focus-item");
    if (!target) return;
    const payload = graftDragPayload(event);
    if (!payload) return;
    event.preventDefault();
    applyNestedMembership(payload.kind, payload.id, target.dataset.kind, target.dataset.nodeId, target);
  });
}

function makeNestDropTarget(node, targetKind, targetId) {
  node.addEventListener("dragenter", (event) => {
    if (event.target.closest("li.env-focus-item") !== node) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "move";
    node.classList.add("drop-over");
  });
  node.addEventListener("dragover", (event) => {
    if (event.target.closest("li.env-focus-item") !== node) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = "move";
    node.classList.add("drop-over");
  });
  node.addEventListener("dragleave", () => node.classList.remove("drop-over"));
  node.addEventListener("drop", (event) => {
    if (event.target.closest("li.env-focus-item") !== node) return;
    const payload = graftDragPayload(event);
    if (!payload) return;
    if (payload.kind === targetKind && payload.id === targetId) return;
    if (payload.kind === targetKind && ["agent", "asset", "credential"].includes(targetKind)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    node.classList.remove("drop-over");
    const targetLi = node.closest("li.env-focus-item");
    if (!targetLi) return;
    const before = snapshotFocusParents();
    if (["agents", "assets", "credentials"].includes(targetKind)) {
      placeFocusNode(payload.kind, payload.id, targetKind, targetId);
      applyNestedMembership(payload.kind, payload.id, targetKind, targetId);
      recordFocusHistory(before);
      return;
    }
    if (["assetgroup", "credentialgroup"].includes(targetKind)) {
      const graftLi = targetLi.closest('li.env-focus-group[data-kind="group"]');
      if (graftLi) {
        placeFocusNode(payload.kind, payload.id, targetKind, targetId);
        applyNestedMembership(payload.kind, payload.id, "group", graftLi.dataset.nodeId);
        recordFocusHistory(before);
      } else {
        message("Group membership is managed on the inventory page; Graft only builds policy.", "error");
      }
      return;
    }
    const targetKey = focusNodeKey(targetLi.dataset.kind, targetLi.dataset.nodeId);
    const source = document.querySelector(
      `#env-focus-tree li.env-focus-item[data-kind="${CSS.escape(payload.kind)}"][data-node-id="${CSS.escape(payload.id)}"]`,
    );
    if (source && source !== targetLi && !source.contains(targetLi) && !targetLi.contains(source)) {
      const childList = ensureFocusChildList(targetLi);
      childList.hidden = false;
      if (focusBranchStartsClosed(targetLi)) state.expandedGraftGroups.add(targetKey);
      const caret = targetLi.querySelector(":scope > .env-focus-node > .env-focus-caret");
      if (caret) {
        caret.textContent = "▾";
        caret.setAttribute("aria-label", "Collapse branch");
      }
      childList.append(source);
    }
    envFocusParents[focusNodeKey(payload.kind, payload.id)] = targetKey;
    saveEnvFocusParents();
    recordFocusHistory(before);
    applyNestedMembership(payload.kind, payload.id, targetKind, targetId);
    message(`Nested ${payload.label || payload.kind} one level deeper.`);
  });
}

function groupDirectItemIds(group) {
  if (Array.isArray(group.direct_item_ids)) {
    return group.direct_item_ids;
  }
  const grouped = new Set(
    (group.credential_group_ids || [])
      .flatMap((id) => credentialGroupById(id)?.item_ids || []),
  );
  return group.item_ids.filter((id) => !grouped.has(id));
}

async function saveGroupPayload(group, overrides = {}) {
  const credentialGroupIds = (group.credential_group_ids || []).filter((id) => credentialGroupById(id));
  const assetGroupIds = (group.asset_group_ids || []).filter((id) => assetGroupById(id));
  const groupedAssets = new Set(assetGroupIds.flatMap((id) => assetGroupById(id)?.asset_ids || []));
  const directAssets = group.direct_asset_ids || group.asset_ids || [];
  const payload = {
    name: group.name,
    high_risk: Boolean(group.high_risk),
    can_unlock: Boolean(group.can_unlock),
    access_mode: group.access_mode,
    item_ids: [...new Set(groupDirectItemIds(group))],
    credential_group_ids: [...new Set(credentialGroupIds)],
    agent_ids: [...new Set(group.direct_agent_ids || [])],
    agent_group_ids: [...new Set(group.agent_group_ids || [])],
    asset_ids: [...new Set(directAssets.filter((id) => !groupedAssets.has(id)))],
    asset_group_ids: [...new Set(assetGroupIds)],
    ...overrides,
  };
  await api(`/api/groups/${group.id}`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
  const applied = await api(`/api/groups/${group.id}/apply`, { method: "POST" });
  await loadManagement();
  return applied;
}

function envCard(kind, id, title, meta, hint, risk = false) {
  const card = document.createElement("div");
  card.className = `env-card ${kind}-card${risk ? " high-risk" : ""}`;
  card.dataset.kind = kind;
  card.dataset.id = id;
  const head = document.createElement("div");
  head.className = "env-card-title";
  const label = document.createElement("span");
  label.textContent = title;
  head.append(label);
  const body = document.createElement("div");
  body.className = "env-card-meta";
  body.textContent = meta;
  card.append(head, body);
  if (hint) {
    const hintLine = document.createElement("div");
    hintLine.className = "env-card-hint";
    hintLine.textContent = hint;
    card.append(hintLine);
  }
  card.addEventListener("click", (event) => {
    if (event.target.closest("button")) return;
    setEnvironmentSelection(kind, id);
  });
  if (kind === "agent" || kind === "credential") {
    card.draggable = true;
    card.addEventListener("dragstart", (event) => {
      event.dataTransfer.setData("text/plain", `${kind}:${id}`);
      event.dataTransfer.effectAllowed = "move";
      card.classList.add("dragging");
    });
    card.addEventListener("dragend", () => card.classList.remove("dragging"));
  }
  if (kind === "group" || kind === "agent") {
    card.addEventListener("dragover", (event) => {
      event.preventDefault();
      event.dataTransfer.dropEffect = "move";
      card.classList.add("drop-active");
    });
    card.addEventListener("dragleave", () => card.classList.remove("drop-active"));
    card.addEventListener("drop", (event) => {
      event.preventDefault();
      card.classList.remove("drop-active");
      const raw = event.dataTransfer.getData("text/plain");
      handleEnvironmentDrop(kind, id, raw).catch((error) => message(error.message));
    });
    const dropHint = document.createElement("div");
    dropHint.className = "drop-label";
    dropHint.textContent = kind === "group"
      ? "Drop credentials or agents here"
      : "Drop a credential here for direct access";
    card.append(dropHint);
  }
  return card;
}

async function handleEnvironmentDrop(targetKind, targetId, raw) {
  const [kind, id] = String(raw || "").split(":");
  if (!kind || !id) return;
  if (targetKind === "group" && kind === "credential") {
    const group = groupById(targetId);
    const item = itemById(id);
    if (!group || !item) return;
    if (group.item_ids.includes(id)) {
      message(`${item.name || "Credential"} is already in ${group.name}.`);
      return;
    }
    state.selectedEnvironment = { kind: "group", id: targetId };
    await saveGroupMembership(group, [...groupDirectItemIds(group), id], group.agent_ids);
    message(`${item.name || "Credential"} added to ${group.name}.`);
    return;
  }
  if (targetKind === "group" && kind === "agent") {
    const group = groupById(targetId);
    const agent = agentById(id);
    if (!group || !agent) return;
    if (agent.status !== "active") {
      message(`Enable ${agent.name} before adding it to a group.`);
      return;
    }
    if (group.agent_ids.includes(id)) {
      message(`${agent.name} is already in ${group.name}.`);
      return;
    }
    state.selectedEnvironment = { kind: "group", id: targetId };
    await saveGroupMembership(group, groupDirectItemIds(group), [...group.agent_ids, id]);
    message(`${agent.name} added to ${group.name}.`);
    return;
  }
  if (targetKind === "agent" && kind === "credential") {
    const agent = agentById(targetId);
    const item = itemById(id);
    if (!agent || !item) return;
    if (agent.status !== "active") {
      message(`Enable ${agent.name} before assigning credentials.`);
      return;
    }
    const via = groupsForAgent(agent.id).find((group) => group.item_ids.includes(id));
    if (via) {
      message(`${item.name || "Credential"} is already available through ${via.name}.`);
      return;
    }
    state.selectedEnvironment = { kind: "agent", id: agent.id };
    await api("/api/policies", {
      method: "POST",
      body: JSON.stringify({
        agent_id: agent.id,
        item_id: id,
        mode: "grant",
        high_risk: false,
      }),
    });
    await loadManagement();
    message(`Direct access granted: ${agent.name} can use ${item.name || "credential"}.`);
  }
}

function groupAccessModeValue(group) {
  return group.access_mode === "inherit" ? "inherit" : "brokered";
}

async function saveGroupMembership(group, itemIds, agentIds) {
  await api(`/api/groups/${group.id}`, {
    method: "POST",
    body: JSON.stringify({
      name: group.name,
      high_risk: Boolean(group.high_risk),
      can_unlock: Boolean(group.can_unlock),
      item_ids: itemIds,
      credential_group_ids: group.credential_group_ids || [],
      agent_ids: agentIds,
      asset_ids: group.asset_ids || [],
      asset_group_ids: group.asset_group_ids || [],
    }),
  });
  await api(
    `/api/groups/${group.id}/apply`,
    { method: "POST" },
  );
  await loadManagement();
}

function setEnvironmentSelection(kind, id) {
  state.selectedEnvironment = { kind, id };
  syncEnvironmentSelection();
  renderEnvironmentTree();
  renderEnvironmentFocus();
}

function syncEnvironmentSelection() {
  const selected = state.selectedEnvironment;
  for (const node of document.querySelectorAll(".env-card.selected, .group-row.selected")) {
    node.classList.remove("selected");
  }
  if (!selected) return;
  if (selected.kind === "group") {
    const row = document.querySelector(`.group-row[data-group-id="${selected.id}"]`);
    if (row) row.classList.add("selected");
  } else {
    const card = document.querySelector(`.env-card[data-kind="${selected.kind}"][data-id="${selected.id}"]`);
    if (card) card.classList.add("selected");
  }
}

function credentialTreeRoot(item) {
  const groups = state.groups.filter((group) => group.item_ids.includes(item.id));
  const directAgents = state.agents.filter((agent) =>
    directItemsForAgent(agent.id).includes(item.id),
  );
  const groupNodes = groups.map((group) => {
    const agents = group.agent_ids.map((id) => agentById(id)).filter(Boolean);
    return treeNode(group.name, "group", agents.map((agent) =>
      treeNode(agent.name, "agent", [], agent.status),
    ));
  });
  return treeNode(item.name || item.id, itemTypeLabel(item.type), [
    treeNode(hostForItem(item), "host"),
    treeNode(`Groups (${groups.length})`, "branch", groupNodes),
    treeNode(`Direct agents (${directAgents.length})`, "direct",
      directAgents.map((agent) => treeNode(agent.name, "agent", [], agent.status))),
  ]);
}

function hostTreeRoot(host) {
  const items = state.items.filter((item) => hostForItem(item) === host);
  return treeNode(host, "host", items.map((item) => {
    const groups = state.groups.filter((group) => group.item_ids.includes(item.id));
    return treeNode(item.name || item.id, itemTypeLabel(item.type), [
      treeNode(`Groups (${groups.length})`, "branch",
        groups.map((group) => treeNode(group.name, "group"))),
    ]);
  }));
}

function renderEnvironmentTree() {
  const container = el("env-tree");
  const title = el("env-tree-title");
  const summary = el("env-tree-summary");
  const empty = el("env-tree-empty");
  const actions = el("env-tree-actions");
  if (!container || !title || !summary || !empty || !actions) return;
  const selected = state.selectedEnvironment;
  const group = selected?.kind === "group" ? groupById(selected.id) : null;
  const agent = selected?.kind === "agent" ? agentById(selected.id) : null;
  const item = selected?.kind === "credential" ? itemById(selected.id) : null;
  const hostExists = selected?.kind === "host"
    && state.items.some((entry) => hostForItem(entry) === selected.id);

  let root = null;
  actions.hidden = true;
  if (group) {
    root = groupTreeRoot(group);
    title.textContent = group.name;
    summary.textContent = `${plural(group.agent_ids.length, "agent", "agents")} · ${plural(group.item_ids.length, "credential", "credentials")}`;
    actions.hidden = false;
    el("env-tree-edit").textContent = "Edit group";
    el("env-tree-delete").textContent = "Remove from Graft";
    show("env-tree-delete", true);
  } else if (agent) {
    root = agentTreeRoot(agent.id);
    title.textContent = agent.name;
    summary.textContent = `Agent · ${agent.status}`;
    actions.hidden = false;
    el("env-tree-edit").textContent = "Edit agent access";
    show("env-tree-delete", false);
  } else if (item) {
    root = credentialTreeRoot(item);
    title.textContent = item.name || item.id;
    summary.textContent = `Credential · ${itemTypeLabel(item.type)} · ${hostForItem(item)}`;
  } else if (hostExists) {
    root = hostTreeRoot(selected.id);
    title.textContent = selected.id;
    summary.textContent = "Host";
  } else {
    title.textContent = "Access tree";
    summary.textContent = "Select a group, agent, credential, or host.";
  }
  container.textContent = "";
  if (!root) {
    empty.hidden = false;
    return;
  }
  empty.hidden = true;
  container.append(treeList(root));
}

function renderEnvironment() {
  const listAgents = el("env-agents");
  const listItems = el("env-credentials");
  const listAssets = el("env-assets");
  if (!listAgents || !listItems || !listAssets) return;
  listAgents.textContent = "";
  listItems.textContent = "";
  listAssets.textContent = "";

  for (const agent of state.agents) {
    const groups = groupsForAgent(agent.id);
    const direct = directItemsForAgent(agent.id);
    const meta = `${agent.status} · ${plural(groups.length, "group", "groups")} · ${plural(direct.length, "direct credential", "direct credentials")}`;
    const card = envCard("agent", agent.id, agent.name, meta, "Drop a credential for direct access");
    card.querySelector(".env-card-title")?.append(" ", badgeStrip(agentBadgeStates(agent)));
    const editAccess = document.createElement("button");
    editAccess.type = "button";
    editAccess.className = "quiet env-card-action";
    editAccess.textContent = "Edit access";
    editAccess.addEventListener("click", (event) => {
      event.stopPropagation();
      openAgentSheet(agent.id, editAccess);
    });
    card.append(editAccess);
    listAgents.append(card);
  }
  for (const item of state.items) {
    const targets = (item.asset_ids || []).length + (item.asset_group_ids || []).length;
    const card = envCard(
      "credential",
      item.id,
      item.name || item.id,
      `${itemTypeLabel(item.type)} · ${plural(targets, "target", "targets")}`,
      "Drag to a group or agent",
    );
    listItems.append(card);
  }
  for (const asset of state.assets) {
    const address = asset.kind === "host" && asset.port !== 22
      ? `${asset.address}:${asset.port}`
      : asset.address;
    const card = envCard(
      "asset",
      asset.id,
      asset.name,
      `${assetKindLabel(asset.kind)} · ${address}`,
      "",
    );
    listAssets.append(card);
  }

  el("env-agent-total").textContent = `${state.agents.length}`;
  el("env-item-total").textContent = `${state.items.length}`;
  el("env-asset-total").textContent = `${state.assets.length}`;
  el("env-agent-empty").hidden = state.agents.length > 0;
  el("env-item-empty").hidden = state.items.length > 0;
  el("env-asset-empty").hidden = state.assets.length > 0;

  const current = state.selectedEnvironment;
  const stillExists = current?.kind === "root" || current?.kind === "direct"
    ? true
    : current?.kind === "group" ? Boolean(groupById(current.id)) && graftVisible("group", current.id)
    : current?.kind === "agent" ? Boolean(agentById(current.id)) && graftVisible("agent", current.id)
    : current?.kind === "credential" ? Boolean(itemById(current.id)) && graftVisible("credential", current.id)
    : current?.kind === "asset" ? Boolean(assetById(current.id)) && graftVisible("asset", current.id)
    : current?.kind === "assetgroup" ? Boolean(assetGroupById(current.id)) && graftVisible("assetgroup", current.id)
    : current?.kind === "credentialgroup" ? Boolean(credentialGroupById(current.id)) && graftVisible("credentialgroup", current.id)
    : false;
  if (!stillExists) {
    const firstGroup = state.groups.find((group) => graftVisible("group", group.id));
    const firstAgent = state.agents.find((agent) => graftVisible("agent", agent.id));
    state.selectedEnvironment = firstGroup
      ? { kind: "group", id: firstGroup.id }
      : firstAgent
        ? { kind: "agent", id: firstAgent.id }
        : null;
  }
  syncEnvironmentSelection();
  renderEnvironmentTree();
  renderEnvironmentFocus();
}

function focusOrdered(scope, values, idOf) {
  const stored = Array.isArray(envFocusOrder[scope]) ? envFocusOrder[scope] : [];
  const rank = new Map(stored.map((id, index) => [id, index]));
  return [...values].sort((left, right) => {
    const leftRank = rank.has(idOf(left)) ? rank.get(idOf(left)) : Number.MAX_SAFE_INTEGER;
    const rightRank = rank.has(idOf(right)) ? rank.get(idOf(right)) : Number.MAX_SAFE_INTEGER;
    return leftRank - rightRank;
  });
}

function focusList(scope) {
  const list = document.createElement("ul");
  list.dataset.scope = scope;
  return list;
}

function focusBranchStartsClosed(li) {
  return li.classList.contains("env-focus-group")
    || li.classList.contains("env-focus-assetgroup")
    || li.classList.contains("env-focus-credentialgroup");
}

function expandFocusTree(container) {
  for (const list of container.querySelectorAll("ul")) {
    const branch = list.parentElement && list.parentElement.closest("li.env-focus-item");
    const expanded = branch && state.expandedGraftGroups.has(focusNodeKey(branch.dataset.kind, branch.dataset.nodeId));
    list.hidden = Boolean(branch && focusBranchStartsClosed(branch) && !expanded);
  }
  for (const caret of container.querySelectorAll(".env-focus-caret")) {
    if (caret.classList.contains("empty")) continue;
    const branch = caret.closest("li.env-focus-item");
    const expanded = branch && state.expandedGraftGroups.has(focusNodeKey(branch.dataset.kind, branch.dataset.nodeId));
    const closed = Boolean(branch && focusBranchStartsClosed(branch) && !expanded);
    caret.textContent = closed ? "▸" : "▾";
    caret.setAttribute("aria-label", closed ? "Expand branch" : "Collapse branch");
  }
}

function attachFocusChildren(li, node, children) {
  li.append(children);
  const caret = node.querySelector(".env-focus-caret");
  if (!caret) return;
  caret.classList.remove("empty");
  const key = focusNodeKey(li.dataset.kind, li.dataset.nodeId);
  const startsClosed = focusBranchStartsClosed(li) && !state.expandedGraftGroups.has(key);
  children.hidden = startsClosed;
  caret.textContent = startsClosed ? "▸" : "▾";
  caret.setAttribute("aria-label", startsClosed ? "Expand branch" : "Collapse branch");
  caret.addEventListener("click", (event) => {
    event.stopPropagation();
    const hidden = children.hidden;
    children.hidden = !hidden;
    if (focusBranchStartsClosed(li)) {
      if (hidden) state.expandedGraftGroups.add(key);
      else state.expandedGraftGroups.delete(key);
    }
    caret.textContent = hidden ? "▾" : "▸";
    caret.setAttribute("aria-label", hidden ? "Collapse branch" : "Expand branch");
  });
  caret.dataset.branchWired = "1";
}

function focusToolButton(className, title, ariaLabel, svg) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = `env-focus-tool ${className}`;
  button.title = title;
  button.setAttribute("aria-label", ariaLabel);
  button.innerHTML = svg;
  return button;
}

function graftParentPolicy(li) {
  const parentLi = li.parentElement?.closest('li.env-focus-item[data-kind="group"]');
  return parentLi ? groupById(parentLi.dataset.nodeId) : null;
}

async function removePolicyMember(group, kind, id) {
  // Removal is always policy-local. The inventory group link stays intact,
  // so X hides the item here instead of changing every other policy.
  return api(`/api/groups/${group.id}/exclude`, {
    method: "POST",
    body: JSON.stringify({ kind, id }),
  });
}

function placeFocusNode(kind, id, targetKind, targetId) {
  const key = focusNodeKey(kind, id);
  const parentKey = focusNodeKey(targetKind, targetId);
  if (!key || key === parentKey) return;
  if (focusDescendantKeys(key).includes(parentKey)) return;
  envFocusParents[key] = parentKey;
  saveEnvFocusParents();
}

function focusDescendantKeys(key) {
  const descendants = [];
  const pending = [key];
  const seen = new Set([key]);
  while (pending.length) {
    const parent = pending.pop();
    for (const [child, childParent] of Object.entries(envFocusParents)) {
      if (childParent !== parent || seen.has(child)) continue;
      seen.add(child);
      descendants.push(child);
      pending.push(child);
    }
  }
  return descendants;
}

function splitFocusNodeKey(key) {
  const separator = key.indexOf(":");
  return separator < 0 ? [key, ""] : [key.slice(0, separator), key.slice(separator + 1)];
}

async function removeGraftDescendants(group, parentKey) {
  let removed = 0;
  let revoked = 0;
  const descendants = focusDescendantKeys(parentKey);
  for (const childKey of descendants) {
    delete envFocusParents[childKey];
    const [childKind, childId] = splitFocusNodeKey(childKey);
    if (childKind === "group" || childKind === "groupref") continue;
    try {
      const result = await removePolicyMember(group, childKind, childId);
      if (result.removed) removed += 1;
      revoked += Number(result.revoked || 0);
    } catch (error) {
      message(`Could not remove ${childKind} ${childId}: ${error.message}`, "error");
    }
  }
  if (descendants.length) saveEnvFocusParents();
  return { removed, revoked };
}

async function removeFromGraftPolicy(li, kind, id, title) {
  const group = graftParentPolicy(li);
  if (!group) {
    const policy = kind === "group" ? groupById(id) : null;
    if (policy) {
      if (!window.confirm(`Delete policy ${policy.name}? This removes the policy and everything in it. Inventory is untouched.`)) return;
      try {
        await api(`/api/groups/${id}/delete`, { method: "POST" });
        await loadManagement();
        message("Policy deleted.");
      } catch (error) {
        message(error.message, "error");
      }
      return;
    }
    message(`${title} is inventory, not a member of a Graft policy.`, "error");
    return;
  }
  if (kind === "group") {
    const cascade = await removeGraftDescendants(group, focusNodeKey(kind, id));
    li.remove();
    delete envFocusParents[focusNodeKey(kind, id)];
    saveEnvFocusParents();
    message(`${title} removed from this Graft layout, including ${cascade.removed} nested member${cascade.removed === 1 ? "" : "s"}. The group itself is unchanged.`);
    return;
  }
  if (kind === "groupref") {
    const cascade = await removeGraftDescendants(group, focusNodeKey(kind, id));
    const result = await api(`/api/groups/${group.id}/refs/delete`, {
      method: "POST",
      body: JSON.stringify({ child_group_id: id }),
    });
    await api(`/api/groups/${group.id}/apply`, { method: "POST" }).catch(() => {});
    await loadManagement();
    li.remove();
    delete envFocusParents[focusNodeKey(kind, id)];
    saveEnvFocusParents();
    const revoked = Number(result.revoked || 0) + cascade.revoked;
    message(`${title} removed as a branch of ${group.name}, including ${cascade.removed} nested member${cascade.removed === 1 ? "" : "s"}.${revoked ? ` ${revoked} access rule${revoked === 1 ? "" : "s"} revoked.` : ""} The policy itself is unchanged.`);
    return;
  }
  const cascade = await removeGraftDescendants(group, focusNodeKey(kind, id));
  const result = await removePolicyMember(group, kind, id);
  await loadManagement();
  if (result.removed) {
    li.remove();
    delete envFocusParents[focusNodeKey(kind, id)];
    saveEnvFocusParents();
  }
  const revoked = Number(result.revoked || 0) + cascade.revoked;
  const nested = cascade.removed ? ` and ${cascade.removed} nested member${cascade.removed === 1 ? "" : "s"}` : "";
  message(result.removed
    ? `${title}${nested} removed from ${group.name}. Inventory is unchanged.${revoked ? ` ${revoked} access rule${revoked === 1 ? "" : "s"} revoked.` : ""}`
    : `${title} was not part of ${group.name}.`);
}

async function renamePolicyRoot(id) {
  const group = groupById(id);
  if (!group) return;
  const next = window.prompt("Rename policy group", group.name);
  if (!next || !next.trim() || next.trim() === group.name) return;
  const name = next.trim().slice(0, 128);
  await saveGroupPayload(group, { name });
  message(`Policy renamed to ${name}.`);
}

async function renameFocusNode(kind, id, title) {
  const next = window.prompt(`Rename ${title}`, title);
  if (!next || !next.trim() || next.trim() === title) return;
  const name = next.trim().slice(0, 128);
  if (kind === "group") {
    const group = groupById(id);
    if (!group) return;
    await saveGroupPayload(group, { name });
  } else if (kind === "agent") {
    await api(`/api/agents/${id}`, { method: "POST", body: JSON.stringify({ name }) });
    await loadManagement();
  } else if (kind === "credential") {
    await api(`/api/items/${id}/rename`, { method: "POST", body: JSON.stringify({ name }) });
    await loadManagement();
  } else if (kind === "credentialgroup") {
    const group = state.credentialGroups.find((entry) => entry.id === id);
    if (!group) return;
    await api(`/api/credential-groups/${id}`, {
      method: "POST",
      body: JSON.stringify({ name, description: group.description || "", item_ids: group.item_ids || [] }),
    });
    await loadManagement();
  } else if (kind === "assetgroup") {
    const group = state.assetGroups.find((entry) => entry.id === id);
    if (!group) return;
    await api(`/api/asset-groups/${id}`, {
      method: "POST",
      body: JSON.stringify({ name, description: group.description || "", asset_ids: group.asset_ids || [] }),
    });
    await loadManagement();
  } else if (kind === "agentgroup") {
    const group = state.agentGroups.find((entry) => entry.id === id);
    if (!group) return;
    await api(`/api/agent-groups/${id}`, {
      method: "POST",
      body: JSON.stringify({ name, description: group.description || "", agent_ids: group.agent_ids || [] }),
    });
    await loadManagement();
  } else if (kind === "asset") {
    const asset = state.assets.find((entry) => entry.id === id);
    if (!asset) return;
    await api(`/api/assets/${id}`, {
      method: "POST",
      body: JSON.stringify({
        name,
        kind: asset.kind || "domain",
        address: asset.address || "",
        port: asset.port || 0,
        allow_private: Boolean(asset.allow_private),
        notes: asset.notes || "",
      }),
    });
    await loadManagement();
  } else {
    return;
  }
  message(`Renamed to ${name}.`);
}

function deleteInventoryNode(kind, id, title) {
  if (kind === "credential") return deleteCredentialById(id);
  if (kind === "asset") return deleteAssetFromTree(id);
  if (kind === "assetgroup") return deleteAssetGroupFromTree(id);
  if (kind === "credentialgroup") return deleteCredentialGroupFromTree(id);
  if (kind === "agent") return deleteAgent(id, title);
  if (kind === "group") return deleteAgentGroupFromTree(id);
  return null;
}

async function deleteCredentialById(id) {
  const item = itemById(id);
  if (!item) return;
  if (!window.confirm(`Delete ${item.name || "this credential"}? This removes the credential from the vault, not just from one group.`)) return;
  try {
    await api(`/api/items/${id}/delete`, { method: "POST" });
    if (state.selected?.id === id) {
      state.selected = null;
      resetCredentialForm();
      show("detail", false);
      show("detail-empty", true);
    }
    await loadItems();
    await loadManagement();
    message("Credential deleted.");
  } catch (error) {
    message(error.message, "error");
  }
}

function focusNode(kind, id, title, subtitle, badge = "", options = {}) {
  const li = document.createElement("li");
  li.className = `env-focus-item env-focus-${kind}`;
  li.dataset.kind = kind;
  li.dataset.nodeId = id;
  li.dataset.label = title;
  if (options.policyRoot) li.dataset.policyRoot = "1";
  li.style.setProperty("--env-indent", "0");

  const node = document.createElement("div");
  node.className = "env-focus-node";
  node.tabIndex = 0;
  node.dataset.kind = kind;
  node.dataset.id = id;
  const selected = options.selection === "agent" ? state.selectedAgentTree : state.selectedEnvironment;
  if (selected?.kind === kind && selected?.id === id) {
    node.classList.add("selected");
  }

  const caret = document.createElement("button");
  caret.type = "button";
  caret.className = "env-focus-caret empty";
  caret.textContent = "";
  caret.tabIndex = -1;

  const mark = document.createElement("span");
  mark.className = "env-focus-mark";
  mark.setAttribute("aria-hidden", "true");
  mark.append(graftTypeIcon(kind, "env-focus-mark-icon"));

  const main = document.createElement("div");
  main.className = "env-focus-main";
  const titleRow = document.createElement("div");
  titleRow.className = "env-focus-title";
  if (options.unlockIcon) titleRow.append(unlockBadgeIcon());
  const strong = document.createElement("strong");
  strong.textContent = title;
  titleRow.append(strong);
  if (badge) {
    const badgeNode = document.createElement("span");
    badgeNode.className = `env-focus-badge ${options.badgeClass || ""}`.trim();
    badgeNode.textContent = badge;
    titleRow.append(badgeNode);
  }
  const sub = document.createElement("div");
  sub.className = "env-focus-sub";
  sub.textContent = subtitle || "";
  main.append(titleRow, sub);

  const tools = document.createElement("div");
  tools.className = "env-focus-tools";
  const toolSvg = (paths) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;
  if (renderingGraft && kind !== "root") {
    const tabLeft = focusToolButton(
      "tab-left",
      "Move left in the hierarchy",
      `Move ${title} left in the hierarchy`,
      toolSvg('<path d="M3 6h18M3 18h18"/><path d="M13 12H5"/><path d="m8 8-4 4 4 4"/>'),
    );
    tabLeft.addEventListener("click", (event) => {
      event.stopPropagation();
      setFocusIndent(li, kind, id, -1);
    });
    const tabRight = focusToolButton(
      "tab-right",
      "Move right in the hierarchy",
      `Move ${title} right in the hierarchy`,
      toolSvg('<path d="M3 6h18M3 18h18"/><path d="M7 12h8"/><path d="m12 8 4 4-4 4"/>'),
    );
    tabRight.addEventListener("click", (event) => {
      event.stopPropagation();
      setFocusIndent(li, kind, id, 1);
    });
    tools.append(tabLeft, tabRight);
  }
  if (renderingGraft && options.movable !== false && kind !== "root") {
    const up = document.createElement("button");
    up.type = "button";
    up.textContent = "↑";
    up.title = `Move ${title} up`;
    up.setAttribute("aria-label", `Move ${title} up`);
    up.addEventListener("click", (event) => moveFocusNode(event, li, -1));
    const down = document.createElement("button");
    down.type = "button";
    down.textContent = "↓";
    down.title = `Move ${title} down`;
    down.setAttribute("aria-label", `Move ${title} down`);
    down.addEventListener("click", (event) => moveFocusNode(event, li, 1));
    tools.append(up, down);
  }
  const inventoryKinds = ["group", "groupref", "agentgroup", "agent", "credential", "credentialgroup", "asset", "assetgroup"];
  if (!renderingGraft && inventoryKinds.includes(kind)) {
    if (kind === "group" && options.selection === "agent") {
      appendInventoryGroupAdd(node, "agentgroup", id, title, tools);
    }
    appendInventoryCopy(node, kind, id, title, tools);
    const remove = focusToolButton(
      "delete-inventory-item",
      `Delete ${title}`,
      `Delete ${title} from inventory`,
      toolSvg('<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 15H6L5 6"/><path d="M10 11v6M14 11v6"/>'),
    );
    remove.addEventListener("click", (event) => {
      event.stopPropagation();
      Promise.resolve(deleteInventoryNode(kind, id, title))
        .catch((error) => message(error.message, "error"));
    });
    tools.append(remove);
  }
  if (renderingGraft && ["group", "agentgroup", "agent", "credential", "credentialgroup", "asset", "assetgroup"].includes(kind)) {
    const rename = focusToolButton(
      "rename-row",
      `Rename ${title}`,
      `Rename ${title}`,
      toolSvg('<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/>'),
    );
    rename.addEventListener("click", (event) => {
      event.stopPropagation();
      renameFocusNode(kind, id, title).catch((error) => message(error.message, "error"));
    });
    tools.append(rename);
  }
  if (renderingGraft && inventoryKinds.includes(kind)) {
    const policyRoot = Boolean(options.policyRoot);
    const label = policyRoot ? `Delete policy ${title}` : `Remove ${title} from this policy`;
    const hint = policyRoot
      ? "Delete this policy and its access; the inventory objects stay"
      : `Remove ${title} from this policy only; the inventory object stays`;
    const remove = focusToolButton(
      "remove-from-policy",
      label,
      hint,
      toolSvg('<path d="M18 6 6 18"/><path d="m6 6 12 12"/>'),
    );
    remove.addEventListener("click", (event) => {
      event.stopPropagation();
      removeFromGraftPolicy(li, kind, id, title)
        .catch((error) => message(error.message, "error"));
    });
    tools.append(remove);
  }

  node.append(caret, mark, main, tools);
  if (renderingGraft) {
    makeLikeItemDropTarget(node, kind, id);
    makeCredentialAssetDropTarget(node, kind, id);
    makeNestDropTarget(li, kind, id);
  }
  const select = options.selection === "agent"
    ? (nextKind, nextId) => setAgentFocusSelection(nextKind, nextId)
    : (nextKind, nextId) => setEnvironmentSelection(nextKind, nextId);
  node.addEventListener("click", (event) => {
    if (event.target.closest("button")) return;
    if (state.pendingGraftMember) {
      const pending = state.pendingGraftMember;
      state.pendingGraftMember = null;
      document.querySelectorAll(".graft-inventory-chip.pending").forEach((entry) => entry.classList.remove("pending"));
      event.preventDefault();
      event.stopPropagation();
      const before = snapshotFocusParents();
      if (kind === "credentialgroup") {
        const graftLi = li.closest('li.env-focus-group[data-kind="group"]');
        if (graftLi) {
          placeFocusNode(pending.kind, pending.id, kind, id);
          applyNestedMembership(pending.kind, pending.id, "group", graftLi.dataset.nodeId);
          recordFocusHistory(before);
        } else {
          message("Group membership is managed on the inventory page; Graft only builds policy.", "error");
        }
        return;
      }
      placeFocusNode(pending.kind, pending.id, kind, id);
      applyNestedMembership(pending.kind, pending.id, kind, id, li);
      recordFocusHistory(before);
      return;
    }
    if (!renderingGraft && options.selection === "agent") {
      if (kind === "group" && state.pendingInventoryMove?.kind === "agent") {
        const pending = state.pendingInventoryMove;
        state.pendingInventoryMove = null;
        addAgentToGroup(id, pending.id).catch((error) => message(error.message, "error"));
        return;
      }
      select(options.selectKind || kind, options.selectId || id);
      if (kind === "agent") setPendingInventoryMove("agent", id, title);
      return;
    }
    select(options.selectKind || kind, options.selectId || id);
  });
  node.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      select(options.selectKind || kind, options.selectId || id);
    }
  });
  if (renderingGraft && kind !== "root" && options.draggable !== false && options.selection !== "agent") {
    node.draggable = true;
    node.addEventListener("dragstart", (event) => {
      envFocusDragging = li;
      node.classList.add("dragging");
      li.classList.add("dragging");
      try {
        event.dataTransfer.effectAllowed = "move";
        event.dataTransfer.setData("text/plain", `focus:${kind}:${id}`);
      } catch {
        // Some automation browsers do not expose dataTransfer.
      }
    });
    node.addEventListener("dragend", () => {
      envFocusDragging = null;
      node.classList.remove("dragging");
      li.classList.remove("dragging");
      document.querySelectorAll(".env-focus-node.drop-before").forEach((entry) => entry.classList.remove("drop-before"));
    });
    li.addEventListener("dragover", (event) => {
      if (!envFocusDragging || envFocusDragging === li || envFocusDragging.parentElement !== li.parentElement) return;
      event.preventDefault();
      document.querySelectorAll(".env-focus-node.drop-before").forEach((entry) => entry.classList.remove("drop-before"));
      node.classList.add("drop-before");
    });
    li.addEventListener("dragleave", () => node.classList.remove("drop-before"));
    li.addEventListener("drop", (event) => {
      if (!envFocusDragging || envFocusDragging === li || envFocusDragging.parentElement !== li.parentElement) return;
      event.preventDefault();
      const moving = envFocusDragging;
      const siblings = [...li.parentElement.children].filter((entry) => entry.classList.contains("env-focus-item"));
      if (siblings.indexOf(moving) > siblings.indexOf(li)) li.parentElement.insertBefore(moving, li);
      else li.parentElement.insertBefore(moving, li.nextSibling);
      envFocusDragging = null;
      persistFocusList(li.parentElement);
      setEnvironmentSelection(moving.dataset.kind, moving.dataset.nodeId);
      message("Branch reordered in this browser.");
    });
  }

  li.append(node);
  return { li, node };
}

function focusAgentItem(agent, context) {
  const groups = groupsForAgent(agent.id);
  const direct = directItemsForAgent(agent.id);
  const subtitle = context === "direct"
    ? `${direct.length} direct credential${direct.length === 1 ? "" : "s"}`
    : `${groups.length} group${groups.length === 1 ? "" : "s"} · ${direct.length} direct`;
  const { li, node } = focusNode("agent", agent.id, agent.name, subtitle, agent.status, {
    unlockIcon: agentCanUnlock(agent.id),
  });
  if (context === "direct" && direct.length) {
    const children = focusList(`focus:direct:${agent.id}`);
    focusOrdered(`focus:direct:${agent.id}`, direct.map(itemById).filter(Boolean), (item) => item.id)
      .forEach((item) => children.append(focusCredentialItem(item).li));
    attachFocusChildren(li, node, children);
  }
  return { li, node };
}

function focusCredentialItem(item, showAssets = false) {
  const assetCount = (item.asset_ids || []).length + (item.asset_group_ids || []).length;
  const subtitle = showAssets && assetCount
    ? `Credential · ${itemTypeLabel(item.type)} · ${plural(assetCount, "alignment", "alignments")}`
    : `Credential · ${itemTypeLabel(item.type)}`;
  const { li, node } = focusNode("credential", item.id, item.name || item.id, subtitle, item.type);
  if (showAssets) {
    const linked = (item.asset_ids || []).map((id) => assetById(id)).filter(Boolean);
    if (linked.length) {
      const branch = focusNode(
        "assets",
        `assets:${item.id}`,
        "Assets",
        plural(linked.length, "asset", "assets"),
        "",
        { movable: false },
      );
      const children = focusList(`focus:credential:${item.id}`);
      linked.forEach((asset) => children.append(
        focusNode("asset", asset.id, asset.name, asset.address, assetKindLabel(asset.kind), { movable: false }).li,
      ));
      attachFocusChildren(branch.li, branch.node, children);
      const outer = focusList(`focus:credential:${item.id}:outer`);
      outer.append(branch.li);
      attachFocusChildren(li, node, outer);
    }
  }
  return { li, node };
}

function credentialUsesAsset(item, assetId) {
  if ((item.asset_ids || []).includes(assetId)) return true;
  return (item.asset_group_ids || []).some((groupId) =>
    assetGroupById(groupId)?.asset_ids?.includes(assetId),
  );
}

function focusAssetItem(asset) {
  return focusNode(
    "asset",
    asset.id,
    asset.name,
    `${assetKindLabel(asset.kind)} · ${asset.address}`,
    assetKindLabel(asset.kind),
    { movable: false },
  );
}

function focusGroupCredentials(group, items, label = "Credentials", key = String(group.id)) {
  const { li, node } = focusNode(
    "credentials",
    `credentials:${key}`,
    label,
    `${plural(items.length, "credential", "credentials")} owned by this group`,
    "",
    { movable: false, selectKind: "group", selectId: group.id },
  );
  const children = focusList(`focus:group:${key}:credentials`);
  focusOrdered(`focus:group:${key}:credentials`, items, (item) => item.id)
    .forEach((item) => children.append(focusCredentialItem(item).li));
  attachFocusChildren(li, node, children);
  return { li, node };
}

function appendGroupCredentialGroups(group, items, parent, key) {
  const entries = state.credentialGroups
    .map((credentialGroup) => ({
      credentialGroup,
      members: credentialGroup.item_ids
        .map((id) => itemById(id))
        .filter((item) => item && group.item_ids.includes(item.id)),
    }))
    .filter((entry) => entry.members.length > 0);
  const grouped = new Set(entries.flatMap((entry) => entry.members.map((item) => item.id)));
  for (const { credentialGroup, members } of entries) {
    const node = focusNode(
      "credentialgroup",
      credentialGroup.id,
      credentialGroup.name,
      `${plural(members.length, "credential", "credentials")} · credential group`,
      "credential group",
      { movable: false, selectKind: "group", selectId: group.id },
    );
    const children = focusList(`focus:${key}:credentialgroup:${credentialGroup.id}`);
    focusOrdered(`focus:${key}:credentialgroup:${credentialGroup.id}`, members, (item) => item.id)
      .forEach((item) => children.append(focusCredentialItem(item).li));
    attachFocusChildren(node.li, node.node, children);
    parent.append(node.li);
  }
  const ungrouped = items.filter((item) => !grouped.has(item.id));
  if (ungrouped.length) {
    parent.append(focusGroupCredentials(
      group,
      ungrouped,
      entries.length ? "Ungrouped credentials" : "Credentials",
      `${key}:ungrouped`,
    ).li);
  }
}

function focusGroupItem(group) {
  const agents = group.agent_ids.map((id) => agentById(id)).filter(Boolean);
  const items = group.item_ids.map((id) => itemById(id)).filter(Boolean);
  const directAssets = (group.asset_ids || []).map((id) => assetById(id)).filter(Boolean);
  const assetGroups = (group.asset_group_ids || []).map((id) => assetGroupById(id)).filter(Boolean);
  const { li, node } = focusNode(
    "group",
    group.id,
    group.name,
    `${plural(agents.length, "agent", "agents")} · ${plural(items.length, "credential", "credentials")} · ${plural(directAssets.length + assetGroups.length, "target", "targets")}`,
    group.can_unlock ? "admin · unlock" : "group",
    { badgeClass: group.can_unlock ? "lock" : "", unlockIcon: group.can_unlock },
  );
  const children = focusList(`focus:group:${group.id}`);
  const referenced = (group.group_ref_ids || []).map((id) => groupById(id)).filter(Boolean);
  if (referenced.length) {
    const policiesBranch = focusNode(
      "policies",
      `policies:${group.id}`,
      "Policies",
      plural(referenced.length, "referenced policy", "referenced policies"),
      "",
      { movable: false, selectKind: "group", selectId: group.id },
    );
    const inner = focusList(`focus:group:${group.id}:policies`);
    for (const child of referenced) {
      const childNode = focusNode(
        "groupref",
        child.id,
        child.name,
        "referenced policy",
        "policy",
        { movable: false, selectKind: "group", selectId: child.id },
      );
      inner.append(childNode.li);
    }
    attachFocusChildren(policiesBranch.li, policiesBranch.node, inner);
    children.append(policiesBranch.li);
  }
  if (agents.length) {
    const agentsBranch = focusNode(
      "agents",
      `agents:${group.id}`,
      "Agents",
      plural(agents.length, "agent", "agents"),
      "",
      { movable: false, selectKind: "group", selectId: group.id },
    );
    const inner = focusList(`focus:group:${group.id}:agents`);
    focusOrdered(`focus:group:${group.id}:agents`, agents, (agent) => agent.id)
      .forEach((agent) => inner.append(focusAgentItem(agent, "group").li));
    attachFocusChildren(agentsBranch.li, agentsBranch.node, inner);
    children.append(agentsBranch.li);
  }

  const assetNodes = [];
  for (const asset of directAssets) {
    assetNodes.push(focusAssetItem(asset));
  }
  for (const assetGroup of assetGroups) {
    const branch = focusNode(
      "assetgroup",
      assetGroup.id,
      assetGroup.name,
      plural(assetGroup.asset_ids.length, "asset", "assets"),
      "asset group",
      { movable: false, selectKind: "group", selectId: group.id },
    );
    const inner = focusList(`focus:assetgroup:${group.id}:${assetGroup.id}`);
    for (const assetId of assetGroup.asset_ids) {
      const asset = assetById(assetId);
      if (!asset) continue;
      inner.append(focusAssetItem(asset).li);
    }
    if (inner.children.length) attachFocusChildren(branch.li, branch.node, inner);
    assetNodes.push(branch);
  }
  if (assetNodes.length) {
    const assetsBranch = focusNode(
      "assets",
      `assets:${group.id}`,
      "Assets",
      plural(assetNodes.length, "target", "targets"),
      "",
      { movable: false, selectKind: "group", selectId: group.id },
    );
    const inner = focusList(`focus:group:${group.id}:assets`);
    assetNodes.forEach((entry) => inner.append(entry.li));
    attachFocusChildren(assetsBranch.li, assetsBranch.node, inner);
    children.append(assetsBranch.li);
  }
  if (items.length) {
    const credentialsBranch = focusNode(
      "credentials",
      `credentials:${group.id}`,
      "Credentials",
      plural(items.length, "credential", "credentials"),
      "",
      { movable: false, selectKind: "group", selectId: group.id },
    );
    const inner = focusList(`focus:group:${group.id}:credentials`);
    appendGroupCredentialGroups(group, items, inner, `group:${group.id}`);
    attachFocusChildren(credentialsBranch.li, credentialsBranch.node, inner);
    children.append(credentialsBranch.li);
  }
  if (children.children.length) attachFocusChildren(li, node, children);
  return { li, node };
}

function focusDirectBranch() {
  const agents = state.agents.filter((agent) => directItemsForAgent(agent.id).length > 0);
  if (!agents.length) return null;
  const { li, node } = focusNode(
    "direct",
    "direct",
    "Direct grants",
    "Access that does not come from a group",
    "exceptions",
    { badgeClass: "direct" },
  );
  const children = focusList("focus:direct");
  focusOrdered("focus:direct", agents, (agent) => agent.id)
    .forEach((agent) => children.append(focusAgentItem(agent, "direct").li));
  attachFocusChildren(li, node, children);
  return { li, node };
}

function persistFocusList(list) {
  if (!list?.dataset?.scope) return;
  envFocusOrder[list.dataset.scope] = [...list.children]
    .filter((entry) => entry.classList.contains("env-focus-item"))
    .map((entry) => entry.dataset.nodeId)
    .filter(Boolean);
  saveEnvFocusOrder();
}

function moveFocusNode(event, li, direction) {
  event.stopPropagation();
  const parent = li.parentElement;
  if (!parent) return;
  const siblings = [...parent.children].filter((entry) => entry.classList.contains("env-focus-item"));
  const index = siblings.indexOf(li);
  const target = index + direction;
  if (target < 0 || target >= siblings.length) return;
  if (direction < 0) parent.insertBefore(li, siblings[target]);
  else parent.insertBefore(siblings[target], li.nextSibling);
  persistFocusList(parent);
  setEnvironmentSelection(li.dataset.kind, li.dataset.nodeId);
  message("Branch reordered in this browser.");
}

function pendingPlacementTarget(event) {
  if (!state.pendingGraftMember) return null;
  if (event.target.closest("button, a, input, select, textarea")) return null;
  return event.target.closest("#env-focus-tree li.env-focus-item");
}

document.addEventListener("click", (event) => {
  const target = pendingPlacementTarget(event);
  if (!target) return;
  const li = target;
  if (!li) return;
  const pending = state.pendingGraftMember;
  state.pendingGraftMember = null;
  document.querySelectorAll(".graft-inventory-chip.pending").forEach((entry) => entry.classList.remove("pending"));
  event.preventDefault();
  event.stopPropagation();
  const before = snapshotFocusParents();
  if (li.dataset.kind === "credentialgroup") {
    const graftLi = li.closest('li.env-focus-group[data-kind="group"]');
    if (graftLi) {
      placeFocusNode(pending.kind, pending.id, li.dataset.kind, li.dataset.nodeId);
      applyNestedMembership(pending.kind, pending.id, "group", graftLi.dataset.nodeId);
      recordFocusHistory(before);
    } else {
      message("Group membership is managed on the inventory page; Graft only builds policy.", "error");
    }
    return;
  }
  placeFocusNode(pending.kind, pending.id, li.dataset.kind, li.dataset.nodeId);
  applyNestedMembership(pending.kind, pending.id, li.dataset.kind, li.dataset.nodeId, li);
  recordFocusHistory(before);
}, true);

function focusAgentLensItem(agent) {
  const groups = groupsForAgent(agent.id);
  const direct = directItemsForAgent(agent.id);
  const { li, node } = focusNode(
    "agent",
    agent.id,
    agent.name,
    `${plural(groups.length, "group", "groups")} · ${plural(direct.length, "direct credential", "direct credentials")}`,
    agent.status,
    { unlockIcon: agentCanUnlock(agent.id) },
  );
  const children = focusList(`focus:agent:${agent.id}`);
  focusOrdered(`focus:agent:${agent.id}`, groups, (group) => group.id).forEach((group) => {
    const branch = focusNode("group", group.id, group.name, `${plural(group.item_ids.length, "credential", "credentials")} via this group`, "group", {
      selectKind: "group",
      selectId: group.id,
    });
    const credentials = focusList(`focus:agent:${agent.id}:group:${group.id}`);
    group.item_ids.map((id) => itemById(id)).filter(Boolean)
      .forEach((item) => credentials.append(focusCredentialItem(item).li));
    if (credentials.children.length) attachFocusChildren(branch.li, branch.node, credentials);
    children.append(branch.li);
  });
  if (direct.length) {
    const branch = focusNode("direct", `direct:${agent.id}`, "Direct grants", plural(direct.length, "credential", "credentials"), "exceptions", {
      badgeClass: "direct",
      selectKind: "agent",
      selectId: agent.id,
    });
    const credentials = focusList(`focus:agent:${agent.id}:direct`);
    direct.map((id) => itemById(id)).filter(Boolean)
      .forEach((item) => credentials.append(focusCredentialItem(item).li));
    attachFocusChildren(branch.li, branch.node, credentials);
    children.append(branch.li);
  }
  if (children.children.length) attachFocusChildren(li, node, children);
  return { li, node };
}

function focusCredentialLensItem(item) {
  const entry = focusCredentialItem(item, true);
  const groups = state.groups.filter((group) => group.item_ids.includes(item.id));
  const directAgents = state.agents.filter((agent) => directItemsForAgent(agent.id).includes(item.id));
  let children = entry.li.querySelector("ul");
  if (!children && (groups.length || directAgents.length)) {
    children = focusList(`focus:credential:${item.id}:lens`);
    attachFocusChildren(entry.li, entry.node, children);
  }
  if (groups.length) {
    const branch = focusNode("groups", `groups:${item.id}`, "Groups", plural(groups.length, "group", "groups"), "", {
      movable: false,
      selectKind: "credential",
      selectId: item.id,
    });
    const list = focusList(`focus:credential:${item.id}:groups`);
    groups.forEach((group) => list.append(
      focusNode("group", group.id, group.name, plural(group.agent_ids.length, "agent", "agents"), "group", {
        movable: false,
        selectKind: "group",
        selectId: group.id,
      }).li,
    ));
    attachFocusChildren(branch.li, branch.node, list);
    children.append(branch.li);
  }
  if (directAgents.length) {
    const branch = focusNode("agents", `agents:${item.id}`, "Direct agents", plural(directAgents.length, "agent", "agents"), "exceptions", {
      movable: false,
      badgeClass: "direct",
      selectKind: "credential",
      selectId: item.id,
    });
    const list = focusList(`focus:credential:${item.id}:agents`);
    directAgents.forEach((agent) => list.append(
      focusNode("agent", agent.id, agent.name, "direct grant", agent.status, {
        movable: false,
        selectKind: "agent",
        selectId: agent.id,
      }).li,
    ));
    attachFocusChildren(branch.li, branch.node, list);
    children.append(branch.li);
  }
  return entry;
}

function focusAssetLensItem(asset) {
  const users = state.items.filter((item) => credentialUsesAsset(item, asset.id));
  const { li, node } = focusNode(
    "asset",
    asset.id,
    asset.name,
    `${assetKindLabel(asset.kind)} · ${plural(users.length, "credential", "credentials")}`,
    assetKindLabel(asset.kind),
  );
  if (users.length) {
    const children = focusList(`focus:asset:${asset.id}`);
    users.forEach((item) => children.append(focusCredentialItem(item).li));
    attachFocusChildren(li, node, children);
  }
  return { li, node };
}

function focusGroupScopedItem(group, scope) {
  const agents = group.agent_ids.map((id) => agentById(id)).filter(Boolean);
  const items = group.item_ids.map((id) => itemById(id)).filter(Boolean);
  const directAssets = (group.asset_ids || []).map((id) => assetById(id)).filter(Boolean);
  const groupAssets = (group.asset_group_ids || [])
    .map((id) => assetGroupById(id))
    .filter(Boolean)
    .flatMap((assetGroup) => assetGroup.asset_ids.map((id) => assetById(id)))
    .filter(Boolean);
  const assets = [...new Map([...directAssets, ...groupAssets].map((asset) => [asset.id, asset])).values()];
  const subtitle = scope === "agents"
    ? `${plural(agents.length, "agent", "agents")} in this group`
    : scope === "credentials"
      ? `${plural(items.length, "credential", "credentials")} in this group`
      : `${plural(assets.length, "asset", "assets")} in this group`;
  const { li, node } = focusNode(
    "group",
    group.id,
    group.name,
    subtitle,
    group.can_unlock ? "admin · unlock" : "group",
    { badgeClass: group.can_unlock ? "lock" : "", unlockIcon: group.can_unlock },
  );
  const children = focusList(`focus:scope:${scope}:group:${group.id}`);
  if (scope === "agents") {
    focusOrdered(children.dataset.scope, agents, (agent) => agent.id)
      .forEach((agent) => children.append(focusNode(
        "agent",
        agent.id,
        agent.name,
        "agent in this group",
        agent.status,
        { unlockIcon: agentCanUnlock(agent.id) },
      ).li));
  } else if (scope === "credentials") {
    appendGroupCredentialGroups(group, items, children, `scope:credentials:${group.id}`);
  } else {
    assets.forEach((asset) => children.append(focusNode(
      "asset",
      asset.id,
      asset.name,
      `${assetKindLabel(asset.kind)} · ${assetAddressLabel(asset)}`,
      assetKindLabel(asset.kind),
      { movable: false, selectKind: "group", selectId: group.id },
    ).li));
  }
  if (children.children.length) attachFocusChildren(li, node, children);
  return { li, node };
}

function accessGroupsForCredentialGroup(credentialGroup) {
  const ids = new Set(credentialGroup.item_ids);
  return state.groups.filter((group) => group.item_ids.some((id) => ids.has(id)));
}

function accessGroupsForAssetGroup(assetGroup) {
  const ids = new Set(assetGroup.asset_ids);
  return state.groups.filter((group) =>
    (group.asset_group_ids || []).includes(assetGroup.id)
    || (group.asset_ids || []).some((id) => ids.has(id)));
}

function accessRelationLabel(groups) {
  return groups.length ? `${groups.length} access group${groups.length === 1 ? "" : "s"}` : "unassigned";
}

function focusDirectScope(scope) {
  if (scope === "all") return focusDirectBranch();
  if (scope === "agents") {
    const agents = state.agents.filter((agent) => groupsForAgent(agent.id).length === 0);
    if (!agents.length) return null;
    const { li, node } = focusNode("direct", "direct:agents", "Ungrouped agents", plural(agents.length, "agent", "agents"), "exceptions", { badgeClass: "direct" });
    const children = focusList("focus:scope:agents:direct");
    agents.forEach((agent) => children.append(focusNode("agent", agent.id, agent.name, agent.status, agent.status, { unlockIcon: agentCanUnlock(agent.id) }).li));
    attachFocusChildren(li, node, children);
    return { li, node };
  }
  if (scope === "credentials") {
    const items = [...new Set(state.agents.flatMap((agent) => directItemsForAgent(agent.id)))]
      .map((id) => itemById(id)).filter(Boolean);
    if (!items.length) return null;
    const { li, node } = focusNode("direct", "direct:credentials", "Direct credentials", plural(items.length, "credential", "credentials"), "exceptions", { badgeClass: "direct" });
    const children = focusList("focus:scope:credentials:direct");
    items.forEach((item) => children.append(focusCredentialItem(item).li));
    attachFocusChildren(li, node, children);
    return { li, node };
  }
  const assets = [...new Map(state.agents
    .flatMap((agent) => directItemsForAgent(agent.id))
    .map((id) => itemById(id)).filter(Boolean)
    .flatMap((item) => (item.asset_ids || []).map((id) => assetById(id)))
    .filter(Boolean)
    .map((asset) => [asset.id, asset])).values()];
  if (!assets.length) return null;
  const { li, node } = focusNode("direct", "direct:assets", "Direct assets", plural(assets.length, "asset", "assets"), "exceptions", { badgeClass: "direct" });
  const children = focusList("focus:scope:assets:direct");
  assets.forEach((asset) => children.append(focusNode("asset", asset.id, asset.name, `${assetKindLabel(asset.kind)} · ${assetAddressLabel(asset)}`, assetKindLabel(asset.kind), { movable: false }).li));
  attachFocusChildren(li, node, children);
  return { li, node };
}

let graftPolicyContext = null;

function graftVisible(kind, id) {
  const selected = state.selectedEnvironment;
  const group = graftPolicyContext || (selected?.kind === "group" ? groupById(selected.id) : null);
  const exclusions = Array.isArray(group?.exclusions) ? group.exclusions : [];
  if (!exclusions.length) return true;
  const hidden = new Set(exclusions.map((entry) => `${entry.kind}:${entry.entity_id}`));
  if (hidden.has(`${kind}:${id}`)) return false;
  if (kind === "credential") {
    return !state.credentialGroups.some(
      (credentialGroup) =>
        credentialGroup.item_ids.includes(id) &&
        hidden.has(`credentialgroup:${credentialGroup.id}`),
    );
  }
  if (kind === "agent") {
    return !state.agentGroups.some(
      (agentGroup) =>
        agentGroup.agent_ids.includes(id) &&
        hidden.has(`agentgroup:${agentGroup.id}`),
    );
  }
  if (kind === "asset") {
    return !state.assetGroups.some(
      (assetGroup) =>
        assetGroup.asset_ids.includes(id) &&
        hidden.has(`assetgroup:${assetGroup.id}`),
    );
  }
  return true;
}

function credentialsForAgent(agentId) {
  const inherited = new Set(
    groupsForAgent(agentId).flatMap((group) => group.item_ids),
  );
  const direct = new Set(directItemsForAgent(agentId));
  const reachable = new Set([...inherited, ...direct]);
  // A credential group is an upstream bucket: reaching one member puts the
  // whole folder in scope, so the agent tree matches the Credentials tab even
  // when the access group's cached item list is a subset.
  for (const credentialGroup of state.credentialGroups) {
    if (credentialGroup.item_ids.some((id) => reachable.has(id))) {
      credentialGroup.item_ids.forEach((id) => inherited.add(id));
    }
  }
  return state.items.filter((item) => inherited.has(item.id) || direct.has(item.id));
}

function assetsForAgent(agentId) {
  const ids = new Set();
  const add = (assetId) => {
    if (assetById(assetId)) ids.add(assetId);
  };
  const addGroup = (assetGroupId) => {
    (assetGroupById(assetGroupId)?.asset_ids || []).forEach(add);
  };
  for (const group of groupsForAgent(agentId)) {
    (group.asset_ids || []).forEach(add);
    (group.asset_group_ids || []).forEach(addGroup);
  }
  for (const item of credentialsForAgent(agentId)) {
    (item.asset_ids || []).forEach(add);
    (item.asset_group_ids || []).forEach(addGroup);
  }
  return state.assets.filter((asset) => ids.has(asset.id));
}

function assetGroupsForAssets(assets) {
  const ids = new Set(assets.map((asset) => asset.id));
  return state.assetGroups
    .map((assetGroup) => ({
      assetGroup,
      members: assetGroup.asset_ids.map((id) => assetById(id)).filter((asset) => asset && ids.has(asset.id)),
    }))
    .filter((entry) => entry.members.length > 0);
}

function credentialGroupsForItems(items) {
  const ids = new Set(items.map((item) => item.id));
  return state.credentialGroups
    .map((credentialGroup) => ({
      credentialGroup,
      members: credentialGroup.item_ids.map((id) => itemById(id)).filter((item) => item && ids.has(item.id)),
    }))
    .filter((entry) => entry.members.length > 0);
}

function appendEnvironmentAssetGroups(parent, assets, key, assignedAssetGroupIds = null) {
  const visibleAssets = assets.filter((asset) => graftVisible("asset", asset.id));
  const groups = assignedAssetGroupIds
    ? [...new Set(assignedAssetGroupIds)]
        .map((id) => assetGroupById(id))
        .filter((assetGroup) => assetGroup && graftVisible("assetgroup", assetGroup.id))
        .map((assetGroup) => ({
          assetGroup,
          members: assetGroup.asset_ids
            .map((id) => assetById(id))
            .filter((asset) => asset && graftVisible("asset", asset.id)),
        }))
    : assetGroupsForAssets(visibleAssets)
        .filter((entry) => graftVisible("assetgroup", entry.assetGroup.id));
  const grouped = new Set(groups.flatMap((entry) => entry.members.map((asset) => asset.id)));
  for (const { assetGroup, members } of groups) {
    const branch = focusNode(
      "assetgroup",
      assetGroup.id,
      assetGroup.name,
      `${plural(members.length, "asset", "assets")} · asset group`,
      "asset group",
      { movable: false },
    );
    const children = focusList(`focus:environment:${key}:assetgroup:${assetGroup.id}`);
    focusOrdered(children.dataset.scope, members, (asset) => asset.id)
      .forEach((asset) => children.append(focusAssetItem(asset).li));
    attachFocusChildren(branch.li, branch.node, children);
    parent.append(branch.li);
  }
  const direct = visibleAssets.filter((asset) => !grouped.has(asset.id));
  if (direct.length) {
    if (!groups.length) {
      direct.forEach((asset) => parent.append(focusAssetItem(asset).li));
    } else {
      const branch = focusNode(
        "assets",
        `ungrouped:assets:${key}`,
        "Ungrouped assets",
        plural(direct.length, "asset", "assets"),
        "",
        { movable: false },
      );
      const children = focusList(`focus:environment:${key}:assets:ungrouped`);
      direct.forEach((asset) => children.append(focusAssetItem(asset).li));
      attachFocusChildren(branch.li, branch.node, children);
      parent.append(branch.li);
    }
  }
}

function appendEnvironmentCredentials(parent, items, key, assignedCredentialGroupIds = null) {
  const visibleItems = items.filter((item) => graftVisible("credential", item.id));
  const groups = assignedCredentialGroupIds
    ? [...new Set(assignedCredentialGroupIds)]
        .map((id) => credentialGroupById(id))
        .filter((credentialGroup) => credentialGroup && graftVisible("credentialgroup", credentialGroup.id))
        .map((credentialGroup) => ({
          credentialGroup,
          members: credentialGroup.item_ids
            .map((id) => itemById(id))
            .filter((item) => item && graftVisible("credential", item.id)),
        }))
    : credentialGroupsForItems(visibleItems)
        .filter((entry) => graftVisible("credentialgroup", entry.credentialGroup.id));
  const grouped = new Set(groups.flatMap((entry) => entry.members.map((item) => item.id)));
  for (const { credentialGroup, members } of groups) {
    const branch = focusNode(
      "credentialgroup",
      credentialGroup.id,
      credentialGroup.name,
      `${plural(members.length, "credential", "credentials")} · credential group`,
      "credential group",
      { movable: false },
    );
    const children = focusList(`focus:environment:${key}:credentialgroup:${credentialGroup.id}`);
    focusOrdered(children.dataset.scope, members, (item) => item.id)
      .forEach((item) => children.append(focusCredentialItem(item).li));
    attachFocusChildren(branch.li, branch.node, children);
    parent.append(branch.li);
  }
  const direct = visibleItems.filter((item) => !grouped.has(item.id));
  if (!direct.length) return;
  if (!groups.length) {
    direct.forEach((item) => parent.append(focusCredentialItem(item).li));
    return;
  }
  const branch = focusNode(
    "credentials",
    `ungrouped:credentials:${key}`,
    "Ungrouped credentials",
    plural(direct.length, "credential", "credentials"),
    "",
    { movable: false },
  );
  const children = focusList(`focus:environment:${key}:credentials:ungrouped`);
  direct.forEach((item) => children.append(focusCredentialItem(item).li));
  attachFocusChildren(branch.li, branch.node, children);
  parent.append(branch.li);
}

function appendAgentDirectGrants(li, node, agent) {
  const direct = directItemsForAgent(agent.id)
    .map((id) => itemById(id))
    .filter((item) => item && graftVisible("credential", item.id));
  if (!direct.length) return;
  const list = focusList(`focus:environment:agent:${agent.id}:direct`);
  direct.forEach((item) => list.append(focusCredentialItem(item).li));
  attachFocusChildren(li, node, list);
}

function focusEnvironmentAgent(agent) {
  if (!graftVisible("agent", agent.id)) return null;
  const items = credentialsForAgent(agent.id);
  const assets = assetsForAgent(agent.id);
  const { li, node } = focusNode(
    "agent",
    agent.id,
    agent.name,
    `${plural(assets.length, "asset", "assets")} · ${plural(items.length, "credential", "credentials")}`,
    agent.status,
    { unlockIcon: agentCanUnlock(agent.id) },
  );
  const children = focusList(`focus:environment:agent:${agent.id}`);
  appendEnvironmentAssetGroups(children, assets, `agent:${agent.id}`);
  appendEnvironmentCredentials(children, items, `agent:${agent.id}`);
  if (children.children.length) attachFocusChildren(li, node, children);
  return { li, node };
}

function assetsForGroup(group) {
  const ids = new Set(group.asset_ids || []);
  for (const assetGroupId of group.asset_group_ids || []) {
    for (const assetId of assetGroupById(assetGroupId)?.asset_ids || []) ids.add(assetId);
  }
  return state.assets.filter((asset) => ids.has(asset.id) && graftVisible("asset", asset.id));
}

function focusEnvironmentGroupAll(group) {
  if (!graftVisible("group", group.id)) return null;
  const previousPolicyContext = graftPolicyContext;
  graftPolicyContext = group;
  const agents = group.agent_ids.map((id) => agentById(id)).filter((agent) => agent && graftVisible("agent", agent.id));
  const assets = assetsForGroup(group);
  const items = state.items.filter((item) => group.item_ids.includes(item.id) && graftVisible("credential", item.id));
  const { li, node } = focusNode(
    "group",
    group.id,
    group.name,
    `${plural(agents.length, "agent", "agents")} · ${plural(assets.length, "asset", "assets")} · ${plural(items.length, "credential", "credentials")}`,
    group.can_unlock ? "admin · unlock" : "Group",
    { badgeClass: group.can_unlock ? "lock" : "", unlockIcon: group.can_unlock, policyRoot: true },
  );
  const children = focusList(`focus:environment:group:${group.id}`);
  const linkedAgentGroups = (group.agent_group_ids || [])
    .map((id) => agentGroupById(id))
    .filter(Boolean);
  const directAgents = (group.direct_agent_ids || [])
    .map((id) => agentById(id))
    .filter(Boolean);
  if (agents.length) {
    for (const agentGroup of linkedAgentGroups) {
      const members = agentGroup.agent_ids
        .map((id) => agentById(id))
        .filter(Boolean);
      const agentGroupNode = focusNode(
        "agentgroup",
        agentGroup.id,
        agentGroup.name,
        `${plural(members.length, "agent", "agents")} · agent group`,
        "agent group",
        { movable: false },
      );
      const memberList = focusList(`focus:environment:group:${group.id}:agentgroup:${agentGroup.id}`);
      members.forEach((agent) => {
        const entry = focusNode(
          "agent",
          agent.id,
          agent.name,
          agent.status,
          agent.status,
          { unlockIcon: agentCanUnlock(agent.id) },
        );
        appendAgentDirectGrants(entry.li, entry.node, agent);
        memberList.append(entry.li);
      });
      if (memberList.children.length) attachFocusChildren(agentGroupNode.li, agentGroupNode.node, memberList);
      children.append(agentGroupNode.li);
    }
    directAgents.forEach((agent) => {
      const entry = focusNode(
        "agent",
        agent.id,
        agent.name,
        `${agent.status} · direct`,
        agent.status,
        { unlockIcon: agentCanUnlock(agent.id) },
      );
      appendAgentDirectGrants(entry.li, entry.node, agent);
      children.append(entry.li);
    });
  }
  appendEnvironmentAssetGroups(children, assets, `group:${group.id}`, group.asset_group_ids || []);
  appendEnvironmentCredentials(children, items, `group:${group.id}`, group.credential_group_ids || []);
  if (children.children.length) {
    const caption = document.createElement("li");
    caption.className = "env-focus-group-caption";
    caption.textContent = "Group inventory";
    children.prepend(caption);
    attachFocusChildren(li, node, children);
  }
  graftPolicyContext = previousPolicyContext;
  return { li, node };
}

function focusEnvironmentAgentGroup(group) {
  if (!graftVisible("group", group.id)) return null;
  const previousPolicyContext = graftPolicyContext;
  graftPolicyContext = group;
  const agents = group.agent_ids.map((id) => agentById(id)).filter((agent) => agent && graftVisible("agent", agent.id));
  const { li, node } = focusNode(
    "group",
    group.id,
    group.name,
    plural(agents.length, "agent", "agents"),
    group.can_unlock ? "admin · unlock" : "agent group",
    { badgeClass: group.can_unlock ? "lock" : "", unlockIcon: group.can_unlock, policyRoot: true },
  );
  const children = focusList(`focus:environment:agentgroup:${group.id}`);
  focusOrdered(children.dataset.scope, agents, (agent) => agent.id)
    .forEach((agent) => children.append(focusEnvironmentAgent(agent).li));
  attachFocusChildren(li, node, children);
  graftPolicyContext = previousPolicyContext;
  return { li, node };
}

function focusEnvironmentUngroupedAgents() {
  const agents = state.agents.filter((agent) => groupsForAgent(agent.id).length === 0 && graftVisible("agent", agent.id));
  if (!agents.length) return null;
  const { li, node } = focusNode(
    "direct",
    "environment:ungrouped:agents",
    "Ungrouped agents",
    plural(agents.length, "agent", "agents"),
    "exceptions",
    { movable: false, badgeClass: "direct" },
  );
  const children = focusList("focus:environment:ungrouped:agents");
  agents.forEach((agent) => children.append(focusEnvironmentAgent(agent).li));
  attachFocusChildren(li, node, children);
  return { li, node };
}

function focusEnvironmentAsset(asset) {
  if (!graftVisible("asset", asset.id)) return null;
  const items = state.items.filter((item) => credentialUsesAsset(item, asset.id));
  const { li, node } = focusNode(
    "asset",
    asset.id,
    asset.name,
    `${assetKindLabel(asset.kind)} · ${assetAddressLabel(asset)} · ${plural(items.length, "credential", "credentials")}`,
    assetKindLabel(asset.kind),
    { movable: false },
  );
  const children = focusList(`focus:environment:asset:${asset.id}`);
  appendEnvironmentCredentials(children, items, `asset:${asset.id}`);
  if (children.children.length) attachFocusChildren(li, node, children);
  return { li, node };
}

function focusEnvironmentAssetGroup(assetGroup) {
  if (!graftVisible("assetgroup", assetGroup.id)) return null;
  const assets = assetGroup.asset_ids.map((id) => assetById(id)).filter((asset) => asset && graftVisible("asset", asset.id));
  const { li, node } = focusNode(
    "assetgroup",
    assetGroup.id,
    assetGroup.name,
    plural(assets.length, "asset", "assets"),
    "asset group",
    { movable: false },
  );
  const children = focusList(`focus:environment:assetgroup:${assetGroup.id}`);
  focusOrdered(children.dataset.scope, assets, (asset) => asset.id)
    .forEach((asset) => children.append(focusEnvironmentAsset(asset).li));
  if (children.children.length) attachFocusChildren(li, node, children);
  return { li, node };
}

function focusEnvironmentUngroupedAssets() {
  const assets = state.assets.filter((asset) => !state.assetGroups.some((assetGroup) => assetGroup.asset_ids.includes(asset.id)) && graftVisible("asset", asset.id));
  if (!assets.length) return null;
  const { li, node } = focusNode(
    "direct",
    "environment:ungrouped:assets",
    "Ungrouped assets",
    plural(assets.length, "asset", "assets"),
    "exceptions",
    { movable: false, badgeClass: "direct" },
  );
  const children = focusList("focus:environment:ungrouped:assets");
  assets.forEach((asset) => children.append(focusEnvironmentAsset(asset).li));
  attachFocusChildren(li, node, children);
  return { li, node };
}

function focusEnvironmentCredentialGroup(credentialGroup) {
  if (!graftVisible("credentialgroup", credentialGroup.id)) return null;
  const members = credentialGroup.item_ids.map((id) => itemById(id)).filter((item) => item && graftVisible("credential", item.id));
  const { li, node } = focusNode(
    "credentialgroup",
    credentialGroup.id,
    credentialGroup.name,
    plural(members.length, "credential", "credentials"),
    "credential group",
    { movable: false },
  );
  const children = focusList(`focus:environment:credentialgroup:${credentialGroup.id}`);
  focusOrdered(children.dataset.scope, members, (item) => item.id)
    .forEach((item) => children.append(focusCredentialItem(item).li));
  if (children.children.length) attachFocusChildren(li, node, children);
  return { li, node };
}

function focusEnvironmentUngroupedCredentials() {
  const grouped = new Set(state.credentialGroups.flatMap((credentialGroup) => credentialGroup.item_ids));
  const items = state.items.filter((item) => !grouped.has(item.id) && graftVisible("credential", item.id));
  if (!items.length) return null;
  const { li, node } = focusNode(
    "direct",
    "environment:ungrouped:credentials",
    "Ungrouped credentials",
    plural(items.length, "credential", "credentials"),
    "exceptions",
    { movable: false, badgeClass: "direct" },
  );
  const children = focusList("focus:environment:ungrouped:credentials");
  items.forEach((item) => children.append(focusCredentialItem(item).li));
  attachFocusChildren(li, node, children);
  return { li, node };
}

function environmentLensRoot() {
  if (environmentLens === "all") {
    const entries = state.groups
      .map((group) => ({ id: group.id, node: focusEnvironmentGroupAll(group)?.li }))
      .filter((entry) => entry.node);
    return { entries, scope: "focus:environment:all" };
  }
  if (environmentLens === "agents") {
    const entries = state.groups
      .map((group) => ({ id: group.id, node: focusEnvironmentAgentGroup(group)?.li }))
      .filter((entry) => entry.node);
    const ungrouped = focusEnvironmentUngroupedAgents();
    if (ungrouped) entries.push({ id: "ungrouped", node: ungrouped.li });
    return { entries, scope: "focus:environment:agents" };
  }
  if (environmentLens === "assets") {
    const entries = state.assetGroups
      .map((assetGroup) => ({ id: assetGroup.id, node: focusEnvironmentAssetGroup(assetGroup)?.li }))
      .filter((entry) => entry.node);
    const ungrouped = focusEnvironmentUngroupedAssets();
    if (ungrouped) entries.push({ id: "ungrouped", node: ungrouped.li });
    return { entries, scope: "focus:environment:assets" };
  }
  const entries = state.credentialGroups
    .map((credentialGroup) => ({ id: credentialGroup.id, node: focusEnvironmentCredentialGroup(credentialGroup)?.li }))
    .filter((entry) => entry.node);
  const ungrouped = focusEnvironmentUngroupedCredentials();
  if (ungrouped) entries.push({ id: "ungrouped", node: ungrouped.li });
  return { entries, scope: "focus:environment:credentials" };
}

function environmentSelectionForLens(lens) {
  if (lens === "all") {
    const group = state.groups.find((entry) => graftVisible("group", entry.id));
    if (group) return { kind: "group", id: group.id };
    return null;
  }
  if (lens === "agents") {
    const group = state.groups.find((entry) => graftVisible("group", entry.id));
    if (group) return { kind: "group", id: group.id };
    const agent = state.agents.find((entry) => graftVisible("agent", entry.id));
    if (agent) return { kind: "agent", id: agent.id };
  }
  if (lens === "assets") {
    const assetGroup = state.assetGroups.find((entry) => graftVisible("assetgroup", entry.id));
    if (assetGroup) return { kind: "assetgroup", id: assetGroup.id };
    const asset = state.assets.find((entry) => graftVisible("asset", entry.id));
    if (asset) return { kind: "asset", id: asset.id };
  }
  if (lens === "credentials") {
    const credentialGroup = state.credentialGroups.find((entry) => graftVisible("credentialgroup", entry.id));
    if (credentialGroup) return { kind: "credentialgroup", id: credentialGroup.id };
    const item = state.items.find((entry) => graftVisible("credential", entry.id));
    if (item) return { kind: "credential", id: item.id };
  }
  return null;
}

function focusKeyExists(key) {
  const [kind, id] = splitFocusNodeKey(key);
  if (["root", "direct", "agents", "assets", "credentials"].includes(kind)) return true;
  if (kind === "group") return Boolean(groupById(id));
  if (kind === "agent") return Boolean(agentById(id));
  if (kind === "agentgroup") return Boolean(agentGroupById(id));
  if (kind === "credential") return Boolean(itemById(id));
  if (kind === "credentialgroup") return Boolean(credentialGroupById(id));
  if (kind === "asset") return Boolean(assetById(id));
  if (kind === "assetgroup") return Boolean(assetGroupById(id));
  if (kind === "groupref") return Boolean(groupById(id));
  return true;
}

function pruneInvalidFocusParents() {
  if (!state.status?.initialized) return false;
  let changed = false;
  for (const [key, parentKey] of Object.entries(envFocusParents)) {
    if (!focusKeyExists(key) || !focusKeyExists(parentKey)) {
      delete envFocusParents[key];
      changed = true;
    }
  }
  return changed;
}

function renderEnvironmentFocus() {
  const container = el("env-focus-tree");
  if (!container) return;
  renderingGraft = true;
  try {
    el("env-focus-agent-count").textContent = `${state.agents.length}`;
  el("env-focus-group-count").textContent = `${state.groups.length}`;
  el("env-focus-credential-count").textContent = `${state.items.length}`;
  el("env-focus-host-count").textContent = `${state.assets.length}`;
  el("env-focus-agent-label").textContent = state.agents.length === 1 ? "agent" : "agents";
  el("env-focus-group-label").textContent = state.groups.length === 1 ? "group" : "groups";
  el("env-focus-credential-label").textContent = state.items.length === 1 ? "credential" : "credentials";
  el("env-focus-host-label").textContent = state.assets.length === 1 ? "asset" : "assets";
  el("env-focus-empty").hidden = state.agents.length + state.groups.length + state.items.length + state.assets.length > 0;
  renderGraftInventory();

  const current = state.selectedEnvironment;
  const validForLens = environmentLens === "all"
    ? ["group", "agentgroup", "agent", "credential", "credentialgroup", "asset", "assetgroup"].includes(current?.kind)
    : environmentLens === "agents"
      ? current?.kind === "group" && groupById(current.id)
        || current?.kind === "agent" && agentById(current.id)
        || current?.kind === "direct"
      : environmentLens === "assets"
        ? current?.kind === "assetgroup" && assetGroupById(current.id)
          || current?.kind === "asset" && assetById(current.id)
        : current?.kind === "credentialgroup" && credentialGroupById(current.id)
          || current?.kind === "credential" && itemById(current.id);
  if (!validForLens) {
    state.selectedEnvironment = environmentSelectionForLens(environmentLens);
  }

  const selectedGroupId = state.selectedEnvironment?.kind === "group"
    ? state.selectedEnvironment.id
    : null;
  if (selectedGroupId) applyGraftLayout(selectedGroupId);
  if (pruneInvalidFocusParents()) saveEnvFocusParents();

  const lensRoot = environmentLensRoot();
  const top = focusList(lensRoot.scope);
  focusOrdered(lensRoot.scope, lensRoot.entries, (entry) => entry.id)
    .forEach((entry) => top.append(entry.node));
  container.textContent = "";
  if (top.children.length) container.append(top);
  applyFocusHierarchy(container);
  for (const button of container.querySelectorAll(".remove-from-policy")) {
    const li = button.closest("li.env-focus-item");
    const group = li ? graftParentPolicy(li) : null;
    if (!group) {
      if (li?.dataset.kind === "group" && groupById(li.dataset.nodeId)) continue;
      button.remove();
    }
  }
  expandFocusTree(container);
  } finally {
    renderingGraft = false;
  }
}

function openAgentSheet(agentId, opener = null) {
  if (el("group-sheet") && !el("group-sheet").hidden) closeGroupSheet();
  closeAssetSheet();
  closeAssetGroupSheet();
  closeAlignmentSheet();
  closeCredentialGroupAlignSheet();
  closeCredentialSheet();
  closeAgentEnrollSheet();
  closeAgentEditSheet();
  agentSheetReturnFocus = opener || document.activeElement;
  activeAgentSheetId = agentId;
  el("sheet-scrim").hidden = false;
  el("agent-sheet").hidden = false;
  document.body.classList.add("sheet-open");
  renderAgentSheet(agentId);
  el("agent-sheet-close").focus();
}

function closeAgentSheet() {
  if (el("agent-sheet").hidden) return;
  el("agent-sheet").hidden = true;
  closeSheetScrim();
  activeAgentSheetId = null;
  if (agentSheetReturnFocus && !agentSheetReturnFocus.hidden) agentSheetReturnFocus.focus();
  agentSheetReturnFocus = null;
}

function agentUnlockSourceText(agent) {
  if (agent.unlock_mode === "allowed") {
    return "This agent has its own ML-KEM-768 unlock wrap. Turning it off blocks vault unlock for this agent.";
  }
  if (agent.unlock_mode === "denied") {
    return "Vault unlock is blocked for this agent, even through an unlock group.";
  }
  const names = [
    ...agentGroupsForAgent(agent.id).filter((group) => group.can_unlock).map((group) => group.name),
    ...groupsForAgent(agent.id).filter((group) => group.can_unlock).map((group) => group.name),
  ];
  return names.length
    ? `Inherited from ${names.join(", ")}. Turning it off blocks vault unlock for this agent.`
    : "No unlock right yet. Enabling issues a separate ML-KEM-768 wrap for this agent; the vault must be unlocked.";
}

function openAgentEditSheet(opener = null) {
  closeGroupSheet();
  closeAgentSheet();
  closeAssetSheet();
  closeAssetGroupSheet();
  closeAlignmentSheet();
  closeCredentialGroupAlignSheet();
  closeCredentialSheet();
  closeAgentEnrollSheet();
  closeAgentEditSheet();
  agentEditSheetReturnFocus = opener || document.activeElement;
  el("sheet-scrim").hidden = false;
  el("agent-edit-sheet").hidden = false;
  document.body.classList.add("sheet-open");
  el("agent-edit-name").focus();
}

function closeAgentEditSheet() {
  if (!el("agent-edit-sheet") || el("agent-edit-sheet").hidden) return;
  el("agent-edit-sheet").hidden = true;
  closeSheetScrim();
  if (agentEditSheetReturnFocus && !agentEditSheetReturnFocus.hidden) {
    agentEditSheetReturnFocus.focus();
  }
  agentEditSheetReturnFocus = null;
  activeAgentEditId = null;
}

function setAgentEditUnlockHint(agent) {
  const hint = el("agent-edit-unlock-hint");
  if (!hint || !agent) return;
  const wanted = el("agent-edit-unlock").checked;
  const current = agentCanUnlock(agent.id);
  if (wanted === current) {
    hint.textContent = agentUnlockSourceText(agent);
  } else if (wanted) {
    hint.textContent = "Saving enables unlock: Lotus issues a separate ML-KEM-768 wrap for this agent. The vault must be unlocked.";
  } else {
    hint.textContent = "Saving blocks vault unlock for this agent, including any group unlock.";
  }
}

function resetAgentEditForm() {
  if (!el("agent-edit-form")) return;
  activeAgentEditId = null;
  el("agent-edit-form").reset();
  el("agent-edit-title").textContent = "Edit agent";
  el("agent-edit-meta").textContent = "";
  el("agent-edit-submit").textContent = "Save agent";
}

function beginAgentEdit(agentId, opener = null) {
  const agent = agentById(agentId);
  if (!agent) return;
  activeAgentEditId = agentId;
  el("agent-edit-form").reset();
  el("agent-edit-name").value = agent.name;
  el("agent-edit-unlock").checked = agentCanUnlock(agentId);
  el("agent-edit-meta").textContent = `${agent.status} · ${agentCanUnlock(agentId) ? "can unlock the vault" : "vault unlock off"}`;
  setAgentEditUnlockHint(agent);
  el("agent-edit-title").textContent = "Edit agent";
  el("agent-edit-submit").textContent = "Save agent";
  openAgentEditSheet(opener);
}

async function saveAgentEdit(event) {
  if (event) event.preventDefault();
  const agent = agentById(activeAgentEditId);
  if (!agent) return;
  const name = el("agent-edit-name").value.trim();
  if (!name) {
    message("Agent name is required.", "error");
    return;
  }
  const wantedUnlock = el("agent-edit-unlock").checked;
  const hadUnlock = agentCanUnlock(agent.id);
  const nameChanged = name !== agent.name;
  const unlockChanged = wantedUnlock !== hadUnlock;
  if (!nameChanged && !unlockChanged) {
    resetAgentEditForm();
    closeAgentEditSheet();
    message("No changes to save.");
    return;
  }
  const button = el("agent-edit-submit");
  button.disabled = true;
  let nameSaved = false;
  try {
    if (nameChanged) {
      await api(`/api/agents/${agent.id}`, {
        method: "POST",
        body: JSON.stringify({ name }),
      });
      nameSaved = true;
    }
    if (unlockChanged) {
      try {
        await api(`/api/agents/${agent.id}/access`, {
          method: "POST",
          body: JSON.stringify({ unlock_mode: wantedUnlock ? "allowed" : "denied" }),
        });
      } catch (error) {
        await loadManagement();
        message(
          nameSaved
            ? `Name saved, but the vault unlock change failed: ${error.message}`
            : error.message,
          "error",
        );
        return;
      }
    }
    const id = agent.id;
    resetAgentEditForm();
    closeAgentEditSheet();
    state.selectedAgentTree = { kind: "agent", id };
    await loadManagement();
    message(
      nameChanged && unlockChanged
        ? "Agent saved."
        : nameChanged
          ? "Agent name updated."
          : wantedUnlock
            ? "Vault unlock enabled for this agent."
            : "Vault unlock disabled for this agent.",
    );
  } catch (error) {
    message(error.message, "error");
  } finally {
    button.disabled = false;
  }
}

function fillSelectedList(list, kind, selected, values, label) {
  list.textContent = "";
  for (const value of values) {
    if (!selected.has(value.id)) continue;
    list.append(transferItem(kind, value.id, label(value), true));
  }
  if (!list.children.length) {
    const empty = document.createElement("li");
    empty.className = "transfer-empty";
    empty.textContent = "Nothing selected yet.";
    list.append(empty);
  }
}

function setupDropTargets() {
  for (const list of document.querySelectorAll("[data-drop]")) {
    list.addEventListener("dragover", (event) => {
      event.preventDefault();
      event.dataTransfer.dropEffect = "move";
      list.classList.add("drop-active");
    });
    list.addEventListener("dragleave", () => list.classList.remove("drop-active"));
    list.addEventListener("drop", (event) => {
      event.preventDefault();
      list.classList.remove("drop-active");
      const data = event.dataTransfer.getData("text/plain").split(":");
      if (data.length !== 2) return;
      const [kind, id] = data;
      if (kind !== "items" && kind !== "agents" && kind !== "credentialgroups") return;
      const target = kind === "items"
        ? groupDraftItems
        : kind === "credentialgroups"
          ? groupDraftCredentialGroups
          : groupDraftAgents;
      if (list.dataset.drop === `${kind}-add`) target.add(id);
      if (list.dataset.drop === `${kind}-remove`) target.delete(id);
      renderGroups();
    });
  }
}

function renderGroupAccessPreview() {
  const preview = el("group-access-preview");
  if (!preview) return;
  const activeAgents = [...groupDraftAgents].filter((id) => {
    const agent = state.agents.find((entry) => entry.id === id);
    return agent && agent.status === "active";
  });
  const items = [...groupDraftItems];
  if (!activeAgents.length || !items.length) {
    preview.textContent = "Add at least one active agent and one credential to preview effective access.";
    return;
  }
  const existing = new Set(
    state.policies
      .filter((policy) => policy.mode === "grant")
      .map((policy) => `${policy.agent_id}:${policy.item_id}`),
  );
  let newPairs = 0;
  let existingPairs = 0;
  for (const agentId of activeAgents) {
    for (const itemId of items) {
      if (existing.has(`${agentId}:${itemId}`)) existingPairs += 1;
      else newPairs += 1;
    }
  }
  const total = activeAgents.length * items.length;
  preview.textContent = `${activeAgents.length} active agent${activeAgents.length === 1 ? "" : "s"} × ${items.length} credential${items.length === 1 ? "" : "s"} = ${total} pair${total === 1 ? "" : "s"} · ${newPairs} new access rule${newPairs === 1 ? "" : "s"}, ${existingPairs} already present. Applying adds missing rules; removing a member does not revoke existing access.`;
}

function renderGroups() {
  const availableAgents = el("group-agents-available");
  const selectedAgents = el("group-agents-selected");
  if (!availableAgents || !selectedAgents) return;

  const agentName = (agent) => agent.name;
  const selectableAgents = state.agents.filter((agent) => agent.status !== "revoked");
  fillCredentialGroupTransferList(
    el("group-credential-groups-available"),
    el("group-credential-group-search").value,
  );
  fillSelectedList(
    el("group-credential-groups-selected"),
    "credentialgroups",
    groupDraftCredentialGroups,
    state.credentialGroups,
    (group) => `${group.name} · ${plural(group.item_ids.length, "credential", "credentials")}`,
  );
  const selectedCredentialGroups = [...groupDraftCredentialGroups].filter((id) => id !== UNGROUPED_CREDENTIALS).length;
  el("group-credential-group-count").textContent = `${state.credentialGroups.length} total · ${selectedCredentialGroups} assigned`;
  el("group-credential-group-selected-count").textContent = `${selectedCredentialGroups} selected`;
  fillTransferList(
    availableAgents,
    "agents",
    groupDraftAgents,
    selectableAgents,
    agentName,
    el("group-agent-search").value,
  );
  fillSelectedList(selectedAgents, "agents", groupDraftAgents, selectableAgents, agentName);

  el("group-agent-count").textContent =
    `${selectableAgents.length} total · ${groupDraftAgents.size} assigned`;
  el("group-agent-selected-count").textContent = `${groupDraftAgents.size} selected`;

  const assetGroupEntries = state.assetGroups.map((group) => ({
    kind: "assetgroup",
    id: group.id,
    label: `${group.name} · ${plural(group.asset_ids.length, "asset", "assets")}`,
  }));

  fillAssetGroupTransferList(
    el("group-asset-groups-available"),
    el("group-asset-group-search").value,
  );
  const selectedAssetGroups = assetGroupEntries.filter((entry) => groupDraftAssetGroups.has(entry.id));
  fillAssetSelectedList(el("group-asset-groups-selected"), groupDraftAssetGroups, selectedAssetGroups);
  const selectedAssetGroupCount = [...groupDraftAssetGroups].filter((id) => id !== UNGROUPED_ASSETS).length;
  el("group-asset-group-count").textContent = `${assetGroupEntries.length} total · ${selectedAssetGroupCount} assigned`;
  el("group-asset-group-selected-count").textContent = `${selectedAssetGroupCount} selected`;
  renderGroupAccessPreview();

  const list = el("group-list");
  list.textContent = "";
  el("group-count").textContent = `${state.groups.length} total`;
  for (const group of state.groups) {
    const row = document.createElement("li");
    row.className = "group-row access-group-row";
    row.dataset.groupId = group.id;
    if (state.selectedEnvironment?.kind === "group" && state.selectedEnvironment.id === group.id) {
      row.classList.add("selected");
    }
    row.addEventListener("click", (event) => {
      if (event.target.closest("button")) return;
      setEnvironmentSelection("group", group.id);
    });
    row.addEventListener("dragover", (event) => {
      event.preventDefault();
      event.dataTransfer.dropEffect = "move";
      row.classList.add("drop-active");
    });
    row.addEventListener("dragleave", () => row.classList.remove("drop-active"));
    row.addEventListener("drop", (event) => {
      event.preventDefault();
      row.classList.remove("drop-active");
      const raw = event.dataTransfer.getData("text/plain");
      handleEnvironmentDrop("group", group.id, raw).catch((error) => message(error.message));
    });
    const body = document.createElement("div");
    body.className = "privilege-body";
    const top = document.createElement("div");
    top.className = "privilege-top";
    const name = document.createElement("span");
    name.className = "group-name";
    name.textContent = group.name;
    name.append(" ", badgeStrip(groupBadgeStates(group)));
    top.append(name);
    const meta = document.createElement("span");
    meta.className = "group-meta";
    meta.textContent = `${plural(group.item_ids.length, "credential", "credentials")} · ${plural(group.agent_ids.length, "agent", "agents")} · ${plural((group.asset_ids || []).length, "asset", "assets")}${group.can_unlock ? " · unlock group" : ""}`;

    const chips = document.createElement("div");
    chips.className = "privilege-chips";
    const names = [
      ...group.item_ids.map((id) => itemLabel(id)),
      ...group.agent_ids.map((id) => `@${agentLabel(id)}`),
    ];
    for (const value of names.slice(0, 6)) {
      const chip = document.createElement("span");
      chip.className = "chip";
      chip.textContent = value;
      chips.append(chip);
    }
    if (names.length > 6) {
      const chip = document.createElement("span");
      chip.className = "chip more";
      chip.textContent = `+${names.length - 6}`;
      chips.append(chip);
    }
    if (!names.length) {
      const chip = document.createElement("span");
      chip.className = "chip more";
      chip.textContent = "empty group";
      chips.append(chip);
    }
    body.append(top, meta, chips);

    const actions = document.createElement("div");
    actions.className = "row-actions";
    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "quiet";
    edit.textContent = "Edit";
    edit.addEventListener("click", () => beginGroupEdit(group.id, edit));
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "danger";
    remove.textContent = "Delete";
    remove.addEventListener("click", () => deleteGroup(group.id, group.name));
    actions.append(edit, remove);

    row.append(body, actions);
    list.append(row);
  }
  el("group-empty").hidden = state.groups.length > 0;
  if (editingGroup) renderGroupTree(editingGroup);
}

setupDropTargets();

function formatBytes(bytes) {
  const value = Number(bytes);
  if (!Number.isFinite(value) || value <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const index = Math.min(units.length - 1, Math.floor(Math.log(value) / Math.log(1024)));
  const amount = value / 1024 ** index;
  return `${amount >= 10 || index === 0 ? amount.toFixed(0) : amount.toFixed(1)} ${units[index]}`;
}

function renderBackups() {
  const data = state.backups;
  if (!data) return;
  const config = data.config || {};
  const destination = config.destination || { kind: "local" };
  const schedule = config.schedule || { frequency: "off", time: "02:00", weekday: 1, timezone: "America/Chicago" };

  el("backup-kind").value = destination.kind || "local";
  el("backup-nfs-server").value = destination.server || "";
  el("backup-nfs-export").value = destination.export || "";
  el("backup-nfs-folder").value = destination.folder || "lotus";
  el("backup-smb-server").value = destination.server || "";
  el("backup-smb-share").value = destination.share || "";
  el("backup-smb-folder").value = destination.folder || "lotus";
  el("backup-smb-username").value = destination.username || "";
  el("backup-smb-domain").value = destination.domain || "";
  el("backup-smb-password").value = "";
  el("backup-smb-password").placeholder = destination.password_set
    ? "saved; leave blank to keep"
    : "optional";

  el("backup-frequency").value = schedule.frequency || "off";
  el("backup-time").value = schedule.time || "02:00";
  el("backup-weekday").value = String(schedule.weekday || 1);
  el("backup-timezone").value = schedule.timezone || "America/Chicago";
  const prune = config.prune || { enabled: true, prune_at_percent: 80 };
  const ratio = Math.min(95, Math.max(50, Number(prune.prune_at_percent) || 80));
  el("backup-prune-enabled").checked = prune.enabled !== false;
  el("backup-prune-ratio").value = String(ratio);
  el("backup-prune-value").textContent = `${ratio}%`;
  const disk = data.disk || null;
  el("backup-disk").textContent = disk && disk.total_bytes
    ? `Disk ${disk.used_percent}% used · ${formatBytes(disk.free_bytes)} free of ${formatBytes(disk.total_bytes)}`
    : "Disk usage unavailable";
  toggleBackupFields();

  const status = data.status || {};
  if (status.last_run) {
    const when = new Date(status.last_run).toLocaleString();
    el("backup-status").textContent = `${status.last_ok ? "Last backup OK" : "Last backup failed"} · ${when} · ${status.message || ""}`;
  } else {
    el("backup-status").textContent = "No backups yet.";
  }
  el("backup-next").textContent = data.next_run
    ? `Next: ${new Date(data.next_run).toLocaleString()}`
    : "Schedule off";

  const backups = data.local || [];
  el("backup-count").textContent = `${backups.length} local`;
  el("backup-empty").hidden = backups.length > 0;
  const list = el("backup-list");
  list.textContent = "";
  for (const backup of backups) {
    const row = document.createElement("li");
    const name = document.createElement("span");
    name.textContent = backup.name;
    const size = document.createElement("span");
    size.className = "muted";
    size.textContent = `${Math.ceil(backup.bytes / 1024)} KB`;
    row.append(name, size);
    list.append(row);
  }
}

function toggleBackupFields() {
  const kind = el("backup-kind").value;
  el("backup-nfs-fields").hidden = kind !== "nfs";
  el("backup-smb-fields").hidden = kind !== "smb";
  const frequency = el("backup-frequency").value;
  el("backup-schedule-fields").hidden = frequency === "off";
  el("backup-weekly-fields").hidden = frequency !== "weekly";
}

function renderSeasons() {
  const select = el("season-agent");
  const current = select.value;
  select.textContent = "";
  const agents = document.createElement("optgroup");
  agents.label = "Agents";
  for (const agent of state.agents.filter((entry) => entry.status !== "revoked")) {
    const option = document.createElement("option");
    option.value = `agent:${agent.id}`;
    option.textContent = `${agent.name} (${agent.status})`;
    agents.append(option);
  }
  select.append(agents);
  const groups = document.createElement("optgroup");
  groups.label = "Groups";
  for (const group of state.groups) {
    const option = document.createElement("option");
    option.value = `group:${group.id}`;
    option.textContent = `${group.name} (group)`;
    groups.append(option);
  }
  select.append(groups);
  if ([...select.options].some((option) => option.value === current)) {
    select.value = current;
  }

  const list = el("season-list");
  list.textContent = "";
  const rows = [
    ...state.seasons.map((season) => ({
      scope: "agent",
      id: season.agent_id,
      name: season.agent_name,
      season,
    })),
    ...state.groupSeasons.map((season) => ({
      scope: "group",
      id: season.group_id,
      name: `Group · ${season.group_name}`,
      season,
    })),
  ];
  for (const entry of rows) {
    const { season } = entry;
    const row = document.createElement("li");
    row.className = "group-row";
    const body = document.createElement("div");
    const name = document.createElement("span");
    name.className = "group-name";
    name.textContent = entry.name;
    const meta = document.createElement("span");
    meta.className = "group-meta";
    const stateLabel = season.active_now ? "open now" : "closed now";
    const expiry = season.expires_at
      ? ` · expires ${new Date(season.expires_at).toLocaleString()}`
      : "";
    const auto = season.auto_delete_at
      ? ` · auto-delete ${new Date(season.auto_delete_at).toLocaleString()}`
      : "";
    meta.textContent = `${season.summary} · ${stateLabel}${expiry}${auto}`;
    body.append(name, meta);

    const actions = document.createElement("div");
    actions.className = "row-actions";
    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "quiet";
    edit.textContent = "Edit";
    edit.addEventListener("click", () => beginSeasonEdit(entry.scope, entry.id));
    const clear = document.createElement("button");
    clear.type = "button";
    clear.className = "danger";
    clear.textContent = "Clear schedule";
    clear.addEventListener("click", () => clearSeason(entry.scope, entry.id, entry.name));
    actions.append(edit, clear);
    row.append(body, actions);
    list.append(row);
  }
  el("season-empty").hidden = rows.length > 0;
}

function applySeasonToForm(season) {
  el("season-mode").value = season.mode;
  el("season-start").value = minutesToTime(season.start_minute);
  el("season-end").value = minutesToTime(season.end_minute);
  el("season-timezone").value = season.timezone;
  el("season-expires").value = localInputValue(season.expires_at);
  el("season-autodelete").value = localInputValue(season.auto_delete_at);
  for (const checkbox of document.querySelectorAll("#season-days input")) {
    checkbox.checked = Boolean(season.days & (1 << (Number(checkbox.value) - 1)));
  }
  el("season-clear").disabled = false;
  toggleSeasonWindow();
}

function beginSeasonEdit(scope, id) {
  const season =
    scope === "group"
      ? state.groupSeasons.find((entry) => entry.group_id === id)
      : state.seasons.find((entry) => entry.agent_id === id);
  if (!season) return;
  el("season-agent").value = `${scope}:${id}`;
  applySeasonToForm(season);
  activateTab("schedules");
  el("season-mode").focus();
}

function beginAgentSchedule(agentId) {
  if (!agentById(agentId)) return;
  closeAgentSheet();
  resetSeasonForm();
  el("season-agent").value = `agent:${agentId}`;
  const season = state.seasons.find((entry) => entry.agent_id === agentId);
  if (season) applySeasonToForm(season);
  activateTab("schedules");
  el("season-mode").focus();
}

function beginGroupSchedule(groupId) {
  if (!state.groups.some((group) => group.id === groupId)) return;
  closeGroupSheet();
  resetSeasonForm();
  el("season-agent").value = `group:${groupId}`;
  const season = state.groupSeasons.find((entry) => entry.group_id === groupId);
  if (season) applySeasonToForm(season);
  activateTab("schedules");
  el("season-mode").focus();
}

function resetSeasonForm() {
  el("season-form").reset();
  el("season-mode").value = "always";
  el("season-start").value = "09:00";
  el("season-end").value = "17:00";
  el("season-timezone").value = "America/New_York";
  el("season-expires").value = "";
  el("season-autodelete").value = "";
  for (const checkbox of document.querySelectorAll("#season-days input")) {
    checkbox.checked = false;
  }
  el("season-clear").disabled = true;
  toggleSeasonWindow();
}

function toggleSeasonWindow() {
  el("season-window").hidden = el("season-mode").value !== "window";
}

function minutesToTime(minutes) {
  return `${String(Math.floor(minutes / 60)).padStart(2, "0")}:${String(minutes % 60).padStart(2, "0")}`;
}

function localInputValue(iso) {
  if (!iso) return "";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const pad = (value) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function localInputToIso(value) {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

async function clearSeason(scope, id, name) {
  if (!confirm(`Clear the access schedule for ${name}? Access becomes always open.`)) {
    return;
  }
  try {
    const path = scope === "group" ? "groups" : "agents";
    await api(`/api/${path}/${id}/season/delete`, { method: "POST" });
    resetSeasonForm();
    await loadManagement();
    message(`Schedule cleared; the ${scope} is always open.`);
  } catch (error) {
    message(error.message, "error");
  }
}

function groupSheetFocusables() {
  return [...el("group-sheet").querySelectorAll(
    'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href]',
  )].filter((node) => !node.hidden && node.getClientRects().length > 0);
}

function openGroupSheet(opener = null) {
  closeAssetSheet();
  closeAssetGroupSheet();
  closeAlignmentSheet();
  closeCredentialGroupAlignSheet();
  closeCredentialSheet();
  closeAgentEnrollSheet();
  closeAgentEditSheet();
  groupSheetReturnFocus = opener || document.activeElement;
  el("sheet-scrim").hidden = false;
  el("group-sheet").hidden = false;
  applyGroupSheetMode();
  document.body.classList.add("sheet-open");
  el("group-name").focus();
}

function closeGroupSheet() {
  if (el("group-sheet").hidden) return;
  el("group-sheet").hidden = true;
  closeSheetScrim();
  if (groupSheetReturnFocus && !groupSheetReturnFocus.hidden) {
    groupSheetReturnFocus.focus();
  }
  groupSheetReturnFocus = null;
}

function beginGroupEdit(id, opener = null) {
  const group = state.groups.find((entry) => entry.id === id);
  if (!group) return;
  groupSheetMode = "graft";
  editingGroup = id;
  groupDraftItems = new Set(groupDirectItemIds(group));
  groupDraftAgents = new Set(group.direct_agent_ids || []);
  groupDraftAgentGroups = new Set(group.agent_group_ids || []);
  groupDraftAssets = new Set(group.direct_asset_ids || group.asset_ids || []);
  groupDraftAssetGroups = new Set(group.asset_group_ids || []);
  for (const assetGroupId of groupDraftAssetGroups) {
    for (const assetId of assetGroupById(assetGroupId)?.asset_ids || []) {
      groupDraftAssets.add(assetId);
    }
  }
  const storedCredentialGroups = (group.credential_group_ids || [])
    .filter((id) => credentialGroupById(id));
  groupDraftCredentialGroups = new Set(storedCredentialGroups);
  state.selectedEnvironment = { kind: "group", id };
  el("group-name").value = group.name;
  el("group-unlock").checked = Boolean(group.can_unlock);
  const groupSeason = groupSchedule(group.id);
  el("group-schedule-summary").textContent = groupSeason
    ? `${groupSeason.summary} · ${groupSeason.active_now ? "open now" : "closed now"}`
    : "No schedule — always open.";
  el("group-form-title").textContent = "Access group";
  el("group-submit").textContent = "Save and apply access";
  renderGroups();
  applyGroupSheetMode();
  renderGroupTree(id);
  syncEnvironmentSelection();
  renderEnvironmentTree();
  renderEnvironmentFocus();
  activateTab("environment");
  openGroupSheet(opener);
}

function applyGroupSheetMode() {
  const agentMode = groupSheetMode === "agents";
  for (const id of [
    "group-credential-policy-section",
    "group-asset-policy-section",
    "group-access-hint",
    "group-policy-hint",
    "group-access-preview",
    "group-schedule-editor",
    "group-tree-panel",
  ]) {
    if (el(id)) el(id).hidden = agentMode;
  }
  const unlockHint = el("group-unlock-hint");
  if (unlockHint) {
    unlockHint.textContent = agentMode
      ? "Active agent members with an ML-KEM-768 key can unlock the vault. The group key is wrapped separately for each member; non-members cannot use it."
      : "Agent members with an ML-KEM-768 key can unlock the vault for their policy-scoped access. The group key is wrapped separately for each member; non-members cannot use it.";
  }
  el("group-form-title").textContent = agentMode
    ? (editingGroup ? "Edit agent group" : "New agent group")
    : (editingGroup ? "Access group" : "New access group");
  el("group-submit").textContent = agentMode
    ? (editingGroup ? "Save group" : "Create group")
    : (editingGroup ? "Save and apply access" : "Create access group");
  if (el("group-tree-summary")) {
    el("group-tree-summary").textContent = agentMode
      ? "Groups agents for the inventory. Credential and target alignment happens in Graft."
      : "";
  }
}

function resetAgentGroupForm() {
  groupSheetMode = "agents";
  resetGroupForm("agents");
  applyGroupSheetMode();
}

function beginAgentGroupEdit(id, opener = null) {
  const group = agentGroupById(id);
  if (!group) return;
  groupSheetMode = "agents";
  editingGroup = id;
  groupDraftAgents = new Set(group.agent_ids || []);
  groupDraftAgentGroups = new Set();
  groupDraftItems = new Set();
  groupDraftAssets = new Set();
  groupDraftAssetGroups = new Set();
  groupDraftCredentialGroups = new Set();
  el("group-form").reset();
  el("group-name").value = group.name;
  el("group-unlock").checked = Boolean(group.can_unlock);
  renderGroups();
  applyGroupSheetMode();
  openGroupSheet(opener);
}

async function deleteAgentGroupFromTree(id) {
  const group = agentGroupById(id);
  if (!group) return;
  if (!confirm(`Delete agent group ${group.name}? The agents stay in inventory; the group and its Graft references are removed.`)) return;
  try {
    await api(`/api/agent-groups/${id}/delete`, { method: "POST" });
    await loadManagement();
    message("Agent group deleted.");
  } catch (error) {
    message(error.message, "error");
  }
}

function resetGroupForm(mode = "graft") {
  groupSheetMode = mode;
  editingGroup = null;
  groupDraftItems = new Set();
  groupDraftAgents = new Set();
  groupDraftAgentGroups = new Set();
  groupDraftAssets = new Set();
  groupDraftAssetGroups = new Set();
  groupDraftCredentialGroups = new Set();
  el("group-form").reset();
  el("group-form-title").textContent = "New access group";
  el("group-submit").textContent = "Save and apply access";
  const tree = el("group-tree-panel");
  if (tree) tree.hidden = true;
  const summary = el("group-tree-summary");
  if (summary) summary.textContent = "";
  el("group-schedule-summary").textContent = "No schedule — always open.";
  renderGroups();
}

async function deleteGroup(id, name) {
  if (!confirm(`Delete group ${name}? Existing access rules are not changed.`)) {
    return;
  }
  try {
    await api(`/api/groups/${id}/delete`, { method: "POST" });
    if (editingGroup === id) {
      resetGroupForm();
      closeGroupSheet();
    }
    if (state.selectedEnvironment?.kind === "group" && state.selectedEnvironment.id === id) {
      state.selectedEnvironment = null;
    }
    await loadManagement();
    message("Access group deleted.");
  } catch (error) {
    message(error.message, "error");
  }
}

let eventFilter = "";

function eventHaystack(event) {
  return [
    event.action,
    ACTION_LABELS[event.action],
    event.decision,
    eventActorLabel(event),
    eventTargetLabel(event),
    event.reason,
  ].filter(Boolean).join(" ").toLowerCase();
}

async function loadEvents({ append = false, before = null } = {}) {
  const limit = Number(el("event-limit").value) || 50;
  const query = new URLSearchParams({ limit: String(limit) });
  if (before) query.set("before", String(before));
  const data = await api(`/api/events?${query.toString()}`);
  const events = data.events || [];
  state.events = append ? [...state.events, ...events] : events;
  state.eventNextBefore = data.next_before ?? null;
  renderEvents();
}

function renderEvents() {
  const list = el("event-list");
  if (!list) return;
  const filtered = state.events.filter((event) =>
    !eventFilter || eventHaystack(event).includes(eventFilter));
  list.textContent = "";
  el("event-empty").hidden = filtered.length !== 0;
  el("event-empty").textContent = eventFilter
    ? "No events match this filter on the loaded page."
    : "No activity yet.";
  for (const event of filtered) {
    const row = document.createElement("li");
    const head = document.createElement("div");
    head.className = "event-head";
    const seq = document.createElement("span");
    seq.className = "event-seq";
    seq.textContent = `#${event.seq}`;
    const action = document.createElement("strong");
    const rawAction = event.action || "(unknown)";
    action.textContent = ACTION_LABELS[rawAction] || rawAction;
    action.title = rawAction;
    const raw = document.createElement("code");
    raw.className = "event-raw";
    raw.textContent = rawAction;
    const decision = document.createElement("span");
    decision.textContent = event.decision || "";
    if (event.decision === "deny") {
      decision.className = "event-deny";
    }
    head.append(seq, action, raw, decision);
    const meta = document.createElement("div");
    meta.className = "event-meta";
    meta.textContent = [event.ts, eventActorLabel(event), eventTargetLabel(event), event.reason]
      .filter(Boolean)
      .join(" · ");
    row.append(head, meta);
    list.append(row);
  }
  const count = filtered.length;
  const oldest = count ? filtered[count - 1].seq : null;
  const newest = count ? filtered[0].seq : null;
  el("event-status").textContent = count
    ? `Showing #${oldest}–#${newest}${state.eventNextBefore ? " · older events available" : " · end of log"}${eventFilter ? ` · ${count} of ${state.events.length} on this page` : ""}`
    : (eventFilter && state.events.length ? "No events match this filter on the loaded page." : "");
  el("events-older").hidden = state.eventNextBefore === null;
  renderBloom();
}

/* Activity bloom: one petal per audit path, the field turning slowly behind it. */
const BLOOM = {
  canvas: null,
  ctx: null,
  frame: null,
  observer: null,
  scene: null,
  width: 0,
  height: 0,
  dpr: 1,
  spin: 0,
  lastTs: 0,
  hover: null,
  start: 0,
  reduced: false,
  palette: null,
};

function bloomHash(value) {
  let hash = 2166136261;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function bloomAlpha(hex, alpha) {
  const value = String(hex || "").trim();
  const match = /^#([0-9a-f]{6})$/i.exec(value);
  if (!match) return value;
  const number = Number.parseInt(match[1], 16);
  return `rgba(${(number >> 16) & 255}, ${(number >> 8) & 255}, ${number & 255}, ${alpha})`;
}

function bloomPalette() {
  if (BLOOM.palette) return BLOOM.palette;
  const styles = getComputedStyle(document.documentElement);
  const read = (name, fallback) => styles.getPropertyValue(name).trim() || fallback;
  BLOOM.palette = {
    teal: read("--teal", "#4ec7b4"),
    gold: read("--gold", "#d6a84f"),
    ssh: read("--ssh", "#8fd694"),
    proxy: read("--proxy", "#d6a84f"),
    danger: read("--danger", "#d77a6c"),
    admin: "#7fa9d8",
    text: read("--text", "#eef4f7"),
    muted: read("--muted", "#93a9b7"),
    line: read("--line", "#294150"),
    panel: read("--panel", "#14222d"),
    mono: '"SFMono-Regular", Consolas, "Liberation Mono", monospace',
  };
  return BLOOM.palette;
}

function bloomFlow(event) {
  const action = String(event.action || "");
  const actor = String(event.actor_type || "");
  const surface = event.source && event.source.surface;
  if (actor === "human" || surface === "gui") return { side: "admin", direction: "in" };
  if (actor === "system") return { side: "field", direction: "in" };
  if (action.startsWith("exec.")) {
    return {
      side: "host",
      kind: "ssh",
      direction: action === "exec.request" ? "out" : "in",
    };
  }
  if (action.startsWith("proxy.")) {
    return {
      side: "host",
      kind: "proxy",
      direction: /^(proxy\.request|proxy\.allow)$/.test(action) ? "out" : "in",
    };
  }
  return {
    side: "agent",
    direction: /^(grant\.request|grant\.redeem|item\.reveal|agent\.seed_claim|item\.metadata_read)$/.test(action)
      ? "in"
      : "out",
  };
}

function bloomTargetLabel(event) {
  return eventTargetLabel(event);
}

function bloomActorKey(event) {
  const surface = event.source && event.source.surface;
  if (event.actor_type === "human" || surface === "gui") return "admin";
  if (event.actor_type === "system") return "vault";
  return `agent:${agentIdValue(event.actor_id || "unknown")}`;
}

function bloomActorLabel(key) {
  if (key === "admin") return "ADMIN GUI";
  if (key === "vault") return "VAULT";
  const id = key.startsWith("agent:") ? key.slice(6) : key;
  return agentDisplayName(id);
}

function buildBloomScene(events) {
  const ordered = [...events].reverse();
  const total = ordered.length;
  const groups = new Map();
  ordered.forEach((event) => {
    const key = bloomActorKey(event);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(event);
  });

  const blooms = [];
  for (const [key, entries] of groups) {
    const admin = key === "admin";
    const system = key === "vault";
    const count = entries.length;
    const petals = entries.map((event, index) => {
      const flow = bloomFlow(event);
      const seed = bloomHash(`${event.seq}:${event.actor_id}:${event.action}:${event.target || ""}`);
      const angle =
        -Math.PI / 2 +
        (index / Math.max(count, 1)) * Math.PI * 2 +
        ((seed % 101) / 101 - 0.5) * 0.045;
      const long = flow.side === "host" ? 0.94 : admin ? 0.66 : system ? 0.52 : 0.69;
      const short = flow.side === "host" ? 0.70 : admin ? 0.48 : system ? 0.38 : 0.50;
      const denied = event.decision === "deny" || event.decision === "error";
      return {
        event,
        index,
        flow,
        angle,
        length: Math.min(0.99, (flow.direction === "out" ? long : short) + ((seed >>> 7) % 9) / 100),
        width: flow.side === "host" ? 0.18 : 0.14,
        color: denied
          ? "danger"
          : admin
            ? "admin"
            : system
              ? "muted"
              : flow.kind === "ssh"
                ? "ssh"
                : flow.kind === "proxy"
                  ? "proxy"
                  : flow.side === "host"
                    ? "gold"
                    : "teal",
        alpha: 0.24 + 0.76 * (index / Math.max(count - 1, 1)),
        denied,
        isNew: index >= count - 14,
        bloomKey: key,
        bloomLabel: bloomActorLabel(key),
      };
    });
    blooms.push({
      key,
      label: bloomActorLabel(key),
      admin,
      system,
      color: admin ? "admin" : system ? "muted" : "teal",
      entries,
      petals,
    });
  }

  const rank = (bloom) => (bloom.admin ? 100 : bloom.system ? 101 : 0);
  blooms.sort((left, right) => rank(left) - rank(right) || left.label.localeCompare(right.label));
  return {
    blooms,
    petals: blooms.flatMap((bloom) => bloom.petals),
    total,
  };
}

function bloomLayout() {
  const scene = BLOOM.scene;
  if (!scene) return;
  const width = BLOOM.width;
  const height = BLOOM.height;
  const count = Math.max(scene.blooms.length, 1);
  const columns = count === 1 ? 1 : width >= 980 ? Math.min(count, 3) : width >= 620 ? 2 : 1;
  const rows = Math.ceil(count / columns);
  const padX = Math.max(18, width * 0.035);
  const padY = Math.max(18, height * 0.045);
  const cellW = (width - padX * 2) / columns;
  const cellH = (height - padY * 2) / rows;
  const radius = Math.max(48, Math.min(cellW * 0.48, cellH * 0.5, count === 1 ? 200 : 170));
  scene.blooms.forEach((bloom, index) => {
    const column = index % columns;
    const row = Math.floor(index / columns);
    bloom.cx = padX + cellW * (column + 0.5);
    bloom.cy = padY + cellH * (row + 0.47);
    bloom.radius = radius;
  });
}

function bloomResize() {
  const canvas = BLOOM.canvas;
  if (!canvas) return false;
  const rect = canvas.getBoundingClientRect();
  if (rect.width < 2 || rect.height < 2) return false;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  BLOOM.width = rect.width;
  BLOOM.height = rect.height;
  BLOOM.dpr = dpr;
  const width = Math.round(rect.width * dpr);
  const height = Math.round(rect.height * dpr);
  if (canvas.width !== width || canvas.height !== height) {
    canvas.width = width;
    canvas.height = height;
  }
  BLOOM.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return true;
}

function bloomInit() {
  const canvas = el("event-bloom");
  if (!canvas || !canvas.getContext) return false;
  BLOOM.canvas = canvas;
  BLOOM.ctx = canvas.getContext("2d");
  BLOOM.reduced =
    Boolean(window.matchMedia) && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  canvas.addEventListener("pointermove", bloomPointerMove);
  canvas.addEventListener("pointerleave", bloomPointerLeave);
  if (window.ResizeObserver) {
    BLOOM.observer = new ResizeObserver(() => {
      if (state.eventView !== "bloom" || !BLOOM.scene) return;
      if (bloomResize()) bloomDraw(performance.now());
    });
    BLOOM.observer.observe(canvas);
  }
  window.addEventListener("resize", () => {
    if (state.eventView === "bloom" && BLOOM.scene && bloomResize()) {
      bloomDraw(performance.now());
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && state.eventView === "bloom" && !BLOOM.frame) bloomStart();
  });
  return true;
}

function bloomStart() {
  if (state.eventView !== "bloom") return;
  if (!BLOOM.canvas && !bloomInit()) return;
  if (!bloomResize()) return;
  if (!BLOOM.scene) BLOOM.scene = buildBloomScene(state.events);
  BLOOM.start = performance.now();
  BLOOM.lastTs = 0;
  bloomDraw(BLOOM.start);
  if (!BLOOM.frame) BLOOM.frame = requestAnimationFrame(bloomLoop);
}

function bloomStop() {
  if (BLOOM.frame) cancelAnimationFrame(BLOOM.frame);
  BLOOM.frame = null;
}

function bloomLoop(timestamp) {
  if (!BLOOM.scene || state.eventView !== "bloom" || document.hidden) {
    BLOOM.frame = null;
    return;
  }
  const delta = Math.min(120, timestamp - (BLOOM.lastTs || timestamp));
  BLOOM.lastTs = timestamp;
  if (!BLOOM.reduced) BLOOM.spin += delta * 0.000045;
  bloomDraw(timestamp);
  BLOOM.frame = requestAnimationFrame(bloomLoop);
}

function bloomPath(ctx, angle, length, width) {
  const cos = Math.cos(angle);
  const sin = Math.sin(angle);
  const sideX = -sin;
  const sideY = cos;
  const half = Math.max(1.5, length * width);
  ctx.beginPath();
  ctx.moveTo(0, 0);
  ctx.bezierCurveTo(
    cos * length * 0.28 + sideX * half,
    sin * length * 0.28 + sideY * half,
    cos * length * 0.72 + sideX * half * 0.62,
    sin * length * 0.72 + sideY * half * 0.62,
    cos * length,
    sin * length,
  );
  ctx.bezierCurveTo(
    cos * length * 0.72 - sideX * half * 0.62,
    sin * length * 0.72 - sideY * half * 0.62,
    cos * length * 0.28 - sideX * half,
    sin * length * 0.28 - sideY * half,
    0,
    0,
  );
  ctx.closePath();
}

function bloomDrawPetal(ctx, petal, cx, cy, radius, now) {
  const palette = bloomPalette();
  const paint = palette[petal.color] || palette.teal;
  const appeared = BLOOM.reduced
    ? 1
    : Math.max(0, Math.min(1, (now - BLOOM.start - petal.index * 13) / 620));
  if (appeared <= 0) return;
  const eased = 1 - Math.pow(1 - appeared, 3);
  const length = radius * petal.length * eased;
  const hovered = BLOOM.hover === petal;
  ctx.save();
  ctx.translate(cx, cy);
  ctx.globalAlpha = petal.alpha * (hovered ? 1 : 0.92);
  const gradient = ctx.createLinearGradient(
    0,
    0,
    Math.cos(petal.angle) * length,
    Math.sin(petal.angle) * length,
  );
  gradient.addColorStop(0, bloomAlpha(paint, 0.03));
  gradient.addColorStop(0.55, bloomAlpha(paint, 0.24));
  gradient.addColorStop(1, bloomAlpha(paint, petal.denied ? 0.7 : 0.58));
  bloomPath(ctx, petal.angle, length, petal.width);
  ctx.fillStyle = gradient;
  ctx.fill();
  ctx.lineWidth = hovered ? 1.8 : 1;
  ctx.strokeStyle = bloomAlpha(paint, hovered ? 0.95 : 0.58);
  ctx.stroke();

  ctx.globalAlpha = petal.alpha * (hovered ? 0.8 : 0.42);
  bloomPath(ctx, petal.angle + 0.018, length * 0.68, petal.width * 0.58);
  ctx.fillStyle = bloomAlpha(paint, 0.055);
  ctx.fill();
  ctx.lineWidth = 0.65;
  ctx.strokeStyle = bloomAlpha(paint, 0.62);
  ctx.stroke();

  ctx.globalAlpha = petal.alpha * (hovered ? 0.8 : 0.34);
  ctx.beginPath();
  ctx.moveTo(0, 0);
  ctx.lineTo(Math.cos(petal.angle) * length * 0.9, Math.sin(petal.angle) * length * 0.9);
  ctx.lineWidth = 0.7;
  ctx.strokeStyle = bloomAlpha(paint, 0.55);
  ctx.stroke();

  if (!BLOOM.reduced && (petal.isNew || hovered)) {
    const period = 2.8;
    const phase = ((now / 1000) + petal.index * 0.31) % period;
    let travel = phase <= period / 2 ? phase / (period / 2) : (period - phase) / (period / 2);
    if (petal.flow.direction === "in") travel = 1 - travel;
    const distance = length * 0.9 * travel;
    ctx.globalAlpha = 0.9;
    ctx.beginPath();
    ctx.arc(Math.cos(petal.angle) * distance, Math.sin(petal.angle) * distance, hovered ? 2.4 : 1.5, 0, Math.PI * 2);
    ctx.fillStyle = bloomAlpha(paint, 0.95);
    ctx.shadowColor = bloomAlpha(paint, 0.8);
    ctx.shadowBlur = 8;
    ctx.fill();
    ctx.shadowBlur = 0;
  }
  ctx.restore();
}

function bloomDrawPond(ctx, width, height) {
  const palette = bloomPalette();
  const pond = ctx.createRadialGradient(
    width * 0.5,
    height * 0.42,
    0,
    width * 0.5,
    height * 0.48,
    Math.max(width, height) * 0.8,
  );
  pond.addColorStop(0, "rgba(20, 48, 58, 0.42)");
  pond.addColorStop(0.55, "rgba(9, 22, 31, 0.28)");
  pond.addColorStop(1, "rgba(4, 11, 17, 0)");
  ctx.fillStyle = pond;
  ctx.fillRect(0, 0, width, height);

  ctx.save();
  ctx.globalAlpha = 0.28;
  for (let ring = 0; ring < 4; ring += 1) {
    const radius = ((BLOOM.spin * 18 + ring * 56) % (Math.max(width, height) * 0.7)) + 20;
    ctx.beginPath();
    ctx.ellipse(width * 0.5, height * 0.47, radius * 1.4, radius * 0.42, 0, 0, Math.PI * 2);
    ctx.strokeStyle = bloomAlpha(palette.line, 0.22 - ring * 0.035);
    ctx.lineWidth = 0.7;
    ctx.stroke();
  }
  ctx.restore();

  for (let index = 0; index < 42; index += 1) {
    const angle = index * 2.399 + BLOOM.spin * 0.6;
    const orbit = (index % 11) / 11;
    const x = width * (0.08 + ((index * 37) % 84) / 100) + Math.cos(angle) * orbit * 9;
    const y = height * (0.12 + ((index * 53) % 76) / 100) + Math.sin(angle) * orbit * 6;
    ctx.beginPath();
    ctx.arc(x, y, index % 9 === 0 ? 1.4 : 0.7, 0, Math.PI * 2);
    ctx.fillStyle = bloomAlpha(index % 9 === 0 ? palette.gold : palette.teal, 0.15);
    ctx.fill();
  }
}

function bloomDrawField(ctx, cx, cy, radius, phase) {
  const palette = bloomPalette();
  ctx.save();
  ctx.translate(cx, cy);
  ctx.rotate(BLOOM.spin + phase * 0.45);
  ctx.setLineDash([2, 9]);
  for (const [ring, alpha] of [
    [0.98, 0.24],
    [0.86, 0.16],
    [0.72, 0.1],
  ]) {
    ctx.beginPath();
    ctx.arc(0, 0, radius * ring, 0, Math.PI * 2);
    ctx.strokeStyle = bloomAlpha(palette.line, alpha);
    ctx.lineWidth = 0.7;
    ctx.stroke();
  }
  ctx.setLineDash([]);
  for (let index = 0; index < 48; index += 1) {
    const angle = (index / 48) * Math.PI * 2;
    const orbit = radius * (0.80 + 0.07 * Math.sin(index * 1.7 + BLOOM.spin * 2 + phase));
    ctx.beginPath();
    ctx.arc(Math.cos(angle) * orbit, Math.sin(angle) * orbit, index % 7 === 0 ? 1.3 : 0.75, 0, Math.PI * 2);
    ctx.fillStyle = bloomAlpha(index % 7 === 0 ? palette.gold : palette.teal, index % 7 === 0 ? 0.3 : 0.17);
    ctx.fill();
  }
  ctx.restore();
}

function bloomDrawCenter(ctx, cx, cy, radius, bloom, now) {
  const palette = bloomPalette();
  const paint = palette[bloom.color] || palette.teal;
  const pulse = BLOOM.reduced ? 1 : 1 + Math.sin(now / 520 + cx * 0.01) * 0.035;
  const glow = ctx.createRadialGradient(cx, cy, 0, cx, cy, radius * 0.38);
  glow.addColorStop(0, bloomAlpha(paint, 0.2));
  glow.addColorStop(0.55, bloomAlpha(paint, 0.06));
  glow.addColorStop(1, bloomAlpha(paint, 0));
  ctx.fillStyle = glow;
  ctx.beginPath();
  ctx.arc(cx, cy, radius * 0.38, 0, Math.PI * 2);
  ctx.fill();

  for (let index = 0; index < 8; index += 1) {
    const angle = (index / 8) * Math.PI * 2 - Math.PI / 2;
    ctx.save();
    ctx.translate(cx, cy);
    bloomPath(ctx, angle, radius * 0.17 * pulse, 0.25);
    ctx.fillStyle = bloomAlpha(index % 2 === 0 ? paint : palette.gold, 0.14);
    ctx.fill();
    ctx.strokeStyle = bloomAlpha(index % 2 === 0 ? paint : palette.gold, 0.32);
    ctx.lineWidth = 0.7;
    ctx.stroke();
    ctx.restore();
  }

  ctx.beginPath();
  ctx.arc(cx, cy, radius * 0.105 * pulse, 0, Math.PI * 2);
  ctx.fillStyle = "#0a141c";
  ctx.fill();
  ctx.strokeStyle = bloomAlpha(paint, 0.82);
  ctx.lineWidth = 1.4;
  ctx.stroke();
  ctx.beginPath();
  ctx.arc(cx, cy, radius * 0.07, 0, Math.PI * 2);
  ctx.strokeStyle = bloomAlpha(palette.gold, 0.45);
  ctx.lineWidth = 0.8;
  ctx.stroke();

  const label = bloom.label.length > 15 ? `${bloom.label.slice(0, 13)}…` : bloom.label;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.font = `600 ${Math.max(8, Math.min(11, Math.round(radius * 0.085)))}px ${palette.mono}`;
  ctx.fillStyle = bloomAlpha(palette.text, 0.92);
  ctx.fillText(label, cx, cy + radius * 0.6);
  ctx.font = `${Math.max(7, Math.round(radius * 0.065))}px ${palette.mono}`;
  ctx.fillStyle = bloomAlpha(palette.muted, 0.8);
  ctx.fillText(`${bloom.petals.length} events`, cx, cy + radius * 0.73);
  ctx.textBaseline = "alphabetic";
}

function bloomDraw(now) {
  const ctx = BLOOM.ctx;
  if (!ctx || !BLOOM.scene) return;
  const width = BLOOM.width;
  const height = BLOOM.height;
  if (!width || !height) return;
  ctx.clearRect(0, 0, width, height);
  bloomDrawPond(ctx, width, height);
  bloomLayout();
  BLOOM.scene.blooms.forEach((bloom, index) => {
    bloomDrawField(ctx, bloom.cx, bloom.cy, bloom.radius, index);
    for (const petal of bloom.petals) {
      bloomDrawPetal(ctx, petal, bloom.cx, bloom.cy, bloom.radius, now);
    }
    bloomDrawCenter(ctx, bloom.cx, bloom.cy, bloom.radius, bloom, now);
  });
}

function bloomHitTest(x, y) {
  if (!BLOOM.scene) return null;
  bloomLayout();
  for (const bloom of BLOOM.scene.blooms) {
    const dx = x - bloom.cx;
    const dy = y - bloom.cy;
    const distance = Math.hypot(dx, dy);
    if (distance < bloom.radius * 0.12 || distance > bloom.radius * 1.02) continue;
    const angle = Math.atan2(dy, dx);
    let best = null;
    let bestScore = Number.POSITIVE_INFINITY;
    for (const petal of bloom.petals) {
      let difference = angle - petal.angle;
      while (difference > Math.PI) difference -= Math.PI * 2;
      while (difference < -Math.PI) difference += Math.PI * 2;
      const angular = Math.abs(difference);
      if (angular > petal.width * 1.5) continue;
      const radial = distance / (bloom.radius * petal.length);
      if (radial < 0.14 || radial > 1.05) continue;
      const score = angular * 2 + Math.abs(radial - 0.62) * 0.4;
      if (score < bestScore) {
        bestScore = score;
        best = petal;
      }
    }
    if (best) return best;
  }
  return null;
}

function bloomShowTooltip(petal, x, y) {
  const tooltip = el("bloom-tooltip");
  if (!tooltip) return;
  const event = petal.event;
  const title = document.createElement("strong");
  title.textContent = `${petal.bloomLabel} · #${event.seq} · ${ACTION_LABELS[event.action] || event.action}`;
  const meta = document.createElement("div");
  meta.className = "muted";
  meta.textContent = [
    event.decision,
    eventActorLabel(event),
    bloomTargetLabel(event),
    event.ts,
  ]
    .filter(Boolean)
    .join(" · ");
  tooltip.replaceChildren(title, meta);
  tooltip.hidden = false;
  const stage = BLOOM.canvas.parentElement;
  const stageRect = stage.getBoundingClientRect();
  const width = tooltip.offsetWidth;
  let left = x + 14;
  let top = y + 14;
  if (left + width > stageRect.width - 8) left = x - width - 14;
  if (top + tooltip.offsetHeight > stageRect.height - 8) top = y - tooltip.offsetHeight - 14;
  tooltip.style.left = `${Math.max(8, left)}px`;
  tooltip.style.top = `${Math.max(8, top)}px`;
}

function bloomPointerMove(event) {
  if (!BLOOM.scene) return;
  const rect = BLOOM.canvas.getBoundingClientRect();
  const x = event.clientX - rect.left;
  const y = event.clientY - rect.top;
  const petal = bloomHitTest(x, y);
  if (petal !== BLOOM.hover) {
    BLOOM.hover = petal;
    BLOOM.canvas.style.cursor = petal ? "pointer" : "default";
    if (petal) bloomShowTooltip(petal, x, y);
    else el("bloom-tooltip").hidden = true;
  } else if (petal) {
    bloomShowTooltip(petal, x, y);
  }
}

function bloomPointerLeave() {
  BLOOM.hover = null;
  const tooltip = el("bloom-tooltip");
  if (tooltip) tooltip.hidden = true;
  if (BLOOM.canvas) BLOOM.canvas.style.cursor = "default";
}

function renderBloom() {
  const scene = buildBloomScene(state.events);
  BLOOM.scene = scene;
  BLOOM.hover = null;
  const activityPanel = el("tab-activity");
  if (activityPanel && activityPanel.hidden) {
    bloomStop();
    return;
  }
  const empty = el("bloom-empty");
  if (empty) empty.hidden = state.events.length !== 0;
  const status = el("bloom-status");
  if (status) {
    const denied = state.events.filter((event) => event.decision === "deny" || event.decision === "error").length;
    status.textContent = state.events.length
      ? `${state.events.length} events · ${scene.blooms.length} ${scene.blooms.length === 1 ? "bloom" : "blooms"} · ${scene.petals.length} ${scene.petals.length === 1 ? "petal" : "petals"}${denied ? ` · ${denied} denied` : ""}`
      : "";
  }
  const canvas = el("event-bloom");
  if (canvas) {
    canvas.setAttribute(
      "aria-label",
      `Audit pond: ${scene.blooms.length} ${scene.blooms.length === 1 ? "bloom" : "blooms"}, ${state.events.length} events, ${scene.petals.length} ${scene.petals.length === 1 ? "petal" : "petals"}.`,
    );
  }
  if (state.eventView === "bloom") {
    BLOOM.start = performance.now();
    bloomStart();
  } else {
    bloomStop();
  }
}

function setEventView(view) {
  state.eventView = view === "list" ? "list" : "bloom";
  try {
    localStorage.setItem("lotus.eventView", state.eventView);
  } catch (_error) {
    // Storage can be unavailable in a hardened browser; the view still works.
  }
  const bloomButton = el("events-view-bloom");
  const listButton = el("events-view-list");
  if (bloomButton) bloomButton.setAttribute("aria-pressed", String(state.eventView === "bloom"));
  if (listButton) listButton.setAttribute("aria-pressed", String(state.eventView === "list"));
  const bloomView = el("event-bloom-view");
  const listView = el("event-list-view");
  if (bloomView) bloomView.hidden = state.eventView !== "bloom";
  if (listView) listView.hidden = state.eventView !== "list";
  if (state.eventView === "bloom") renderBloom();
  else bloomStop();
}


function renderPolicies() {
  const list = el("policy-list");
  if (!list) return;
  const assetSelect = el("policy-asset");
  const currentAsset = assetSelect.value;
  const urlAssets = state.assets.filter((asset) => asset.kind === "url" || asset.kind === "network" || asset.kind === "domain");
  assetSelect.textContent = "";
  const legacy = document.createElement("option");
  legacy.value = "";
  legacy.textContent = "Legacy host/path allowlist";
  assetSelect.append(legacy);
  for (const asset of urlAssets) {
    const option = document.createElement("option");
    option.value = asset.id;
    option.textContent = assetLabel(asset);
    assetSelect.append(option);
  }
  if ([...assetSelect.options].some((option) => option.value === currentAsset)) {
    assetSelect.value = currentAsset;
  }
  list.textContent = "";
  const routes = state.policies.filter((policy) => policy.mode === "proxy");
  el("policy-empty").hidden = routes.length > 0;
  for (const policy of routes) {
    const row = document.createElement("li");
    row.className = "policy-row";
    const agent = state.agents.find((entry) => entry.id === policy.agent_id);
    const item = state.items.find((entry) => entry.id === policy.item_id);
    const body = document.createElement("div");
    const title = document.createElement("span");
    title.className = "policy-title";
    title.textContent = `${agent ? agent.name : policy.agent_id} → ${item ? item.name || item.id : policy.item_id}`;
    const meta = document.createElement("span");
    meta.className = "group-meta";
    const proxy = policy.proxy || {};
    const asset = proxy.asset_id ? assetById(proxy.asset_id) : null;
    const hosts = proxy.allowed_hosts?.length ? proxy.allowed_hosts.join(", ") : "no hosts";
    const paths = proxy.allowed_paths?.length ? proxy.allowed_paths.join(", ") : "all paths";
    meta.textContent = asset
      ? `${assetKindLabel(asset.kind)} asset · ${assetLabel(asset)}`
      : `${hosts} · ${paths}`;
    body.append(title, meta);
    row.append(body);
    list.append(row);
  }
}

function renderGrants() {
  const list = el("grant-list");
  if (!list) return;
  list.textContent = "";
  el("grant-count").textContent = `${state.grants.length} total`;
  el("grant-empty").hidden = state.grants.length > 0;
  for (const grant of state.grants) {
    const row = document.createElement("li");
    const text = document.createElement("span");
    text.textContent = `${grant.status} · ${grant.mode} · uses ${grant.uses_left} · expires ${grant.expires_at}`;
    row.append(text);
    if (grant.status === "active") {
      const revoke = document.createElement("button");
      revoke.type = "button";
      revoke.className = "quiet";
      revoke.textContent = "Revoke";
      revoke.addEventListener("click", () => grantAction(grant.id, "revoke"));
      row.append(revoke);
    }
    list.append(row);
  }
}

async function revokeAgent(id) {
  await api(`/api/agents/${id}/revoke`, { method: "POST" });
  await loadManagement();
  message("Agent revoked.");
}

async function grantAction(id, action) {
  await api(`/api/grants/${id}/${action}`, { method: "POST" });
  await loadManagement();
  message(`Grant ${action}d.`);
}

async function selectItem(id) {
  if (editingItem && editingItem !== id) resetCredentialForm();
  state.selected = state.items.find((item) => item.id === id) || null;
  renderItems();
  show("detail", true);
  show("detail-empty", false);
  el("detail-name").textContent = state.selected ? state.selected.name : "";
  el("detail-meta").textContent = state.selected
    ? `${state.selected.type} · v${state.selected.version}${
        state.selected.use_modes?.length
          ? ` · ${state.selected.use_modes.join(", ")}`
          : ""
      }`
    : "";
  el("detail-fields").textContent = "";
  el("detail-secret").hidden = true;
  el("detail-secret").textContent = "";
  revealedItem = null;
  clearTimeout(secretTimer);
  show("copy-username", false);
  show("copy-secret", false);
}

function syncSshFields() {
  const type = el("item-type").value;
  const ssh = type === "ssh";
  const token = type === "token";
  const cisco = type === "cisco";
  const snmp = type === "snmp";
  show("ssh-key-panel", ssh);
  show("token-auth-panel", token);
  show("device-panel", cisco || snmp);
  show("enable-password-field", cisco);
  show("sudo-password-field", type === "password" || ssh);
  el("item-secret-label").textContent = ssh
    ? "Private key"
    : token
      ? "API token"
      : cisco
        ? "Login password"
        : snmp
          ? "Optional; SNMPv3 credentials use the fields below"
          : "Password";
  el("item-secret").required = !snmp;
  if (el("item-snmp-auth-password")) {
    el("item-snmp-auth-password").required = snmp;
  }
  el("item-secret").placeholder = ssh
    ? "Generate a key, or paste an existing OpenSSH private key"
    : token
      ? "Token or API key"
      : cisco
        ? "SSH or console login password"
        : snmp
          ? "Optional; use the fields below for SNMPv3"
          : "";
}

const CREDENTIAL_FIELD_IDS = {
  enable_password: "item-enable-password",
  snmp_version: "item-snmp-version",
  snmp_community: "item-snmp-community",
  snmp_username: "item-snmp-username",
  snmp_auth_protocol: "item-snmp-auth-protocol",
  snmp_auth_password: "item-snmp-auth-password",
  snmp_priv_protocol: "item-snmp-priv-protocol",
  snmp_priv_password: "item-snmp-priv-password",
  sudo_password: "item-sudo-password",
};

function normalizeSnmpProtocol(key, value) {
  const compact = value.toLowerCase().replace(/[-_\s]/g, "");
  if (key === "snmp_auth_protocol" && (compact === "sha" || compact === "sha1")) return "sha1";
  return compact;
}

function collectCredentialFields(type) {
  const fields = {};
  const device = type === "cisco" || type === "snmp";
  for (const [key, id] of Object.entries(CREDENTIAL_FIELD_IDS)) {
    if (key === "enable_password" && type !== "cisco") continue;
    if (key.startsWith("snmp_") && !device) continue;
    if (key === "sudo_password" && type !== "password" && type !== "ssh") continue;
    let value = el(id).value.trim();
    if (key.endsWith("_protocol") && value) {
      value = normalizeSnmpProtocol(key, value);
    }
    if (value) fields[key] = value;
  }
  if (type === "snmp") {
    fields.snmp_version = "v3";
    delete fields.snmp_community;
  }
  return Object.keys(fields).length ? fields : null;
}

function loadCredentialFields(fields = {}) {
  for (const [key, id] of Object.entries(CREDENTIAL_FIELD_IDS)) {
    if (el(id)) el(id).value = fields[key] || "";
  }
}

let credentialSheetReturnFocus = null;
let agentEnrollReturnFocus = null;

function openCredentialSheet(opener = null) {
  credentialSheetReturnFocus = opener || document.activeElement;
  closeAgentEnrollSheet();
  closeAgentEditSheet();
  closeCredentialGroupSheet();
  el("sheet-scrim").hidden = false;
  el("credential-sheet").hidden = false;
  document.body.classList.add("sheet-open");
  el("item-name").focus();
}

function openNewCredentialInGroup(groupId, opener = null) {
  const group = credentialGroupById(groupId);
  if (!group) return;
  resetCredentialForm();
  pendingCredentialGroupId = groupId;
  el("credential-form-title").textContent = `Add a credential to ${group.name}`;
  openCredentialSheet(opener);
}

function closeCredentialSheet() {
  if (!el("credential-sheet") || el("credential-sheet").hidden) return;
  el("credential-sheet").hidden = true;
  closeSheetScrim();
  if (credentialSheetReturnFocus && !credentialSheetReturnFocus.hidden) credentialSheetReturnFocus.focus();
  credentialSheetReturnFocus = null;
}

function resetAgentForm() {
  if (!el("agent-form")) return;
  pendingAgentGroupId = null;
  el("agent-form").reset();
  el("agent-public-key").value = "";
  if (el("agent-enroll-title")) el("agent-enroll-title").textContent = "Add an agent";
}

function openAgentEnrollSheet(opener = null) {
  agentEnrollReturnFocus = opener || document.activeElement;
  closeCredentialSheet();
  closeCredentialGroupSheet();
  el("sheet-scrim").hidden = false;
  el("agent-enroll-sheet").hidden = false;
  document.body.classList.add("sheet-open");
  el("agent-name").focus();
}

function openNewAgentInGroup(groupId, opener = null) {
  const group = agentGroupById(groupId);
  if (!group) return;
  resetAgentForm();
  pendingAgentGroupId = groupId;
  el("agent-enroll-title").textContent = `Add an agent to ${group.name}`;
  openAgentEnrollSheet(opener);
}

function closeAgentEnrollSheet() {
  if (!el("agent-enroll-sheet") || el("agent-enroll-sheet").hidden) return;
  el("agent-enroll-sheet").hidden = true;
  closeSheetScrim();
  if (agentEnrollReturnFocus && !agentEnrollReturnFocus.hidden) agentEnrollReturnFocus.focus();
  agentEnrollReturnFocus = null;
}

function resetCredentialForm() {
  editingItem = null;
  pendingCredentialGroupId = null;
  el("create-form").reset();
  el("item-type").disabled = false;
  el("credential-form-title").textContent = "Add a credential";
  el("credential-submit").textContent = "Add credential";
  el("item-public-key").value = "";
  loadCredentialFields({});
  syncSshFields();
}

async function beginCredentialEdit() {
  if (!state.selected) return;
  const data = await api(`/api/items/${state.selected.id}/reveal`, { method: "POST" });
  editingItem = state.selected.id;
  el("item-type").value = data.item.type;
  el("item-type").disabled = true;
  el("item-name").value = data.item.name || "";
  el("item-username").value = data.item.username || "";
  el("item-url").value = data.item.url || "";
  el("item-notes").value = data.item.notes || "";
  el("item-secret").value = data.secret;
  el("item-public-key").value = data.item.public_key || "";
  el("item-header").value = data.item.header || "";
  el("item-prefix").value = data.item.prefix || "";
  loadCredentialFields(data.item.fields || {});
  syncSshFields();
  el("credential-form-title").textContent = "Edit credential";
  el("credential-submit").textContent = "Save changes";
  openCredentialSheet();
}

async function revealSelected() {
  if (!state.selected) return;
  const data = await api(`/api/items/${state.selected.id}/reveal`, { method: "POST" });
  const secret = el("detail-secret");
  secret.textContent = data.secret;
  secret.hidden = false;
  revealedItem = data.item;
  show("copy-username", Boolean(data.item.username));
  show("copy-secret", true);
  clearTimeout(secretTimer);
  secretTimer = setTimeout(hideRevealedSecret, 60_000);
  el("detail-fields").textContent = "";
  const fields = [
    ["Use modes", (data.item.use_modes || []).join(", ")],
    ["Username", data.item.username],
    ["URL", data.item.url],
    ["Notes", data.item.notes],
  ];
  for (const [label, value] of fields) {
    if (!value) continue;
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = value;
    el("detail-fields").append(dt, dd);
  }
  if (data.item.public_key) {
    const dt = document.createElement("dt");
    dt.textContent = "Public key";
    const dd = document.createElement("dd");
    dd.className = "public-key";
    dd.textContent = data.item.public_key;
    el("detail-fields").append(dt, dd);
  }
  const credentialFieldLabels = {
    enable_password: "Enable password",
    snmp_version: "SNMP version",
    snmp_community: "SNMP community",
    snmp_username: "SNMPv3 username",
    snmp_auth_protocol: "SNMPv3 auth protocol",
    snmp_auth_password: "SNMPv3 auth password",
    snmp_priv_protocol: "SNMPv3 privacy protocol",
    snmp_priv_password: "SNMPv3 privacy password",
    sudo_password: "Sudo password",
  };
  for (const [key, value] of Object.entries(data.item.fields || {})) {
    if (!value) continue;
    const dt = document.createElement("dt");
    dt.textContent = credentialFieldLabels[key] || key;
    const dd = document.createElement("dd");
    dd.textContent = value;
    el("detail-fields").append(dt, dd);
  }
  if (data.secret_encoding === "base64") {
    message("Secret is binary and shown as base64.");
  }
}

function hideRevealedSecret() {
  el("detail-secret").hidden = true;
  el("detail-secret").textContent = "";
  revealedItem = null;
  show("copy-username", false);
  show("copy-secret", false);
}

async function deleteSelected() {
  if (!state.selected) return;
  if (!window.confirm("Delete this item?")) return;
  await api(`/api/items/${state.selected.id}/delete`, { method: "POST" });
  state.selected = null;
  resetCredentialForm();
  show("detail", false);
  show("detail-empty", true);
  await loadItems();
  await loadManagement();
  message("Credential deleted.");
}

async function lockVault() {
  await api("/api/lock", { method: "POST" });
  state.csrf = "";
  state.session = false;
  state.selected = null;
  state.items = [];
  await refreshStatus();
  message("Vault locked.");
}

function renderRecoveryPhrase(phrase) {
  recoveryPhrase = String(phrase || "").trim();
  const words = recoveryPhrase.split(/\s+/).filter(Boolean);
  const list = el("recovery-list");
  const checks = el("recovery-checks");
  list.textContent = "";
  checks.textContent = "";
  for (const word of words) {
    const item = document.createElement("li");
    item.textContent = word;
    list.append(item);
  }
  const indices = [0, 11, 23].filter((index) => index < words.length);
  recoveryChecks = indices.map((index) => {
    const label = document.createElement("label");
    label.textContent = `Word ${index + 1}`;
    const input = document.createElement("input");
    input.type = "text";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.dataset.index = String(index);
    label.append(input);
    checks.append(label);
    return { index, input };
  });
}

el("setup-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  try {
    const passphrase = el("setup-passphrase").value;
    const confirm = el("setup-confirm").value;
    const data = await api("/api/setup", {
      method: "POST",
      body: JSON.stringify({ passphrase, confirm }),
    });
    state.csrf = data.csrf_token || "";
    state.session = true;
    el("setup-form").reset();
    el("setup-form").hidden = true;
    renderRecoveryPhrase(data.recovery_phrase || "");
    el("recovery-panel").hidden = false;
    message("Vault created. Save and confirm the recovery phrase.");
  } catch (error) {
    message(error.message, "error");
  }
});

el("copy-recovery").addEventListener("click", () => {
  copyValue(recoveryPhrase, "Recovery phrase");
});

el("download-recovery").addEventListener("click", () => {
  if (!recoveryPhrase) return;
  const blob = new Blob([`${recoveryPhrase}\n`], { type: "text/plain" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "lotus-recovery-phrase.txt";
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
  message("Recovery phrase downloaded. Store it offline.");
});

el("recovery-done").addEventListener("click", async () => {
  const words = recoveryPhrase.split(/\s+/).filter(Boolean);
  const confirmed = recoveryChecks.every(({ index, input }) =>
    input.value.trim().toLowerCase() === (words[index] || "").toLowerCase(),
  );
  if (!confirmed) {
    message("Those words do not match. Check the phrase and try again.", "error");
    return;
  }
  el("recovery-panel").hidden = true;
  el("recovery-list").textContent = "";
  el("recovery-checks").textContent = "";
  recoveryPhrase = "";
  recoveryChecks = [];
  await refreshStatus();
  message("Vault created and unlocked.");
});

el("unlock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  try {
    const passphrase = el("unlock-passphrase").value;
    const data = await api("/api/unlock", {
      method: "POST",
      body: JSON.stringify({ passphrase }),
    });
    state.csrf = data.csrf_token;
    state.session = true;
    el("unlock-form").reset();
    await refreshStatus();
    message("");
  } catch (error) {
    message(error.message, "error");
  }
});

el("recover-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  try {
    const data = await api("/api/recover", {
      method: "POST",
      body: JSON.stringify({
        phrase: el("recover-phrase").value,
        passphrase: el("recover-passphrase").value,
        confirm: el("recover-confirm").value,
      }),
    });
    state.csrf = data.csrf_token;
    state.session = true;
    el("recover-form").reset();
    await refreshStatus();
    message("Vault recovered and unlocked with the new passphrase.");
  } catch (error) {
    message(error.message, "error");
  }
});

el("item-type").addEventListener("change", syncSshFields);

el("generate-ssh-key").addEventListener("click", async () => {
  const button = el("generate-ssh-key");
  button.disabled = true;
  message("");
  try {
    const data = await api("/api/ssh/generate", { method: "POST" });
    el("item-secret").value = data.private_key || "";
    el("item-public-key").value = data.public_key || "";
    message("SSH key generated. Copy the public key into GitHub.");
  } catch (error) {
    message(error.message, "error");
  } finally {
    button.disabled = false;
  }
});

el("copy-public-key").addEventListener("click", () => {
  copyValue(el("item-public-key").value, "Public key");
});

el("create-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  const editing = editingItem;
  const targetGroupId = editing ? null : pendingCredentialGroupId;
  try {
    const result = await api(editing ? `/api/items/${editing}` : "/api/items", {
      method: "POST",
      body: JSON.stringify({
        type: el("item-type").value,
        name: el("item-name").value,
        username: el("item-username").value || null,
        url: el("item-url").value || null,
        notes: el("item-notes").value || null,
        secret: el("item-secret").value,
        public_key: el("item-public-key").value.trim() || null,
        header: el("item-type").value === "token" ? el("item-header").value.trim() || null : null,
        prefix: el("item-type").value === "token" ? el("item-prefix").value.trim() || null : null,
        fields: collectCredentialFields(el("item-type").value),
      }),
    });
    resetCredentialForm();
    closeCredentialSheet();
    await loadItems();
    if (targetGroupId) {
      await addCredentialToGroup(targetGroupId, result.id);
    } else {
      await loadManagement();
    }
    if (editing) {
      await selectItem(editing);
      message("Credential updated.");
    } else if (!targetGroupId) {
      message("Credential added.");
    }
  } catch (error) {
    message(error.message, "error");
  }
});

el("edit-credential").addEventListener("click", () => {
  beginCredentialEdit().catch((error) => message(error.message));
});

el("credential-sheet-close").addEventListener("click", () => {
  resetCredentialForm();
  closeCredentialSheet();
});

el("reveal-button").addEventListener("click", () => {
  revealSelected().catch((error) => message(error.message, "error"));
});

el("copy-secret").addEventListener("click", () => {
  copyValue(el("detail-secret").textContent, "Secret");
});

el("copy-username").addEventListener("click", () => {
  copyValue(revealedItem?.username || "", "Username");
});

el("delete-button").addEventListener("click", () => {
  deleteSelected().catch((error) => message(error.message));
});

el("backup-button").addEventListener("click", async () => {
  message("");
  const button = el("backup-button");
  button.disabled = true;
  try {
    const data = await api("/api/backups/run", { method: "POST" });
    await loadManagement();
    message(`Backup written to ${data.remote}.`);
  } catch (error) {
    await loadManagement();
    message(error.message, "error");
  } finally {
    button.disabled = false;
  }
});

el("lock-button").addEventListener("click", () => {
  lockVault().catch((error) => message(error.message));
});

el("agent-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  const targetGroupId = pendingAgentGroupId;
  try {
    const rawKey = el("agent-public-key").value.trim();
    const prefixed = rawKey.match(/^public_key=([0-9a-f]+)\s*$/im);
    let publicKey = (prefixed ? prefixed[1] : rawKey.replace(/\s+/g, "")).toLowerCase();
    const generateInVault = Boolean(el("agent-vault-generate")?.checked);
    if (generateInVault) publicKey = "";
    if (publicKey) {
      if (/^[0-9a-f]{64}$/.test(publicKey)) {
        message("That is a 64-character private seed, not a public key. Do not paste it here or into chat. Use the .hex public key file (3,904 characters).");
        return;
      }
      if (!/^[0-9a-f]{3904}$/.test(publicKey)) {
        message("That is not a 3,904-character agent public key. Paste the .hex file from lotus agent-keygen; do not paste the .seed file.");
        return;
      }
    } else if (!generateInVault) {
      message("Add a public key file, or select “Let Lotus generate the keypair instead”.");
      return;
    }
    const data = await api("/api/agents", {
      method: "POST",
      body: JSON.stringify({
        name: el("agent-name").value,
        public_key: publicKey || null,
      }),
    });
    el("agent-form").reset();
    closeAgentEnrollSheet();
  closeAgentEditSheet();
    showEnrollment(data);
    if (targetGroupId) {
      await loadManagement();
      await addAgentToGroup(targetGroupId, data.id);
    } else {
      await loadManagement();
      message("Agent added.");
    }
  } catch (error) {
    message(error.message, "error");
  }
});

function ingestAgentKey(text, source = "file") {
  const raw = String(text || "").trim();
  const prefixed = raw.match(/public_key=([0-9a-f]+)/i);
  const value = (prefixed ? prefixed[1] : raw.replace(/\s+/g, "")).toLowerCase();
  if (/^[0-9a-f]{64}$/.test(value)) {
    el("agent-public-key").value = "";
    message("That file contains a 64-character private seed. It is not a public key; do not paste it here or into chat.");
    return;
  }
  if (!/^[0-9a-f]{3904}$/.test(value)) {
    el("agent-public-key").value = "";
    message("That file does not contain a 3,904-character agent public key. Use the .hex or .pub file from lotus agent-keygen.");
    return;
  }
  el("agent-public-key").value = value;
  message(`Public key loaded from ${source}. It is safe to share.`);
}

function readAgentKeyFile(file) {
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => ingestAgentKey(reader.result, file.name || "file");
  reader.onerror = () => message("Could not read that file.");
  reader.readAsText(file);
}

function setupAgentKeyDrop() {
  const drop = el("agent-key-drop");
  const input = el("agent-key-file");
  const browse = el("agent-key-browse");
  if (!drop || !input || !browse) return;
  browse.addEventListener("click", () => input.click());
  input.addEventListener("change", () => {
    if (input.files && input.files[0]) readAgentKeyFile(input.files[0]);
    input.value = "";
  });
  drop.addEventListener("dragover", (event) => {
    event.preventDefault();
    drop.classList.add("drop-active");
  });
  drop.addEventListener("dragleave", () => drop.classList.remove("drop-active"));
  drop.addEventListener("drop", (event) => {
    event.preventDefault();
    drop.classList.remove("drop-active");
    const file = event.dataTransfer.files && event.dataTransfer.files[0];
    if (file) readAgentKeyFile(file);
  });
  drop.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      input.click();
    }
  });
  el("agent-vault-generate")?.addEventListener("change", (event) => {
    if (event.target.checked) {
      el("agent-public-key").value = "";
      message("Lotus will generate the keypair. The private seed and claim token will be secret.");
    }
  });
}

function showEnrollment(data) {
  pendingEnrollment = {
    id: data.id,
    seed: data.agent_seed || "",
    token: data.claim_token || "",
  };
  el("enrollment-title").textContent = `Agent ${data.name} added`;
  el("enrollment-id").textContent = data.id;
  const hasSeed = Boolean(data.agent_seed);
  const hasToken = Boolean(data.claim_token);
  el("enrollment-note").textContent = hasSeed
    ? "This agent used the vault-generated fallback. The private seed below is secret; give the one-time claim token to the agent so it can claim that seed."
    : "This agent supplied its own public key. Its private seed never entered the vault; share only the agent ID and connection details with the agent.";
  el("agent-seed").textContent = data.agent_seed || "";
  el("claim-token").textContent = data.claim_token || "";
  show("seed-label", hasSeed);
  show("seed-row", hasSeed);
  show("copy-agent-seed", hasSeed);
  show("claim-token-label", hasToken);
  show("claim-token-row", hasToken);
  show("copy-claim-token", hasToken);
  show("seed-warning", hasSeed);
  show("enrollment-done", true);
  el("enrollment-done").textContent = hasSeed
    ? "I stored the private seed"
    : "Done";
  show("enrollment-result", true);
  el("enrollment-done").focus();
}

function updateEnrollmentState() {
  if (!pendingEnrollment || !pendingEnrollment.token) return;
  const agent = state.agents.find((entry) => entry.id === pendingEnrollment.id);
  if (!agent || agent.seed_status === "pending") return;
  const wasClaimed = agent.seed_status === "claimed";
  const result = el("enrollment-result");
  result.classList.add("fade-out");
  window.setTimeout(() => {
    clearEnrollment();
    message(wasClaimed ? "Agent claimed its seed." : "Seed is no longer pending.");
  }, 900);
}

function clearEnrollment() {
  pendingEnrollment = null;
  el("agent-seed").textContent = "";
  el("claim-token").textContent = "";
  el("enrollment-id").textContent = "";
  el("enrollment-result").classList.remove("fade-out");
  show("enrollment-result", false);
}

async function copyValue(value, label) {
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    message(`${label} copied.`);
  } catch {
    message("Clipboard unavailable; select the value and copy it manually.");
  }
}

el("copy-agent-id").addEventListener("click", () => {
  copyValue(pendingEnrollment?.id || "", "Agent ID");
});

el("copy-agent-seed").addEventListener("click", () => {
  copyValue(pendingEnrollment?.seed || "", "Agent seed");
});

el("copy-claim-token").addEventListener("click", () => {
  copyValue(pendingEnrollment?.token || "", "Claim token");
});

el("enrollment-done").addEventListener("click", () => {
  clearEnrollment();
  message("Enrollment result hidden. Store the seed before leaving this page.");
});

el("tls-enable").addEventListener("click", () => setTls(true));
el("tls-disable").addEventListener("click", () => setTls(false));
el("gui-form").addEventListener("submit", (event) => {
  event.preventDefault();
  saveGui(el("gui-enabled").checked);
});
el("gui-disable").addEventListener("click", () => {
  el("gui-enabled").checked = false;
  saveGui(false);
});

el("update-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  try {
    const result = await api("/api/updates", {
      method: "POST",
      body: JSON.stringify({ enabled: el("update-enabled").checked }),
    });
    state.update = result;
    if (!result.enabled) {
      state.updateStatus = null;
      state.installResult = null;
    }
    renderUpdateSettings();
    renderUpdateBanner();
    message(result.enabled ? "Update checks are on." : "Update checks are off.");
  } catch (error) {
    message(error.message, "error");
  }
});
el("update-check").addEventListener("click", () => checkForUpdates({ manual: true }));
el("update-banner-action").addEventListener("click", installUpdate);
el("update-banner-dismiss").addEventListener("click", () => {
  state.updateDismissedVersion = state.updateStatus?.latest_version || "";
  state.installResult = null;
  renderUpdateBanner();
});

el("backup-kind").addEventListener("change", toggleBackupFields);
el("backup-frequency").addEventListener("change", toggleBackupFields);
el("backup-prune-ratio").addEventListener("input", () => {
  el("backup-prune-value").textContent = `${el("backup-prune-ratio").value}%`;
});
el("backup-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  const kind = el("backup-kind").value;
  const payload = {
    destination: {
      kind,
      server: kind === "nfs" ? el("backup-nfs-server").value : kind === "smb" ? el("backup-smb-server").value : "",
      export: kind === "nfs" ? el("backup-nfs-export").value : "",
      share: kind === "smb" ? el("backup-smb-share").value : "",
      folder: kind === "nfs" ? el("backup-nfs-folder").value : kind === "smb" ? el("backup-smb-folder").value : "lotus",
      username: kind === "smb" ? el("backup-smb-username").value : "",
      password: kind === "smb" ? el("backup-smb-password").value : "",
      domain: kind === "smb" ? el("backup-smb-domain").value : "",
    },
    schedule: {
      frequency: el("backup-frequency").value,
      time: el("backup-time").value,
      weekday: Number(el("backup-weekday").value),
      timezone: el("backup-timezone").value,
    },
    prune: {
      enabled: el("backup-prune-enabled").checked,
      prune_at_percent: Number(el("backup-prune-ratio").value),
    },
  };
  try {
    await api("/api/backups", { method: "POST", body: JSON.stringify(payload) });
    await loadManagement();
    message("Backup settings saved.");
  } catch (error) {
    message(error.message, "error");
  }
});
el("backup-run").addEventListener("click", async () => {
  const button = el("backup-run");
  button.disabled = true;
  button.textContent = "Backing up…";
  message("");
  try {
    await api("/api/backups/run", { method: "POST" });
    await loadManagement();
    message("Backup complete.");
  } catch (error) {
    await loadManagement();
    message(error.message, "error");
  } finally {
    button.disabled = false;
    button.textContent = "Back up now";
  }
});

el("asset-kind").addEventListener("change", syncAssetFields);
el("asset-focus-new-asset").addEventListener("click", () => {
  resetAssetForm();
  openAssetSheet(el("asset-focus-new-asset"));
});
el("asset-sheet-close").addEventListener("click", () => { resetAssetForm(); closeAssetSheet(); });
el("asset-group-sheet-close").addEventListener("click", () => { resetAssetGroupForm(); closeAssetGroupSheet(); });
el("alignment-sheet-close").addEventListener("click", () => closeAlignmentSheet());
el("alignment-item").addEventListener("change", loadAlignmentSelection);

el("asset-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  const port = Number(el("asset-port").value) || 0;
  const payload = {
    name: el("asset-name").value,
    kind: el("asset-kind").value,
    address: el("asset-address").value,
    port: el("asset-kind").value === "host" ? port : 0,
    allow_private: el("asset-kind").value === "domain" && el("asset-allow-private").checked,
    notes: el("asset-notes").value || null,
  };
  try {
    const editing = Boolean(editingAsset);
    const targetGroupId = editing ? null : pendingAssetGroupId;
    const result = await api(editingAsset ? `/api/assets/${editingAsset}` : "/api/assets", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    resetAssetForm();
    closeAssetSheet();
    if (targetGroupId) {
      await loadManagement();
      await addAssetToGroup(targetGroupId, result.asset.id);
    } else {
      await loadManagement();
      message(editing ? "Asset updated." : "Asset added.");
    }
  } catch (error) {
    message(error.message, "error");
  }
});

el("asset-delete").addEventListener("click", async () => {
  if (!editingAsset) return;
  const asset = assetById(editingAsset);
  if (!confirm(`Delete ${asset?.name || "this asset"}? Credential and environment alignments to it are removed.`)) {
    return;
  }
  try {
    await api(`/api/assets/${editingAsset}/delete`, { method: "POST" });
    resetAssetForm();
    closeAssetSheet();
    await loadManagement();
    message("Asset deleted.");
  } catch (error) {
    message(error.message, "error");
  }
});

el("asset-align-group").addEventListener("click", () => {
  if (!editingAsset) return;
  openCredentialGroupAlignSheet(editingAsset, "asset", el("asset-align-group"));
});

el("asset-align-credential").addEventListener("click", () => {
  if (!editingAsset) return;
  openAlignmentSheet(el("asset-align-credential"));
});

el("asset-group-align-group").addEventListener("click", () => {
  if (!editingAssetGroup) return;
  openCredentialGroupAlignSheet(editingAssetGroup, "assetgroup", el("asset-group-align-group"));
});

el("asset-group-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  const assetIds = [...document.querySelectorAll("#asset-group-members input:checked")].map(
    (input) => input.value,
  );
  const payload = {
    name: el("asset-group-name").value,
    description: el("asset-group-description").value || null,
    asset_ids: assetIds,
  };
  try {
    await api(editingAssetGroup ? `/api/asset-groups/${editingAssetGroup}` : "/api/asset-groups", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    const editing = Boolean(editingAssetGroup);
    resetAssetGroupForm();
    closeAssetGroupSheet();
    await loadManagement();
    if (editingGroup) renderGroups();
    message(editing ? "Asset group updated." : "Asset group added.");
  } catch (error) {
    message(error.message, "error");
  }
});

el("asset-group-delete").addEventListener("click", async () => {
  if (!editingAssetGroup) return;
  const group = assetGroupById(editingAssetGroup);
  if (!confirm(`Delete ${group?.name || "this asset group"}? Graft and credential references to it are removed.`)) {
    return;
  }
  try {
    await api(`/api/asset-groups/${editingAssetGroup}/delete`, { method: "POST" });
    resetAssetGroupForm();
    closeAssetGroupSheet();
    await loadManagement();
    message("Asset group deleted.");
  } catch (error) {
    message(error.message, "error");
  }
});

el("credential-group-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  const itemIds = [...document.querySelectorAll("#credential-group-members input:checked")].map(
    (input) => input.value,
  );
  const editingId = editingCredentialGroup;
  const editing = Boolean(editingId);
  const payload = {
    name: el("credential-group-name").value,
    description: el("credential-group-description").value || null,
    item_ids: itemIds,
  };
  try {
    const saved = await api(
      editing ? `/api/credential-groups/${editingId}` : "/api/credential-groups",
      { method: "POST", body: JSON.stringify(payload) },
    );
    const groupId = editing ? editingId : saved.credential_group?.id || null;
    resetCredentialGroupForm();
    closeCredentialGroupSheet();
    selectedCredentialGroup = groupId;
    await loadManagement();
    if (editingGroup) renderGroups();
    message(editing ? "Credential group updated." : "Credential group created.");
  } catch (error) {
    message(error.message, "error");
  }
});

el("credential-group-delete").addEventListener("click", async () => {
  if (!editingCredentialGroup) return;
  const id = editingCredentialGroup;
  const group = credentialGroupById(id);
  if (!confirm(`Delete credential group “${group?.name || "this group"}”? Credentials stay in the vault.`)) {
    return;
  }
  try {
    await api(`/api/credential-groups/${id}/delete`, { method: "POST" });
    if (selectedCredentialGroup === id) selectedCredentialGroup = null;
    resetCredentialGroupForm();
    closeCredentialGroupSheet();
    await loadManagement();
    message("Credential group deleted.");
  } catch (error) {
    message(error.message, "error");
  }
});

el("credential-group-sheet-close").addEventListener("click", () => {
  resetCredentialGroupForm();
  closeCredentialGroupSheet();
});

el("group-new-credential-group").addEventListener("click", () => {
  resetCredentialGroupForm();
  openCredentialGroupSheet(el("group-new-credential-group"));
});

el("group-new-asset-group").addEventListener("click", () => {
  resetAssetGroupForm();
  openAssetGroupSheet(el("group-new-asset-group"));
});

el("credential-group-align-list").addEventListener("change", (event) => {
  const input = event.target.closest("input[type=checkbox]");
  if (!input) return;
  if (input.checked) credentialGroupAlignSelection.add(input.value);
  else credentialGroupAlignSelection.delete(input.value);
});

el("credential-group-align-close").addEventListener("click", closeCredentialGroupAlignSheet);

el("credential-group-align-save").addEventListener("click", async () => {
  const target = credentialGroupAlignTarget;
  if (!target) return;
  const groups = state.credentialGroups.filter((group) => credentialGroupAlignSelection.has(group.id));
  if (!groups.length) {
    message("Choose at least one credential group.", "error");
    return;
  }
  const button = el("credential-group-align-save");
  button.disabled = true;
  let linked = 0;
  try {
    for (const group of groups) {
      for (const itemId of group.item_ids) {
        const links = await api(`/api/items/${itemId}/assets`);
        const assetIds = new Set(links.asset_ids || []);
        const assetGroupIds = new Set(links.asset_group_ids || []);
        const targetIds = target.kind === "assetgroup" ? assetGroupIds : assetIds;
        if (targetIds.has(target.id)) continue;
        targetIds.add(target.id);
        await api(`/api/items/${itemId}/assets`, {
          method: "POST",
          body: JSON.stringify({
            asset_ids: [...assetIds],
            asset_group_ids: [...assetGroupIds],
          }),
        });
        linked += 1;
      }
    }
    await loadManagement();
    if (target.kind === "asset") {
      renderAlignedCredentialGroups(
        "asset-aligned-groups",
        "asset-aligned-groups-count",
        "asset-aligned-groups-empty",
        "asset",
        target.id,
      );
    } else {
      renderAlignedCredentialGroups(
        "asset-group-aligned-groups",
        "asset-group-aligned-groups-count",
        "asset-group-aligned-groups-empty",
        "assetgroup",
        target.id,
      );
    }
    closeCredentialGroupAlignSheet();
    message(`Aligned ${groups.length} credential group${groups.length === 1 ? "" : "s"} · ${linked} new link${linked === 1 ? "" : "s"}.`);
  } catch (error) {
    message(error.message, "error");
  } finally {
    button.disabled = false;
  }
});

el("alignment-save").addEventListener("click", async () => {
  const itemId = el("alignment-item").value;
  if (!itemId) {
    message("Choose a credential first.", "error");
    return;
  }
  const assetIds = [...document.querySelectorAll("#alignment-assets input:checked")].map(
    (input) => input.value,
  );
  const assetGroupIds = [...document.querySelectorAll("#alignment-groups input:checked")].map(
    (input) => input.value,
  );
  try {
    await api(`/api/items/${itemId}/assets`, {
      method: "POST",
      body: JSON.stringify({ asset_ids: assetIds, asset_group_ids: assetGroupIds }),
    });
    await loadItems();
    closeAlignmentSheet();
    message("Alignments saved.");
  } catch (error) {
    message(error.message, "error");
  }
});

el("group-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  if (groupSheetMode === "agents") {
    const payload = {
      name: el("group-name").value,
      description: null,
      can_unlock: el("group-unlock").checked,
      agent_ids: [...groupDraftAgents],
    };
    try {
      const saved = await api(editingGroup ? `/api/agent-groups/${editingGroup}` : "/api/agent-groups", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      const groupId = editingGroup || saved.agent_group?.id;
      resetGroupForm();
      closeGroupSheet();
      if (groupId) state.selectedAgentTree = { kind: "group", id: groupId };
      await loadManagement();
      message("Agent group saved.");
    } catch (error) {
      message(error.message, "error");
    }
    return;
  }
  const credentialGroupIds = [...groupDraftCredentialGroups].filter(
    (id) => id !== UNGROUPED_CREDENTIALS && credentialGroupById(id),
  );
  const groupedItems = new Set(
    credentialGroupIds.flatMap((id) => credentialGroupById(id)?.item_ids || []),
  );
  const assetGroupIds = [...groupDraftAssetGroups].filter(
    (id) => id !== UNGROUPED_ASSETS && assetGroupById(id),
  );
  const groupedAssets = new Set(
    assetGroupIds.flatMap((id) => assetGroupById(id)?.asset_ids || []),
  );
  const payload = {
    name: el("group-name").value,
    can_unlock: el("group-unlock").checked,
    item_ids: [...groupDraftItems].filter((id) => !groupedItems.has(id)),
    credential_group_ids: credentialGroupIds,
    agent_ids: [...groupDraftAgents],
    agent_group_ids: [...groupDraftAgentGroups],
    asset_ids: [...groupDraftAssets].filter((id) => !groupedAssets.has(id)),
    asset_group_ids: assetGroupIds,
  };
  const editing = editingGroup;
  const current = editing ? groupById(editing) : null;
  const removals = [];
  if (current) {
    for (const id of groupDirectItemIds(current)) {
      if (!payload.item_ids.includes(id)) removals.push(["credential", id]);
    }
    for (const id of current.direct_agent_ids || []) {
      if (!payload.agent_ids.includes(id)) removals.push(["agent", id]);
    }
    for (const id of current.direct_asset_ids || current.asset_ids || []) {
      if (!payload.asset_ids.includes(id)) removals.push(["asset", id]);
    }
    for (const id of current.asset_group_ids || []) {
      if (!payload.asset_group_ids.includes(id)) removals.push(["assetgroup", id]);
    }
    for (const id of current.credential_group_ids || []) {
      if (!payload.credential_group_ids.includes(id)) removals.push(["credentialgroup", id]);
    }
  }
  try {
    for (const [kind, id] of removals) {
      await api(`/api/groups/${editing}/unlink`, {
        method: "POST",
        body: JSON.stringify({ kind, id }),
      });
    }
    const saved = await api(editing ? `/api/groups/${editing}` : "/api/groups", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    const groupId = editing || saved.group?.id;
    const autoAligned = saved.auto_aligned || 0;
    let applied = null;
    let applyError = "";
    if (groupId) {
      try {
        applied = await api(
          `/api/groups/${groupId}/apply`,
          { method: "POST" },
        );
      } catch (error) {
        applyError = error.message;
      }
    }
    resetGroupForm();
    closeGroupSheet();
    if (groupId) state.selectedEnvironment = { kind: "group", id: groupId };
    await loadManagement();
    if (applyError) {
      message(`Group saved, but applying access failed: ${applyError}`);
    } else if (applied) {
      const parts = [];
      if (autoAligned) parts.push(`${autoAligned} credential target link${autoAligned === 1 ? "" : "s"} added`);
      if (applied.created) parts.push(`${applied.created} new access rule${applied.created === 1 ? "" : "s"}`);
      if (applied.updated) parts.push(`${applied.updated} legacy approval flag${applied.updated === 1 ? "" : "s"} cleared`);
      if (applied.skipped) parts.push(`${applied.skipped} already present`);
      if (applied.revoked_agents) parts.push(`${applied.revoked_agents} revoked agents skipped`);
      message(`Group saved. ${parts.length ? parts.join(", ") : "No policy changes were needed"}.`);
    } else {
      message("Group saved.");
    }
  } catch (error) {
    message(error.message, "error");
  }
});

el("graft-new").addEventListener("click", async () => {
  const name = window.prompt("Name this graft");
  if (name === null) return;
  const trimmed = name.trim();
  if (!trimmed) {
    message("A graft needs a name.", "error");
    return;
  }
  try {
    await api("/api/groups", {
      method: "POST",
      body: JSON.stringify({
        name: trimmed,
        high_risk: false,
        can_unlock: false,
        access_mode: "inherit",
        item_ids: [],
        credential_group_ids: [],
        agent_ids: [],
        asset_ids: [],
        asset_group_ids: [],
      }),
    });
    await loadManagement();
    message("Graft added. Drag inventory into it.");
  } catch (error) {
    message(error.message, "error");
  }
});
el("group-new").addEventListener("click", () => {
  resetGroupForm();
  message("");
  openGroupSheet(el("group-new"));
});
el("env-focus-add-credential").addEventListener("click", () => {
  resetCredentialForm();
  activateTab("credentials");
  openCredentialSheet(el("env-focus-add-credential"));
});
el("env-focus-new-agent").addEventListener("click", () => {
  resetAgentForm();
  openAgentEnrollSheet(el("env-focus-new-agent"));
});
el("env-focus-new-asset").addEventListener("click", () => {
  resetAssetForm();
  openAssetSheet(el("env-focus-new-asset"));
});
el("graft-undo").addEventListener("click", undoGraftHierarchy);
el("graft-redo").addEventListener("click", redoGraftHierarchy);
updateGraftHistoryButtons();
el("env-tree-edit").addEventListener("click", () => {
  const selected = state.selectedEnvironment;
  if (selected?.kind === "group") beginGroupEdit(selected.id, el("env-tree-edit"));
  else if (selected?.kind === "agent") openAgentSheet(selected.id, el("env-tree-edit"));
});

el("env-tree-delete").addEventListener("click", () => {
  message("Delete groups from the Agents page. Graft only builds policy.", "error");
});

el("group-sheet-close").addEventListener("click", () => {
  resetGroupForm();
  closeGroupSheet();
});

el("agent-sheet-close").addEventListener("click", () => closeAgentSheet());

el("agent-edit-close").addEventListener("click", () => {
  resetAgentEditForm();
  closeAgentEditSheet();
});

el("agent-edit-cancel").addEventListener("click", () => {
  resetAgentEditForm();
  closeAgentEditSheet();
});

el("agent-edit-form").addEventListener("submit", (event) => {
  saveAgentEdit(event).catch((error) => message(error.message, "error"));
});

el("agent-edit-unlock").addEventListener("change", () => {
  const agent = agentById(activeAgentEditId);
  if (agent) setAgentEditUnlockHint(agent);
});

el("agent-direct-add").addEventListener("click", () => {
  grantDirectAccess().catch((error) => message(error.message));
});

el("agent-access-save").addEventListener("click", () => {
  saveAgentAccessSettings().catch((error) => message(error.message));
});

el("agent-schedule-edit").addEventListener("click", () => {
  if (activeAgentSheetId) beginAgentSchedule(activeAgentSheetId);
});

el("sheet-scrim").addEventListener("click", () => {
  resetGroupForm();
  closeGroupSheet();
  closeAgentSheet();
  resetAgentEditForm();
  closeAgentEditSheet();
  resetAssetForm();
  closeAssetSheet();
  resetAssetGroupForm();
  closeAssetGroupSheet();
  closeAlignmentSheet();
  resetCredentialForm();
  closeCredentialSheet();
  resetAgentForm();
  closeAgentEnrollSheet();
  closeAgentEditSheet();
});

document.addEventListener("keydown", (event) => {
  const groupOpen = !el("group-sheet").hidden;
  const agentOpen = !el("agent-sheet").hidden;
  const agentEditOpen = el("agent-edit-sheet") && !el("agent-edit-sheet").hidden;
  const assetOpen = el("asset-sheet") && !el("asset-sheet").hidden;
  const assetGroupOpen = el("asset-group-sheet") && !el("asset-group-sheet").hidden;
  const alignmentOpen = el("alignment-sheet") && !el("alignment-sheet").hidden;
  const credentialOpen = el("credential-sheet") && !el("credential-sheet").hidden;
  const agentEnrollOpen = el("agent-enroll-sheet") && !el("agent-enroll-sheet").hidden;
  if (!groupOpen && !agentOpen && !agentEditOpen && !assetOpen && !assetGroupOpen && !alignmentOpen && !credentialOpen && !agentEnrollOpen) return;
  if (event.key === "Escape") {
    event.preventDefault();
    if (groupOpen) { resetGroupForm(); closeGroupSheet(); }
    if (agentOpen) closeAgentSheet();
    if (agentEditOpen) { resetAgentEditForm(); closeAgentEditSheet(); }
    if (assetOpen) { resetAssetForm(); closeAssetSheet(); }
    if (assetGroupOpen) { resetAssetGroupForm(); closeAssetGroupSheet(); }
    if (alignmentOpen) closeAlignmentSheet();
    if (credentialOpen) { resetCredentialForm(); closeCredentialSheet(); }
    if (agentEnrollOpen) { resetAgentForm(); closeAgentEnrollSheet(); }
    return;
  }
  if (!groupOpen || event.key !== "Tab") return;
  const focusables = groupSheetFocusables();
  if (!focusables.length) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
});

el("group-agent-search").addEventListener("input", renderGroups);
el("group-asset-group-search").addEventListener("input", renderGroups);
el("group-credential-group-search").addEventListener("input", renderGroups);

el("group-schedule-edit").addEventListener("click", () => {
  if (editingGroup) beginGroupSchedule(editingGroup);
});

el("refresh-events").addEventListener("click", () => {
  loadEvents().catch((error) => message(error.message));
});

el("events-view-bloom").addEventListener("click", () => setEventView("bloom"));
el("events-view-list").addEventListener("click", () => setEventView("list"));
setEventView(state.eventView);

el("events-newest").addEventListener("click", () => {
  loadEvents().catch((error) => message(error.message));
});

el("events-older").addEventListener("click", () => {
  if (state.eventNextBefore === null) return;
  loadEvents({ append: true, before: state.eventNextBefore }).catch((error) =>
    message(error.message),
  );
});

el("verify-audit").addEventListener("click", async () => {
  const button = el("verify-audit");
  const status = el("audit-verify-status");
  button.disabled = true;
  status.textContent = "Verifying…";
  try {
    const report = await api("/api/audit/verify", { method: "POST" });
    if (report.ok) {
      status.textContent = `Verified ${report.events} events in ${report.segments} segment${report.segments === 1 ? "" : "s"}.`;
      message("Audit chain verified.");
    } else {
      status.textContent = `Verification failed${report.first_bad_seq != null ? ` at #${report.first_bad_seq}` : ""}${report.error ? `: ${report.error}` : ""}.`;
      message(status.textContent, "error");
    }
  } catch (error) {
    status.textContent = "";
    message(error.message, "error");
  } finally {
    button.disabled = false;
  }
});

el("event-filter").addEventListener("input", () => {
  eventFilter = el("event-filter").value.trim().toLowerCase();
  renderEvents();
});

el("event-limit").addEventListener("change", () => {
  loadEvents().catch((error) => message(error.message));
});

function togglePolicyAuth() {
  const mode = el("policy-auth").value;
  el("policy-header-row").hidden = mode !== "header";
  el("policy-form-fields").hidden = mode !== "form";
}

el("policy-auth").addEventListener("change", togglePolicyAuth);
togglePolicyAuth();

el("policy-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  const split = (value) =>
    value
      .split(",")
      .map((entry) => entry.trim())
      .filter(Boolean);
  try {
    await api("/api/policies", {
      method: "POST",
      body: JSON.stringify({
        agent_id: el("policy-agent").value,
        item_id: el("policy-item").value,
        mode: "proxy",
        asset_id: el("policy-asset").value || null,
        allowed_hosts: split(el("policy-hosts").value),
        allowed_paths: split(el("policy-paths").value),
        proxy_header: el("policy-header").value || null,
        proxy_auth: el("policy-auth").value,
        form_login_path: el("policy-login-path").value || null,
        form_username_field: el("policy-username-field").value || null,
        form_password_field: el("policy-password-field").value || null,
        form_extra_fields: el("policy-form-extra").value || null,
      }),
    });
    await loadManagement();
    message("Proxy route saved.");
  } catch (error) {
    message(error.message, "error");
  }
});

el("season-mode").addEventListener("change", toggleSeasonWindow);

el("season-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  message("");
  const target = el("season-agent").value;
  if (!target || !target.includes(":")) {
    message("Choose an agent or group first.");
    return;
  }
  const [scope, id] = target.split(":", 2);
  const mode = el("season-mode").value;
  const days = [...document.querySelectorAll("#season-days input:checked")].map(
    (input) => Number(input.value),
  );
  if (mode === "window" && days.length === 0) {
    message("Choose at least one day for the window.");
    return;
  }
  try {
    const path = scope === "group" ? "groups" : "agents";
    await api(`/api/${path}/${id}/season`, {
      method: "POST",
      body: JSON.stringify({
        mode,
        days,
        start: el("season-start").value,
        end: el("season-end").value,
        timezone: el("season-timezone").value,
        expires_at: localInputToIso(el("season-expires").value),
        auto_delete_at: localInputToIso(el("season-autodelete").value),
      }),
    });
    await loadManagement();
    el("season-clear").disabled = false;
    message("Schedule saved.");
  } catch (error) {
    message(error.message, "error");
  }
});

el("season-clear").addEventListener("click", () => {
  const target = el("season-agent").value;
  if (!target || !target.includes(":")) return;
  const [scope, id] = target.split(":", 2);
  const name =
    scope === "group"
      ? state.groups.find((entry) => entry.id === id)?.name || id
      : state.agents.find((entry) => entry.id === id)?.name || id;
  clearSeason(scope, id, name);
});

el("credential-add").addEventListener("click", () => {
  resetCredentialForm();
  openCredentialSheet(el("credential-add"));
});

el("credential-new-group").addEventListener("click", () => {
  resetCredentialGroupForm();
  openCredentialGroupSheet(el("credential-new-group"));
});

el("agent-add").addEventListener("click", () => {
  resetAgentForm();
  openAgentEnrollSheet(el("agent-add"));
});

el("agent-new-group").addEventListener("click", () => {
  resetAgentGroupForm();
  openGroupSheet(el("agent-new-group"));
});

el("asset-new-group").addEventListener("click", () => {
  resetAssetGroupForm();
  openAssetGroupSheet(el("asset-new-group"));
});

el("agent-enroll-close").addEventListener("click", () => {
  resetAgentForm();
  closeAgentEnrollSheet();
  closeAgentEditSheet();
});

el("item-search").addEventListener("input", renderItems);

setupAgentKeyDrop();
installGraftDropFallback();
toggleSeasonWindow();
activateTab("environment");
refreshStatus().catch((error) => message(error.message));

window.setInterval(() => {
  refreshStatus({ full: false }).catch(() => {});
}, 30_000);
window.setInterval(() => {
  refreshPendingProposalCount().catch(() => {});
}, 5_000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) refreshPendingProposalCount().catch(() => {});
});
