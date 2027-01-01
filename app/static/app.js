function readHiddenGroups() {
  try {
    const raw = JSON.parse(localStorage.getItem('opsdeck.hiddenGroups') || '[]');
    return new Set(Array.isArray(raw) ? raw.filter((g) => typeof g === 'string' && g) : []);
  } catch {
    return new Set();
  }
}

const state = {
  servers: [],
  statuses: {},
  selected: null,
  filter: '',
  hideOffline: localStorage.getItem('opsdeck.hideOffline') === '1',
  nginxExpanded: localStorage.getItem('opsdeck.nginxExpanded') === '1',
  hiddenGroups: readHiddenGroups(),
  onlyGroup: localStorage.getItem('opsdeck.onlyGroup') || '',
  credKeys: new Set(),
  localKeys: [],
  editingId: null,
  workloads: { services: [], docker: [], scanned: [], skipped: [], errors: {}, docker_error: null, docker_installed: null, docker_mode: '', scanned_at: null },
  workloadServer: null,
  workloadTab: 'services',
  workloadFilter: '',
  selectedWorkloadKey: '',
  workloadsLoading: false,
  wlRunning: false,
  insights: emptyInsights(),
  insightsServer: null,
  insightsLoading: false,
  chartHistory: {},
  domains: {},
  expandedDomains: new Set(),
  domainModal: null,
  alerts: { config: null, alerts: [], watchlist: [], evaluated_at: null },
  alertsVisible: false,
  alertsDismissed: false,
  notifyEnabled: false,
  alertsInitialized: false,
  seenAlertIds: new Set(),
  accountConfig: { requestId: 0, text: '', filename: 'opsdeck-ssh-config.conf', hostCount: 0 },
  accountKeys: { draft: [], original: [] },
  pendingWorkload: null,
  wlActionRunning: false,
  logSession: null,
  refreshing: false,
  history: [],
  historyIndex: -1,
  running: false,
  lastUpdated: null,
  auth: {
    setupRequired: false,
    authenticated: false,
    user: null,
    permissions: [],
    allServers: false,
    allowedServers: [],
    permissionsCatalog: [],
    devOtp: false,
    smtpConfigured: false,
    oidcEnabled: false,
    oidcLoginUrl: '',
    oidcButtonLabel: 'Sign in with Keycloak',
    panel: null,
    pendingEmail: '',
    pendingPurpose: 'login',
    resendTimer: null,
    resendUntil: 0,
    booted: false,
  },
  admin: {
    tab: '',
    users: [],
    roles: [],
    smtp: null,
    audit: [],
    loading: false,
    editingUserId: null,
    editingRoleId: null,
    userFormOpen: false,
    roleFormOpen: false,
    lastTemp: null,
    error: '',
    notice: '',
    pollTimer: null,
    configOpenId: null,
    configCache: {},
  },
};

const THEME_KEY = 'opsdeck.theme';

function currentTheme() {
  const root = document.documentElement;
  return root && root.dataset && root.dataset.theme === 'light' ? 'light' : 'dark';
}

function applyTheme(theme, options = {}) {
  const next = theme === 'light' ? 'light' : 'dark';
  const root = document.documentElement;
  if (root) {
    if (root.dataset) root.dataset.theme = next;
    else if (typeof root.setAttribute === 'function') root.setAttribute('data-theme', next);
  }
  if (options.persist !== false) {
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {}
  }
  const meta = typeof document !== 'undefined' && document.getElementById ? document.getElementById('themeColor') : null;
  if (meta) meta.setAttribute('content', next === 'light' ? '#f4f6f9' : '#0a101c');
  updateThemeUI();
  if (typeof renderCharts === 'function' && typeof state !== 'undefined' && state.selected) {
    renderCharts();
  }
}

function toggleTheme() {
  applyTheme(currentTheme() === 'light' ? 'dark' : 'light');
}

function updateThemeUI() {
  const light = currentTheme() === 'light';
  const action = light ? 'Switch to dark theme' : 'Switch to light theme';
  [els.themeToggle, els.authThemeToggle].forEach((btn) => {
    if (!btn) return;
    btn.title = action;
    if (typeof btn.setAttribute === 'function') {
      btn.setAttribute('aria-label', action);
      btn.setAttribute('aria-pressed', light ? 'true' : 'false');
    }
  });
  if (els.themeToggleIcon) els.themeToggleIcon.textContent = light ? '☾' : '☀';
  if (els.themeToggleLabel) els.themeToggleLabel.textContent = light ? 'Dark' : 'Light';
  if (els.authThemeIcon) els.authThemeIcon.textContent = light ? '☾' : '☀';
  if (els.authThemeLabel) els.authThemeLabel.textContent = light ? 'Dark mode' : 'Light mode';
}

const CHART_HISTORY_KEY = 'opsdeck.chartHistory.v1';
const CHART_MAX_SAMPLES = 120;
const CHART_METRICS = [
  { key: 'cpu', label: 'CPU load', unit: '', color: '#38bdf8', sub: '1-minute load average' },
  { key: 'mem', label: 'Memory', unit: '%', color: '#a78bfa', sub: 'used / total RAM' },
  { key: 'disk', label: 'Disk /', unit: '%', color: '#fbbf24', sub: 'root filesystem usage' },
  { key: 'latency', label: 'SSH latency', unit: ' ms', color: '#34d399', sub: 'connection check duration' },
];

const PRESETS = [
  { name: 'System', cmd: 'hostname; uptime -p 2>/dev/null || uptime; whoami; uname -sr' },
  { name: 'Disk', cmd: 'df -hT' },
  { name: 'Memory', cmd: 'free -m' },
  { name: 'Top processes', cmd: 'ps aux --sort=-%mem | head -15' },
  {
    name: 'Docker',
    cmd: "docker ps -a --format 'table {{.Names}}\\t{{.Status}}\\t{{.Ports}}' 2>&1 || true",
  },
  { name: 'Failed services', cmd: 'systemctl --failed --no-pager 2>&1 || true' },
  {
    name: 'Listening ports',
    cmd: 'ss -tulpn 2>/dev/null | head -40 || netstat -tulpn 2>/dev/null | head -40',
  },
  {
    name: 'Recent auth log',
    cmd: 'tail -n 30 /var/log/auth.log 2>/dev/null || journalctl -u ssh -n 30 --no-pager 2>/dev/null || true',
  },
];

const $ = (id) => document.getElementById(id);
const els = {
  search: $('search'),
  hideOfflineBtn: $('hideOfflineBtn'),
  groupScopeSelect: $('groupScopeSelect'),
  hiddenGroupsBar: $('hiddenGroupsBar'),
  overviewToolbar: $('overviewToolbar'),
  refreshBtn: $('refreshBtn'),
  summary: $('summary'),
  serverList: $('serverList'),
  showOverviewBtn: $('showOverviewBtn'),
  pageTitle: $('pageTitle'),
  pageSubtitle: $('pageSubtitle'),
  themeToggle: $('themeToggle'),
  themeToggleIcon: $('themeToggleIcon'),
  themeToggleLabel: $('themeToggleLabel'),
  authThemeToggle: $('authThemeToggle'),
  authThemeIcon: $('authThemeIcon'),
  authThemeLabel: $('authThemeLabel'),
  autoRefresh: $('autoRefresh'),
  overview: $('overview'),
  detail: $('detail'),
  dLabel: $('dLabel'),
  dStatusPill: $('dStatusPill'),
  dConnect: $('dConnect'),
  detailDomains: $('detailDomains'),
  dNote: $('dNote'),
  checkOneBtn: $('checkOneBtn'),
  metrics: $('metrics'),
  credFields: $('credFields'),
  cmdMeta: $('cmdMeta'),
  presets: $('presets'),
  cmdForm: $('cmdForm'),
  cmdInput: $('cmdInput'),
  runBtn: $('runBtn'),
  clearOutputBtn: $('clearOutputBtn'),
  output: $('output'),
  uploadRemotePath: $('uploadRemotePath'),
  uploadFile: $('uploadFile'),
  uploadBtn: $('uploadBtn'),
  uploadStatus: $('uploadStatus'),
  downloadRemotePath: $('downloadRemotePath'),
  downloadBtn: $('downloadBtn'),
  downloadStatus: $('downloadStatus'),
  keySelect: $('keySelect'),
  customKey: $('customKey'),
  keyPreview: $('keyPreview'),
  keyStatus: $('keyStatus'),
  authorizeKeyBtn: $('authorizeKeyBtn'),
  addServerBtn: $('addServerBtn'),
  editServerBtn: $('editServerBtn'),
  addModal: $('addModal'),
  addModalTitle: $('addModalTitle'),
  addModalSubtitle: $('addModalSubtitle'),
  closeAddModalBtn: $('closeAddModalBtn'),
  cancelAddBtn: $('cancelAddBtn'),
  addServerForm: $('addServerForm'),
  addServerError: $('addServerError'),
  addId: $('addId'),
  addLabel: $('addLabel'),
  addGroup: $('addGroup'),
  addHost: $('addHost'),
  addPort: $('addPort'),
  addUser: $('addUser'),
  addProxy: $('addProxy'),
  addIdentity: $('addIdentity'),
  addCert: $('addCert'),
  addNote: $('addNote'),
  createServerBtn: $('createServerBtn'),
  groupOptions: $('groupOptions'),
  proxyOptions: $('proxyOptions'),
  identityOptions: $('identityOptions'),
  charts: $('charts'),
  clearHistoryBtn: $('clearHistoryBtn'),
  memConsumers: $('memConsumers'),
  cpuConsumers: $('cpuConsumers'),
  cpuMeta: $('cpuMeta'),
  diskConsumers: $('diskConsumers'),
  memMeta: $('memMeta'),
  diskMeta: $('diskMeta'),
  tabServices: $('tabServices'),
  tabDocker: $('tabDocker'),
  svcCount: $('svcCount'),
  dockerCount: $('dockerCount'),
  workloadSearch: $('workloadSearch'),
  scanWorkloadsBtn: $('scanWorkloadsBtn'),
  workloadsMeta: $('workloadsMeta'),
  workloadList: $('workloadList'),
  workloadEmpty: $('workloadEmpty'),
  workloadSelected: $('workloadSelected'),
  wlName: $('wlName'),
  wlState: $('wlState'),
  wlMeta: $('wlMeta'),
  wlBadges: $('wlBadges'),
  wlActions: $('wlActions'),
  wlTemplates: $('wlTemplates'),
  wlCmdForm: $('wlCmdForm'),
  wlCmdInput: $('wlCmdInput'),
  wlRunBtn: $('wlRunBtn'),
  wlCmdMeta: $('wlCmdMeta'),
  wlOutput: $('wlOutput'),
  alertsBtn: $('alertsBtn'),
  alertCount: $('alertCount'),
  alertsPanel: $('alertsPanel'),
  alertsMeta: $('alertsMeta'),
  alertsList: $('alertsList'),
  notifyToggle: $('notifyToggle'),
  alertSettingsBtn: $('alertSettingsBtn'),
  dismissAlertsBtn: $('dismissAlertsBtn'),
  alertModal: $('alertModal'),
  alertForm: $('alertForm'),
  closeAlertModalBtn: $('closeAlertModalBtn'),
  cancelAlertBtn: $('cancelAlertBtn'),
  saveAlertBtn: $('saveAlertBtn'),
  alertFormError: $('alertFormError'),
  alertMem: $('alertMem'),
  alertDisk: $('alertDisk'),
  alertLoad: $('alertLoad'),
  alertLatency: $('alertLatency'),
  alertOffline: $('alertOffline'),
  alertServerRows: $('alertServerRows'),
  watchMeta: $('watchMeta'),
  watchItems: $('watchItems'),
  bulkActions: $('bulkActions'),
  composeStacks: $('composeStacks'),
  workloadActionResult: $('workloadActionResult'),
  logModal: $('logModal'),
  logTitle: $('logTitle'),
  logSubtitle: $('logSubtitle'),
  logStatus: $('logStatus'),
  logAutoScroll: $('logAutoScroll'),
  logPauseBtn: $('logPauseBtn'),
  logClearBtn: $('logClearBtn'),
  logReconnectBtn: $('logReconnectBtn'),
  logOutput: $('logOutput'),
  closeLogBtn: $('closeLogBtn'),
  domainModal: $('domainModal'),
  domainTitle: $('domainTitle'),
  domainSubtitle: $('domainSubtitle'),
  domainBody: $('domainBody'),
  closeDomainModalBtn: $('closeDomainModalBtn'),
  closeDomainBtn: $('closeDomainBtn'),
  refreshDomainBtn: $('refreshDomainBtn'),
  toast: $('toast'),

  authScreen: $('authScreen'),
  authMessage: $('authMessage'),
  setupPanel: $('setupPanel'),
  setupForm: $('setupForm'),
  setupName: $('setupName'),
  setupEmail: $('setupEmail'),
  setupPassword: $('setupPassword'),
  setupConfirm: $('setupConfirm'),
  setupKey: $('setupKey'),
  setupError: $('setupError'),
  setupSubmitBtn: $('setupSubmitBtn'),
  loginPanel: $('loginPanel'),
  loginForm: $('loginForm'),
  loginEmail: $('loginEmail'),
  loginPassword: $('loginPassword'),
  loginError: $('loginError'),
  loginSubmitBtn: $('loginSubmitBtn'),
  oidcLoginBlock: $('oidcLoginBlock'),
  oidcLoginBtn: $('oidcLoginBtn'),
  goSignupBtn: $('goSignupBtn'),
  loginOtpPanel: $('loginOtpPanel'),
  loginOtpEmail: $('loginOtpEmail'),
  loginOtpNotice: $('loginOtpNotice'),
  loginOtpForm: $('loginOtpForm'),
  loginOtpCode: $('loginOtpCode'),
  loginOtpError: $('loginOtpError'),
  loginOtpSubmitBtn: $('loginOtpSubmitBtn'),
  loginResendBtn: $('loginResendBtn'),
  loginBackBtn: $('loginBackBtn'),
  signupPanel: $('signupPanel'),
  signupForm: $('signupForm'),
  signupName: $('signupName'),
  signupEmail: $('signupEmail'),
  signupPassword: $('signupPassword'),
  signupConfirm: $('signupConfirm'),
  signupKey: $('signupKey'),
  signupError: $('signupError'),
  signupSubmitBtn: $('signupSubmitBtn'),
  goLoginBtn: $('goLoginBtn'),
  signupOtpPanel: $('signupOtpPanel'),
  signupOtpEmail: $('signupOtpEmail'),
  signupOtpNotice: $('signupOtpNotice'),
  signupOtpForm: $('signupOtpForm'),
  signupOtpCode: $('signupOtpCode'),
  signupOtpError: $('signupOtpError'),
  signupOtpSubmitBtn: $('signupOtpSubmitBtn'),
  signupResendBtn: $('signupResendBtn'),
  signupBackBtn: $('signupBackBtn'),
  signupPendingPanel: $('signupPendingPanel'),
  signupPendingLoginBtn: $('signupPendingLoginBtn'),
  forcePasswordPanel: $('forcePasswordPanel'),
  forcePasswordForm: $('forcePasswordForm'),
  forceCurrent: $('forceCurrent'),
  forceNew: $('forceNew'),
  forceConfirm: $('forceConfirm'),
  forcePasswordError: $('forcePasswordError'),
  forcePasswordBtn: $('forcePasswordBtn'),
  forceLogoutBtn: $('forceLogoutBtn'),

  userBadge: $('userBadge'),
  accountBtn: $('accountBtn'),
  adminBtn: $('adminBtn'),
  logoutBtn: $('logoutBtn'),

  nginxPanel: $('nginxPanel'),
  nginxMeta: $('nginxMeta'),
  nginxBody: $('nginxBody'),
  nginxRefreshBtn: $('nginxRefreshBtn'),
  nginxToggleBtn: $('nginxToggleBtn'),
  nginxToggleIcon: $('nginxToggleIcon'),

  chartsPanel: $('chartsPanel'),
  insightsGrid: $('insightsGrid'),
  watchlistPanel: $('watchlistPanel'),
  workloadsPanel: $('workloadsPanel'),
  credPanel: $('credPanel'),
  keyPanel: $('keyPanel'),
  opsGrid: $('opsGrid'),
  commandPanel: $('commandPanel'),
  transferPanel: $('transferPanel'),
  uploadBlock: $('uploadBlock'),
  downloadBlock: $('downloadBlock'),
  wlCmdLabel: $('wlCmdLabel'),
  wlOutputHead: $('wlOutputHead'),

  adminModal: $('adminModal'),
  adminTabs: $('adminTabs'),
  adminBody: $('adminBody'),
  adminFootNote: $('adminFootNote'),
  closeAdminModalBtn: $('closeAdminModalBtn'),
  closeAdminBtn: $('closeAdminBtn'),

  accountModal: $('accountModal'),
  accountSubtitle: $('accountSubtitle'),
  accountIdentity: $('accountIdentity'),
  accountNotifyToggle: $('accountNotifyToggle'),
  accountNotifyLabel: $('accountNotifyLabel'),
  accountNotifyPermission: $('accountNotifyPermission'),
  accountNotifyTestBtn: $('accountNotifyTestBtn'),
  accountNotifyHint: $('accountNotifyHint'),
  accountNotifyStatus: $('accountNotifyStatus'),
  accountKeysForm: $('accountKeysForm'),
  accountKeysList: $('accountKeysList'),
  accountKeysSummary: $('accountKeysSummary'),
  accountAddKeyBtn: $('accountAddKeyBtn'),
  accountKeysStatus: $('accountKeysStatus'),
  accountKeysBtn: $('accountKeysBtn'),
  accountSshConfig: $('accountSshConfig'),
  accountConfigMeta: $('accountConfigMeta'),
  accountConfigCopyBtn: $('accountConfigCopyBtn'),
  accountConfigDownloadBtn: $('accountConfigDownloadBtn'),
  accountConfigStatus: $('accountConfigStatus'),
  accountPasswordForm: $('accountPasswordForm'),
  accountCurrent: $('accountCurrent'),
  accountNew: $('accountNew'),
  accountConfirm: $('accountConfirm'),
  accountPasswordStatus: $('accountPasswordStatus'),
  accountPasswordBtn: $('accountPasswordBtn'),
  closeAccountModalBtn: $('closeAccountModalBtn'),
  closeAccountBtn: $('closeAccountBtn'),
};

// ---------- utilities ----------
function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function shq(value) {
  return "'" + String(value ?? '').replace(/'/g, "'\\''") + "'";
}

function formatBytes(n) {
  if (!Number.isFinite(n)) return '';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

let toastTimer = null;
function toast(message, isError = false) {
  els.toast.textContent = message;
  els.toast.classList.toggle('err', isError);
  els.toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.remove('show'), 3200);
}

async function api(url, options = {}) {
  const res = await fetch(url, options);
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error(text.slice(0, 300) || `HTTP ${res.status}`);
  }
  if (!res.ok || data.ok === false) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    if (res.status === 401 && !String(url).startsWith('/api/auth/')) onSessionExpired();
    throw err;
  }
  return data;
}

// ---------- permissions ----------
function can(perm) {
  const perms = state.auth.permissions || [];
  return perms.includes('*') || perms.includes(perm);
}

function canAny(...perms) {
  return perms.some((p) => can(p));
}

function notifyBrowserKey(user) {
  return user && user.id ? `opsdeck.notify.${user.id}` : '';
}

function readBrowserNotifyOverride(user) {
  const key = notifyBrowserKey(user);
  if (!key) return null;
  try {
    const raw = localStorage.getItem(key);
    if (raw === '1') return true;
    if (raw === '0') return false;
  } catch {}
  return null;
}

function persistBrowserNotifyOverride(user, enabled) {
  const key = notifyBrowserKey(user);
  if (!key) return;
  try {
    localStorage.setItem(key, enabled ? '1' : '0');
  } catch {}
}

function browserNotifyPermission() {
  if (typeof window === 'undefined' || !('Notification' in window)) return 'unsupported';
  return Notification.permission || 'default';
}

function notifyPermissionLabel(permission) {
  if (permission === 'granted') return 'granted';
  if (permission === 'denied') return 'blocked';
  if (permission === 'unsupported') return 'not supported by this browser';
  return 'not requested yet';
}

function updateNotifyUI() {
  const enabled = !!state.notifyEnabled;
  [els.notifyToggle, els.accountNotifyToggle].forEach((el) => {
    if (el) el.checked = enabled;
  });
  if (els.accountNotifyLabel) els.accountNotifyLabel.textContent = enabled ? 'On' : 'Off';
  const permission = browserNotifyPermission();
  if (els.accountNotifyPermission) {
    els.accountNotifyPermission.textContent = `Browser permission: ${notifyPermissionLabel(permission)}`;
    els.accountNotifyPermission.className = `tag${permission === 'granted' ? ' ok' : permission === 'denied' ? ' bad' : ''}`;
  }
  if (els.accountNotifyTestBtn) {
    els.accountNotifyTestBtn.disabled = !enabled || permission !== 'granted';
  }
  if (els.accountNotifyHint) {
    const canSeeAlerts = can('alerts.view');
    const supported = permission !== 'unsupported';
    if (!supported) {
      els.accountNotifyHint.textContent = 'This browser does not support desktop notifications.';
    } else if (!enabled) {
      els.accountNotifyHint.textContent = 'Turn this on to receive browser notifications in this browser.';
    } else if (!canSeeAlerts) {
      els.accountNotifyHint.textContent = 'Your role does not include alerts.view, so ask an administrator to enable alert access to receive alert notifications.';
    } else {
      els.accountNotifyHint.textContent = 'Alerts will appear as desktop notifications while OpsDeck is open in this browser.';
    }
  }
}

async function applyNotifyPreference(want) {
  const previous = state.notifyEnabled;
  if (want) {
    const permission = browserNotifyPermission();
    if (permission === 'unsupported') {
      toast('This browser does not support desktop notifications.', true);
      updateNotifyUI();
      return false;
    }
    if (permission !== 'granted') {
      try {
        const result = await Notification.requestPermission();
        if (result !== 'granted') {
          toast('Notification permission was not granted by this browser.', true);
          updateNotifyUI();
          return false;
        }
      } catch (err) {
        toast(`Could not enable notifications: ${err.message}`, true);
        updateNotifyUI();
        return false;
      }
    }
  }
  try {
    const res = await authPost('/api/auth/notifications', { enabled: want });
    const nextUser = res.user || state.auth.user;
    if (nextUser) persistBrowserNotifyOverride(nextUser, want);
    state.notifyEnabled = want;
    if (els.accountNotifyStatus) {
      els.accountNotifyStatus.textContent = want
        ? 'Desktop notifications are on for this browser.'
        : 'Desktop notifications are off for this browser.';
      els.accountNotifyStatus.className = 'status-line ok';
    }
    if (res.user) syncAuthUser(res.user);
    else updateNotifyUI();
    toast(want ? 'Desktop notifications enabled for this browser' : 'Desktop notifications disabled for this browser');
    return true;
  } catch (err) {
    state.notifyEnabled = previous;
    updateNotifyUI();
    if (els.accountNotifyStatus) {
      els.accountNotifyStatus.textContent = err.message;
      els.accountNotifyStatus.className = 'status-line err';
    }
    toast(`Could not save notification setting: ${err.message}`, true);
    return false;
  }
}

function syncAuthUser(user) {
  state.auth.user = user || null;
  state.auth.authenticated = !!user;
  state.auth.permissions = (user && Array.isArray(user.permissions)) ? user.permissions : [];
  state.auth.allServers = !!(user && user.all_servers);
  state.auth.allowedServers = (user && Array.isArray(user.allowed_servers)) ? user.allowed_servers : [];
  const badge = els.userBadge;
  if (badge) {
    badge.innerHTML = user
      ? `<b>${esc(user.name || user.email)}</b><span>· ${esc((user.role && user.role.name) || 'No role')}</span>`
      : '';
    badge.title = user ? `${user.email} · ${(user.permissions || []).join(', ')}` : '';
  }
  // Desktop notifications: account preference is the default, with a
  // per-browser override so each user can control this browser independently.
  const browserOverride = readBrowserNotifyOverride(user);
  state.notifyEnabled = user
    ? (browserOverride !== null ? browserOverride : !!user.desktop_notifications)
    : false;
  updateNotifyUI();
  if (els.adminBtn) {
    els.adminBtn.classList.toggle('hidden', !canAny('users.manage', 'roles.manage', 'settings.manage', 'audit.view'));
  }
  applyPermissionsUI();
}

function applyPermissionsUI() {
  const setHidden = (el, hidden) => el && el.classList.toggle('hidden', !!hidden);
  const authUser = state.auth.authenticated;
  setHidden(els.addServerBtn, !can('servers.manage'));
  setHidden(els.editServerBtn, !can('servers.manage'));
  setHidden(els.refreshBtn, !can('status.view'));
  setHidden(els.checkOneBtn, !can('status.view'));
  const autoLabel = els.autoRefresh && els.autoRefresh.closest('.switch');
  if (autoLabel) autoLabel.classList.toggle('hidden', !can('status.view'));
  setHidden(els.chartsPanel, !can('status.view'));
  setHidden(els.insightsGrid, !can('insights.view'));
  setHidden(els.watchlistPanel, !can('alerts.view'));
  setHidden(els.workloadsPanel, !can('workloads.view'));
  setHidden(els.credPanel, !can('credentials.manage'));
  setHidden(els.keyPanel, !can('ssh.authorize'));
  setHidden(els.commandPanel, !can('command.run'));
  setHidden(els.uploadBlock, !can('upload.files'));
  setHidden(els.downloadBlock, !can('download.files'));
  setHidden(els.transferPanel, !can('upload.files') && !can('download.files'));
  setHidden(els.opsGrid, !can('command.run') && !can('upload.files') && !can('download.files'));
  setHidden(els.alertsBtn, !can('alerts.view'));
  setHidden(els.alertSettingsBtn, !can('alerts.manage'));
  if (!can('alerts.view')) setHidden(els.alertsPanel, true);
  if (!can('domains.view')) setHidden(els.nginxPanel, true);
  if (!authUser) {
    if (els.detail) els.detail.classList.add('hidden');
  }
}

function serverById(id) {
  return state.servers.find((s) => String(s.id) === String(id));
}

function statusFor(id) {
  return state.statuses[id] || null;
}

function classifyError(error) {
  const text = String(error || '');
  if (/permission denied|publickey|password|askpass|authentication|host key verification/i.test(text)) {
    return 'auth failed';
  }
  if (/timed out|timeout|refused|unreachable|no route|reset by peer|banner exchange/i.test(text)) {
    return 'unreachable';
  }
  return 'offline';
}

function proxyKeysFor(s) {
  const keys = [];
  const seen = new Set();
  let pj = s.proxy_jump;
  while (pj && !seen.has(String(pj))) {
    seen.add(String(pj));
    keys.push(String(pj));
    const jump = serverById(pj);
    pj = jump ? jump.proxy_jump : null;
  }
  return keys;
}

function credTargetsFor(s) {
  const targets = [{
    key: String(s.id),
    kind: 'Target',
    detail: `${s.user || 'root'}@${s.host}:${s.port || 22} (${s.id})`,
  }];
  for (const key of proxyKeysFor(s)) {
    const jump = serverById(key);
    targets.push({
      key,
      kind: 'Jump',
      detail: jump
        ? `${jump.label || jump.id} — ${jump.user || 'root'}@${jump.host}:${jump.port || 22}`
        : key,
    });
  }
  targets.push({
    key: `sudo:${s.id}`,
    kind: 'Sudo',
    detail: `sudo password on ${s.id} (optional; defaults to the target SSH password)`,
  });
  return targets;
}

function renderCredPanel() {
  if (!state.selected || !can('credentials.manage')) return;
  const s = serverById(state.selected);
  if (!s) return;
  const targets = credTargetsFor(s);
  els.credFields.innerHTML = targets
    .map((t) => {
      const isSet = state.credKeys.has(t.key);
      return `
        <div class="cred-row" data-key="${esc(t.key)}">
          <div class="cred-label"><strong>${esc(t.kind)}</strong> · ${esc(t.detail)}</div>
          <span class="cred-state${isSet ? ' set' : ''}">${isSet ? 'saved in session' : 'not set'}</span>
          <input class="input cred-input" type="password" autocomplete="new-password"
                 placeholder="${isSet ? 'Enter new password to replace…' : 'Enter SSH password…'}">
          <button class="btn btn-sm cred-save" type="button">Save</button>
          <button class="btn btn-sm btn-ghost cred-clear" type="button" ${isSet ? '' : 'disabled'}>Clear</button>
        </div>`;
    })
    .join('');

  els.credFields.querySelectorAll('.cred-row').forEach((row) => {
    const key = row.dataset.key;
    const input = row.querySelector('.cred-input');
    const saveBtn = row.querySelector('.cred-save');
    const clearBtn = row.querySelector('.cred-clear');

    const save = async () => {
      const password = input.value;
      if (!password) return toast('Enter a password first.', true);
      saveBtn.disabled = true;
      try {
        await api('/api/credentials', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ key, password }),
        });
        state.credKeys.add(key);
        input.value = '';
        renderCredPanel();
        toast(`Password saved for ${key} (this session only)`);
        refreshStatus(true, state.selected);
      } catch (err) {
        toast(`Could not save password: ${err.message}`, true);
        saveBtn.disabled = false;
      }
    };

    saveBtn.addEventListener('click', save);
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        save();
      }
    });
    clearBtn.addEventListener('click', async () => {
      if (!state.credKeys.has(key)) return;
      try {
        await api(`/api/credentials?key=${encodeURIComponent(key)}`, { method: 'DELETE' });
        state.credKeys.delete(key);
        renderCredPanel();
        toast(`Cleared password for ${key}`);
        refreshStatus(true, state.selected);
      } catch (err) {
        toast(`Could not clear password: ${err.message}`, true);
      }
    });
  });
}

// ---------- SSH key authorization ----------
function renderKeyPanel() {
  if (!state.selected || !can('ssh.authorize')) return;
  const keys = state.localKeys || [];
  const prev = els.keySelect.value;
  let options = keys
    .map((k, i) => {
      const desc = [k.comment, k.type].filter(Boolean).join(' · ');
      return `<option value="${i}">${esc(k.name)}${desc ? ` — ${esc(desc)}` : ''}</option>`;
    })
    .join('');
  options += `<option value="__custom__">${keys.length ? 'Custom public key…' : 'No local public keys found — paste one…'}</option>`;
  els.keySelect.innerHTML = options;
  if (keys.length && prev && [...els.keySelect.options].some((o) => o.value === prev)) {
    els.keySelect.value = prev;
  } else if (!keys.length) {
    els.keySelect.value = '__custom__';
  }
  updateKeyPreview();
}

function selectedPublicKey() {
  if (els.keySelect.value === '__custom__' || els.keySelect.value === '') {
    return els.customKey.value.trim();
  }
  const key = state.localKeys[Number(els.keySelect.value)];
  return key ? key.public_key : '';
}

function updateKeyPreview() {
  const isCustom = els.keySelect.value === '__custom__' || els.keySelect.value === '';
  els.customKey.classList.toggle('hidden', !isCustom);
  const pub = selectedPublicKey();
  if (pub) {
    els.keyPreview.textContent = pub;
  } else if (isCustom) {
    els.keyPreview.textContent = '';
  } else {
    els.keyPreview.textContent = '';
  }
}

async function authorizeKey() {
  if (!state.selected) return toast('Select a server first.', true);
  const publicKey = selectedPublicKey();
  if (!publicKey) return toast('Choose a local key or paste a public key.', true);
  els.authorizeKeyBtn.disabled = true;
  setStatus(els.keyStatus, 'Authorizing key on server…');
  try {
    const res = await api('/api/authorize-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: state.selected, public_key: publicKey }),
    });
    const msg =
      res.status === 'already_authorized'
        ? 'Key was already authorized on this server.'
        : 'Key authorized — future logins can use this key.';
    setStatus(els.keyStatus, msg, 'ok');
    toast(msg);
  } catch (err) {
    setStatus(els.keyStatus, `Authorization failed: ${err.message}`, 'err');
    toast(`Authorization failed: ${err.message}`, true);
  } finally {
    els.authorizeKeyBtn.disabled = false;
  }
}

// ---------- add / edit server dialog ----------
function openServerModal(server = null) {
  if (!can('servers.manage')) return toast('Permission denied: servers.manage required.', true);
  state.editingId = server ? String(server.id) : null;
  els.addServerForm.reset();
  els.addServerError.textContent = '';
  els.addPort.value = '22';
  els.addUser.value = 'root';
  els.addGroup.value = '';

  const groups = [...new Set(state.servers.map((s) => s.group).filter(Boolean))];
  els.groupOptions.innerHTML = groups.map((g) => `<option value="${esc(g)}"></option>`).join('');
  const proxyChoices = state.servers.map((s) => String(s.id));
  els.proxyOptions.innerHTML = proxyChoices.map((p) => `<option value="${esc(p)}"></option>`).join('');
  const identityChoices = (state.localKeys || []).map((k) => `~/.ssh/${k.name.replace(/\.pub$/, '')}`);
  if (identityChoices.length) {
    els.identityOptions.innerHTML = identityChoices
      .map((p) => `<option value="${esc(p)}"></option>`)
      .join('');
  } else {
    els.identityOptions.innerHTML = '';
  }

  if (server) {
    els.addModalTitle.textContent = `Edit server: ${server.label || server.id}`;
    els.addModalSubtitle.textContent =
      'Changes are written to inventory/servers.yaml and inventory/ssh_config is regenerated. Leave an optional field empty to remove it.';
    els.createServerBtn.textContent = 'Save changes';
    els.addId.value = server.id || '';
    els.addLabel.value = server.label || '';
    els.addGroup.value = server.group || '';
    els.addHost.value = server.host || '';
    els.addPort.value = server.port || 22;
    els.addUser.value = server.user || 'root';
    els.addProxy.value = server.proxy_jump || '';
    els.addIdentity.value = server.identity || '';
    els.addCert.value = server.certificate || '';
    els.addNote.value = server.note || '';
  } else {
    els.addModalTitle.textContent = 'Add server';
    els.addModalSubtitle.textContent =
      'Saved to inventory/servers.yaml and the SSH config is regenerated automatically.';
    els.createServerBtn.textContent = 'Add server';
  }

  els.addModal.classList.remove('hidden');
  setTimeout(() => els.addId.focus(), 0);
}

function closeAddModal() {
  els.addModal.classList.add('hidden');
  state.editingId = null;
}

async function refreshCredKeys() {
  if (!can('credentials.manage')) return;
  try {
    const creds = await api('/api/credentials');
    state.credKeys = new Set(creds.keys || []);
  } catch {}
}

async function submitAddServer(e) {
  e.preventDefault();
  if (!can('servers.manage')) return toast('Permission denied: servers.manage required.', true);
  const editingId = state.editingId;
  const payload = {
    id: els.addId.value.trim(),
    label: els.addLabel.value.trim(),
    group: els.addGroup.value.trim(),
    host: els.addHost.value.trim(),
    port: Number(els.addPort.value || 22),
    user: els.addUser.value.trim() || 'root',
    proxy_jump: els.addProxy.value.trim(),
    identity: els.addIdentity.value.trim(),
    certificate: els.addCert.value.trim(),
    note: els.addNote.value.trim(),
  };
  if (editingId) payload.original_id = editingId;
  els.addServerError.textContent = '';
  if (!payload.id) {
    els.addServerError.textContent = 'ID is required.';
    return;
  }
  if (!payload.host) {
    els.addServerError.textContent = 'Host is required.';
    return;
  }
  els.createServerBtn.disabled = true;
  try {
    if (editingId) {
      const res = await api('/api/servers/update', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const updated = res.server;
      const idx = state.servers.findIndex((s) => String(s.id) === editingId);
      if (idx >= 0) state.servers[idx] = updated;
      else state.servers.push(updated);

      if (editingId !== updated.id) {
        for (const s of state.servers) {
          if (String(s.id) !== String(updated.id) && s.proxy_jump === editingId) {
            s.proxy_jump = updated.id;
          }
        }
        delete state.statuses[editingId];
      }
      delete state.statuses[updated.id];
      if (editingId !== updated.id) {
        if (state.chartHistory[editingId]) {
          state.chartHistory[updated.id] = state.chartHistory[editingId];
          delete state.chartHistory[editingId];
          persistChartHistory();
        }
        if (state.workloadServer === editingId) state.workloadServer = null;
        if (state.insightsServer === editingId) state.insightsServer = null;
        delete state.domains[editingId];
      }
      await refreshCredKeys();
      closeAddModal();
      state.selected = String(updated.id);
      state.workloadServer = null;
      state.insightsServer = null;
      try {
        history.replaceState(null, '', `#${encodeURIComponent(updated.id)}`);
      } catch {}
      updateSelectionUI();
      renderAll();
      refreshStatus(true, updated.id);
      const refs = res.updated_references || [];
      toast(
        refs.length
          ? `Saved ${updated.id} (also updated jump reference in: ${refs.join(', ')})`
          : `Saved changes to ${updated.id}`
      );
    } else {
      const res = await api('/api/servers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      state.servers.push(res.server);
      closeAddModal();
      renderAll();
      selectServer(res.server.id);
      refreshStatus(false, res.server.id);
      toast(`Added server ${res.server.id}`);
    }
  } catch (err) {
    els.addServerError.textContent = err.message;
    toast(`Could not save server: ${err.message}`, true);
  } finally {
    els.createServerBtn.disabled = false;
  }
}

// ---------- rendering ----------
function renderSummary() {
  const total = state.servers.length;
  let online = 0;
  let offline = 0;
  for (const s of state.servers) {
    const st = statusFor(s.id);
    if (!st) continue;
    if (st.ok) online += 1;
    else offline += 1;
  }
  const unknown = total - online - offline;
  const updated = state.lastUpdated
    ? ` · updated ${new Date(state.lastUpdated * 1000).toLocaleTimeString()}`
    : '';
  els.summary.innerHTML = `
    <span class="dot online"></span><span>${online} online</span>
    <span class="dot offline" style="margin-left:8px"></span><span>${offline} offline</span>
    ${unknown ? `<span class="dot unknown" style="margin-left:8px"></span><span>${unknown} pending</span>` : ''}
    <span style="margin-left:auto">${total} total</span>
  `;
  els.summary.title = updated ? `Last check:${updated.replace(' · ', ' ')}` : 'Not checked yet';
}

function isServerOffline(s) {
  const st = statusFor(s.id);
  return !!st && !st.ok;
}

function renderOfflineToggle() {
  const btn = els.hideOfflineBtn;
  if (!btn) return;
  const hidden = state.servers.filter(
    (s) => isServerOffline(s) && String(s.id) !== String(state.selected)
  ).length;
  btn.textContent = `${state.hideOffline ? 'Show offline' : 'Hide offline'}${hidden ? ` (${hidden})` : ''}`;
  btn.classList.toggle('active', state.hideOffline);
  btn.setAttribute('aria-pressed', state.hideOffline ? 'true' : 'false');
  btn.title = state.hideOffline
    ? 'Offline servers are hidden from the list and overview'
    : 'Hide servers that failed their last check';
}

function serverGroup(s) {
  return String((s && s.group) || '').trim() || 'Servers';
}

function allServerGroups() {
  const counts = new Map();
  for (const s of state.servers) {
    const g = serverGroup(s);
    counts.set(g, (counts.get(g) || 0) + 1);
  }
  return [...counts.entries()]
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

function saveGroupFilters() {
  try {
    localStorage.setItem('opsdeck.hiddenGroups', JSON.stringify([...state.hiddenGroups]));
    localStorage.setItem('opsdeck.onlyGroup', state.onlyGroup || '');
  } catch {}
}

function hasGroupFilter() {
  return !!state.onlyGroup || state.hiddenGroups.size > 0;
}

function refreshAfterGroupChange() {
  renderServerList();
  renderOverview();
}

function setGroupHidden(group, hidden) {
  if (!group) return;
  if (hidden) {
    state.hiddenGroups.add(group);
    if (state.onlyGroup === group) state.onlyGroup = '';
  } else {
    state.hiddenGroups.delete(group);
  }
  saveGroupFilters();
  refreshAfterGroupChange();
}

function setOnlyGroup(group) {
  if (group) {
    state.hiddenGroups.delete(group);
    state.onlyGroup = group;
  } else {
    state.onlyGroup = '';
  }
  saveGroupFilters();
  refreshAfterGroupChange();
}

function unhideAllGroups() {
  state.hiddenGroups.clear();
  saveGroupFilters();
  refreshAfterGroupChange();
}

function renderGroupControls() {
  const groups = allServerGroups();
  const names = new Set(groups.map((g) => g.name));
  if (state.servers.length && state.onlyGroup && !names.has(state.onlyGroup)) {
    state.onlyGroup = '';
    saveGroupFilters();
  }
  if (els.groupScopeSelect) {
    const selected = names.has(state.onlyGroup) ? state.onlyGroup : '';
    els.groupScopeSelect.innerHTML =
      '<option value="">Show all groups</option>' +
      groups.map((g) => `<option value="${esc(g.name)}">Only: ${esc(g.name)} (${g.count})</option>`).join('');
    els.groupScopeSelect.value = selected;
    els.groupScopeSelect.disabled = groups.length === 0;
    els.groupScopeSelect.title = state.onlyGroup
      ? `Showing only ${state.onlyGroup}. Choose "Show all groups" to see every group.`
      : 'Show all groups or only one group';
  }
  if (els.hiddenGroupsBar) {
    const hidden = [...state.hiddenGroups]
      .filter((name) => names.has(name))
      .sort((a, b) => a.localeCompare(b));
    if (!hidden.length) {
      els.hiddenGroupsBar.innerHTML = '';
      els.hiddenGroupsBar.classList.add('hidden');
    } else {
      els.hiddenGroupsBar.classList.remove('hidden');
      els.hiddenGroupsBar.innerHTML =
        '<span class="muted tiny">Hidden:</span>' +
        hidden.map((name) => `<button class="hidden-group-chip" type="button" data-group-unhide="${esc(name)}" title="Show the ${esc(name)} group again">${esc(name)} ✕</button>`).join('');
    }
  }
}

function groupFilterEmptyMessage() {
  if (state.onlyGroup) return `No servers shown for group “${state.onlyGroup}”.`;
  if (state.hiddenGroups.size) return 'All matching groups are hidden.';
  return '';
}

function filteredServers() {
  let servers = state.servers;
  if (state.hideOffline) {
    servers = servers.filter(
      (s) => !isServerOffline(s) || String(s.id) === String(state.selected)
    );
  }
  if (state.onlyGroup || state.hiddenGroups.size) {
    servers = servers.filter((s) => {
      const g = serverGroup(s);
      if (state.hiddenGroups.has(g)) return false;
      if (state.onlyGroup && g !== state.onlyGroup) return false;
      return true;
    });
  }
  const q = state.filter.trim().toLowerCase();
  if (!q) return servers;
  return servers.filter((s) =>
    [s.id, s.label, s.host, s.user, s.group, s.proxy_jump, ...domainsForServer(s.id).map((d) => d.domain)]
      .filter(Boolean)
      .some((v) => String(v).toLowerCase().includes(q))
  );
}

function renderServerList() {
  const list = els.serverList;
  const scrollTop = list.scrollTop;
  renderOfflineToggle();
  renderGroupControls();
  const servers = filteredServers();
  if (!servers.length) {
    const msg = state.filter.trim()
      ? `No servers match “${esc(state.filter)}”.`
      : groupFilterEmptyMessage() ||
        (state.hideOffline
          ? 'All matching servers are offline and hidden.'
          : 'No servers in the inventory.');
    list.innerHTML = `<div class="muted tiny" style="padding:16px 10px">${msg}</div>`;
    return;
  }

  const groups = new Map();
  for (const s of servers) {
    const g = serverGroup(s);
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(s);
  }

  let html = '';
  for (const [group, items] of groups) {
    html += `<div class="group-title">
      <span>${esc(group)} · ${items.length}</span>
      <button class="group-hide-btn" type="button" data-sidebar-group-hide="${esc(group)}" title="Hide the whole ${esc(group)} group">hide</button>
    </div>`;
    for (const s of items) {
      const st = statusFor(s.id);
      const cls = st ? (st.ok ? 'online' : 'offline') : 'unknown';
      const active = String(state.selected) === String(s.id) ? ' active' : '';
      const hostLine = `${s.user || 'root'}@${s.host}:${s.port || 22}`;
      const domainTags = serverDomainTagsHtml(s.id, 'server-domain-tags');
      html += `
        <div class="server-item${active}" data-id="${esc(s.id)}" role="button" tabindex="0" title="${esc(hostLine)}">
          <span class="dot ${cls}"></span>
          <span class="server-text">
            <span class="server-name">${esc(s.label || s.id)}</span>
            <div class="server-host">${esc(hostLine)}</div>
            ${domainTags}
          </span>
        </div>`;
    }
  }
  list.innerHTML = html;
  list.scrollTop = scrollTop;

  list.querySelectorAll('[data-sidebar-group-hide]').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      setGroupHidden(btn.dataset.sidebarGroupHide, true);
    });
  });
  list.querySelectorAll('.server-item').forEach((item) => {
    const activate = () => selectServer(item.dataset.id);
    item.addEventListener('click', (e) => {
      if (e.target.closest('.domain-tag')) return;
      activate();
    });
    item.addEventListener('keydown', (e) => {
      if (e.target.closest('.domain-tag')) return;
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        activate();
      }
    });
  });
  bindDomainTagClicks(list);
}

function renderOverviewToolbar() {
  if (!els.overviewToolbar) return;
  const groups = allServerGroups();
  if (!groups.length) {
    els.overviewToolbar.innerHTML = '';
    els.overviewToolbar.classList.add('hidden');
    return;
  }
  els.overviewToolbar.classList.toggle('hidden', !!state.selected);
  const visible = filteredServers().length;
  const hiddenCount = groups.filter((g) => state.hiddenGroups.has(g.name)).length;
  const pills = groups
    .map((g) => {
      const hidden = state.hiddenGroups.has(g.name);
      const only = state.onlyGroup === g.name;
      return `<span class="group-pill${hidden ? ' is-hidden' : ''}${only ? ' is-only' : ''}">
        <button class="group-pill-main" type="button" data-overview-toggle="${esc(g.name)}" title="${hidden ? `Show the ${esc(g.name)} group` : `Hide the whole ${esc(g.name)} group`}">${esc(g.name)} <span class="group-count">${g.count}</span></button>
        <button class="group-pill-only" type="button" data-overview-only="${esc(g.name)}" aria-pressed="${only ? 'true' : 'false'}" title="${only ? `Stop showing only ${esc(g.name)}` : `Show only the ${esc(g.name)} group`}">only</button>
      </span>`;
    })
    .join('');
  els.overviewToolbar.innerHTML = `
    <span class="group-bar-label">Groups</span>
    <button class="btn btn-sm btn-ghost${state.onlyGroup ? '' : ' active'}" type="button" data-overview-only="" title="Show every visible group">All groups</button>
    ${pills}
    <span class="group-bar-spacer"></span>
    ${hiddenCount ? `<button class="btn btn-sm btn-ghost" type="button" data-overview-unhide-all title="Show every hidden group again">Unhide all (${hiddenCount})</button>` : ''}
    <span class="muted tiny">Showing ${visible} of ${state.servers.length}</span>`;
  els.overviewToolbar.querySelectorAll('[data-overview-toggle]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const group = btn.dataset.overviewToggle;
      setGroupHidden(group, !state.hiddenGroups.has(group));
    });
  });
  els.overviewToolbar.querySelectorAll('[data-overview-only]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const group = btn.dataset.overviewOnly || '';
      setOnlyGroup(group && state.onlyGroup !== group ? group : '');
    });
  });
  const unhideAll = els.overviewToolbar.querySelector('[data-overview-unhide-all]');
  if (unhideAll) unhideAll.addEventListener('click', unhideAllGroups);
}

function overviewStatusRank(server) {
  const st = statusFor(server.id);
  if (st && st.ok) return 0;
  if (!st) return 1;
  return 2;
}

function renderOverview() {
  if (!els.overview) return;
  renderOverviewToolbar();
  if (!state.servers.length) {
    els.overview.innerHTML = '';
    return;
  }
  const servers = [...filteredServers()].sort((a, b) => overviewStatusRank(a) - overviewStatusRank(b));
  if (!servers.length) {
    const msg = state.filter.trim()
      ? 'No servers match your filter.'
      : groupFilterEmptyMessage() ||
        (state.hideOffline
          ? 'All matching servers are offline and hidden.'
          : 'No servers in the inventory.');
    els.overview.innerHTML = `<div class="empty-state">${esc(msg)}</div>`;
    return;
  }
  let html = '';
  for (const s of servers) {
    const st = statusFor(s.id);
    const cls = st ? (st.ok ? 'online' : 'offline') : 'unknown';
    let tags = '';
    if (!st) {
      tags = '<span class="tag">checking…</span>';
    } else if (st.ok) {
      tags = `
        <span class="tag ok">${esc(st.latency_ms ?? '?')} ms</span>
        ${st.memory ? `<span class="tag">RAM ${esc(st.memory)}</span>` : ''}
        ${st.disk ? `<span class="tag">${esc(st.disk)}</span>` : ''}`;
    } else {
      tags = `<span class="tag bad">${esc(classifyError(st.error))}</span>`;
    }
    const srvAlerts = alertsForServer(s.id);
    if (srvAlerts.length) {
      tags += `<span class="tag bad" title="${esc(srvAlerts.map((a) => a.title).join(', '))}">${srvAlerts.length} alert${srvAlerts.length === 1 ? '' : 's'}</span>`;
    }
    const domainTags = serverDomainTagsHtml(s.id, 'ov-domains', 4);
    html += `
      <div class="ov-card" data-id="${esc(s.id)}" role="button" tabindex="0">
        <div class="ov-top">
          <span class="dot ${cls}"></span>
          <span class="ov-name">${esc(s.label || s.id)}</span>
          <span class="tag">${esc(serverGroup(s))}</span>
        </div>
        <div class="ov-host">${esc(`${s.user || 'root'}@${s.host}:${s.port || 22}`)}${s.proxy_jump ? ` → ${esc(s.proxy_jump)}` : ''}</div>
        ${domainTags}
        <div class="ov-meta">${tags}</div>
      </div>`;
  }
  els.overview.innerHTML = html;
  els.overview.querySelectorAll('.ov-card').forEach((card) => {
    const activate = () => selectServer(card.dataset.id);
    card.addEventListener('click', (e) => {
      if (e.target.closest('.domain-tag')) return;
      activate();
    });
    card.addEventListener('keydown', (e) => {
      if (e.target.closest('.domain-tag')) return;
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        activate();
      }
    });
  });
  bindDomainTagClicks(els.overview);
}

function metric(label, value, mono = false) {
  return `
    <div class="metric">
      <div class="metric-label">${esc(label)}</div>
      <div class="metric-value${mono ? ' mono' : ''}" title="${esc(value)}">${esc(value)}</div>
    </div>`;
}

function renderDetailStatus() {
  if (!state.selected) return;
  const s = serverById(state.selected);
  if (!s) return;
  const st = statusFor(s.id);

  els.dStatusPill.className = `pill ${st ? (st.ok ? 'online' : 'offline') : ''}`;
  els.dStatusPill.textContent = st ? (st.ok ? 'online' : 'offline') : 'unknown';

  if (!st) {
    els.metrics.innerHTML = metric('Status', 'Checking…');
    renderCharts();
    return;
  }
  recordChartSample(s.id, st);
  if (!st.ok) {
    els.metrics.innerHTML =
      metric('Status', classifyError(st.error)) +
      metric('Last attempt', `${st.latency_ms ?? '?'} ms`) +
      `<div class="metric" style="grid-column:1/-1">
        <div class="metric-label">Error</div>
        <div class="metric-value mono" style="white-space:pre-wrap;overflow:visible">${esc(st.error || 'SSH connection failed')}</div>
      </div>` +
      `<div class="metric" style="grid-column:1/-1">
        <div class="metric-label">Automatic retry</div>
        <div class="metric-value">Paused after the first failure. Press <b>Check now</b> or <b>Refresh</b> to retry.</div>
      </div>`;
    renderCharts();
    return;
  }

  const loadPct = cpuLoadPercent(st);
  els.metrics.innerHTML =
    metric('Latency', `${st.latency_ms} ms`) +
    metric('Hostname', st.hostname || '—', true) +
    metric('Uptime', st.uptime || '—') +
    metric('Load (1/5/15m)', st.load || '—', true) +
    metric('CPU busy', loadPct != null ? `${loadPct}% of ${st.cpu_count || '?'} cores` : '—') +
    metric('Memory', st.memory || (st.mem_pct != null ? `${st.mem_pct}%` : '—')) +
    metric('Disk /', st.disk || (st.disk_pct != null ? `${st.disk_pct}%` : '—')) +
    metric('CPU cores', st.cpus || '—') +
    metric('Kernel', st.kernel || '—', true);
  renderCharts();
}

function renderPresets() {
  els.presets.innerHTML = PRESETS.map(
    (p, i) => `<button class="btn btn-sm" data-preset="${i}" type="button">${esc(p.name)}</button>`
  ).join('');
  els.presets.querySelectorAll('[data-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const preset = PRESETS[Number(btn.dataset.preset)];
      if (preset) runCommand(preset.cmd);
    });
  });
}

function updateSelectionUI() {
  if (!state.selected) {
    els.pageTitle.textContent = 'Overview';
    els.pageSubtitle.textContent = 'Select a server from the sidebar to monitor and manage it.';
    els.overview.classList.remove('hidden');
    if (els.overviewToolbar) els.overviewToolbar.classList.toggle('hidden', !allServerGroups().length);
    els.detail.classList.add('hidden');
    renderNginxPanel();
    return;
  }
  const s = serverById(state.selected);
  if (!s) return;
  els.pageTitle.textContent = s.label || s.id;
  els.pageSubtitle.textContent = `${s.group || 'Server'} · ${s.user || 'root'}@${s.host}:${s.port || 22}`;
  els.dLabel.textContent = s.label || s.id;

  const proxy = s.proxy_jump ? `  ·  via ${s.proxy_jump}` : '';
  els.dConnect.textContent = `inventory id: ${s.id}  ·  ${s.user || 'root'}@${s.host}:${s.port || 22}${proxy}`;
  if (s.note) {
    els.dNote.textContent = s.note;
    els.dNote.classList.remove('hidden');
  } else {
    els.dNote.classList.add('hidden');
  }
  renderDetailDomains();
  applyPermissionsUI();
  renderNginxPanel();

  els.overview.classList.add('hidden');
  if (els.overviewToolbar) els.overviewToolbar.classList.add('hidden');
  els.detail.classList.remove('hidden');
  renderCredPanel();
  renderKeyPanel();
  renderDetailStatus();
  if (can('insights.view')) renderInsights();
  if (can('alerts.view')) renderWatchlist();
  if (can('workloads.view')) renderWorkloads();
  loadServerExtras(String(s.id));
}

function renderAll() {
  renderSummary();
  renderServerList();
  renderOverview();
  if (state.selected) renderDetailStatus();
  renderNginxPanel();
}

// ---------- navigation ----------
function selectServer(id) {
  if (!serverById(id)) return;
  const sid = String(id);
  if (state.selected !== sid) {
    // Reset per-server workload/insight panels when switching servers.
    state.workloadServer = null;
    state.workloads = { services: [], docker: [], scanned: [], skipped: [], errors: {}, scanned_at: null };
    state.selectedWorkloadKey = '';
    state.workloadFilter = '';
    els.workloadSearch.value = '';
    els.wlCmdInput.value = '';
    els.wlCmdMeta.textContent = '';
    writeWlOutput('No command run yet.');
    state.insights = emptyInsights();
    state.insightsServer = null;
  }
  state.selected = sid;
  state.historyIndex = -1;
  try {
    history.replaceState(null, '', `#${encodeURIComponent(id)}`);
  } catch {}
  updateSelectionUI();
  renderServerList();
  if (!statusFor(id)) refreshStatus(false, id);
}

function showOverview() {
  state.selected = null;
  try {
    history.replaceState(null, '', window.location.pathname);
  } catch {}
  updateSelectionUI();
  renderServerList();
  renderOverview();
}

// ---------- status refresh ----------
let refreshInFlight = new Promise((resolve) => resolve());

async function refreshStatus(force = false, singleId = null) {
  if (!can('status.view')) return;
  if (state.refreshing && !force) return refreshInFlight;
  state.refreshing = true;
  refreshInFlight = (async () => {
    try {
      if (singleId) {
        const q = `/api/status?id=${encodeURIComponent(singleId)}${force ? '&force=1' : ''}`;
        const data = await api(q);
        Object.assign(state.statuses, data.statuses);
      } else {
        const data = await api(`/api/status${force ? '?force=1' : ''}`);
        Object.assign(state.statuses, data.statuses);
        state.lastUpdated = data.checked_at || Math.floor(Date.now() / 1000);
      }
      renderAll();
      if (can('domains.view')) refreshDomains();
      if (state.selected) {
        const st = statusFor(state.selected);
        if (st && st.ok) loadServerExtras(String(state.selected));
        else if (can('alerts.view')) refreshAlerts();
      } else if (can('alerts.view')) {
        refreshAlerts();
      }
    } catch (err) {
      toast(`Status refresh failed: ${err.message}`, true);
    } finally {
      state.refreshing = false;
    }
  })();
  return refreshInFlight;
}

function autoRefreshTick() {
  if (!els.autoRefresh.checked || !can('status.view')) return;
  if (state.selected) refreshStatus(false, state.selected);
  else refreshStatus(false);
}

// Role permissions are enforced live on the backend, so browser state must
// follow role edits too: re-read the session every 30s and when the tab gains
// focus, so users inherit permission changes without signing out.
let sessionSyncBusy = false;
function serverAccessFingerprint() {
  return JSON.stringify([
    !!state.auth.allServers,
    [...(state.auth.allowedServers || [])].map(String).sort(),
  ]);
}

async function reloadAccessibleInventory() {
  if (can('servers.view')) {
    try {
      const inv = await api('/api/inventory');
      state.servers = inv.servers || [];
    } catch (err) {
      if (err.status === 401) return;
      state.servers = [];
    }
  } else {
    state.servers = [];
  }
  if (state.selected && !serverById(state.selected)) {
    showOverview();
  } else if (state.selected) {
    updateSelectionUI();
  }
  renderSummary();
  renderServerList();
  renderOverview();
  applyPermissionsUI();
  if (can('credentials.manage') && state.servers.length) refreshCredKeys();
  if (can('alerts.view')) refreshAlerts();
}

async function refreshSessionPermissions() {
  if (sessionSyncBusy || !state.auth.authenticated) return;
  sessionSyncBusy = true;
  try {
    const accessBefore = serverAccessFingerprint();
    const data = await authFetch('/api/auth/status');
    if (!data.authenticated || !data.user) return;
    syncAuthFromStatus(data);
    applyPermissionsUI();
    if (serverAccessFingerprint() !== accessBefore) {
      await reloadAccessibleInventory();
    } else if (state.selected) {
      updateSelectionUI();
    }
  } catch {
    // Keep the current UI; the next API call will surface real auth errors.
  } finally {
    sessionSyncBusy = false;
  }
}

// ---------- remote command ----------
function loadHistory() {
  try {
    const saved = JSON.parse(localStorage.getItem('opsdeck_history') || '[]');
    if (Array.isArray(saved)) state.history = saved.filter((x) => typeof x === 'string').slice(0, 80);
  } catch {
    state.history = [];
  }
}

function rememberCommand(cmd) {
  state.history = [cmd, ...state.history.filter((x) => x !== cmd)].slice(0, 80);
  try {
    localStorage.setItem('opsdeck_history', JSON.stringify(state.history));
  } catch {}
}

function writeOutput(text, failed = false) {
  els.output.textContent = text;
  els.output.classList.toggle('has-error', !!failed);
}

async function runCommand(rawCmd) {
  if (!can('command.run')) return toast('Permission denied: command.run required.', true);
  const cmd = String(rawCmd || '').trim();
  if (!state.selected) return toast('Select a server first.', true);
  if (!cmd) return toast('Type a command first.', true);
  if (state.running) return toast('A command is already running on this server.', true);

  state.running = true;
  els.runBtn.disabled = true;
  els.cmdInput.value = cmd;
  els.cmdMeta.textContent = 'running…';
  writeOutput(`$ ${cmd}\n\n`);

  try {
    const res = await api('/api/exec', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: state.selected, command: cmd, timeout: 120 }),
    });

    let out = `$ ${cmd}\n`;
    if (res.stdout) out += res.stdout + (res.stdout.endsWith('\n') ? '' : '\n');
    if (res.stderr) {
      if (res.stdout) out += '\n';
      out += `[stderr]\n${res.stderr}${res.stderr.endsWith('\n') ? '' : '\n'}`;
    }
    if (!res.stdout && !res.stderr) out += res.ok ? '(no output)\n' : '';
    out += `\n[exit ${res.exit_code} · ${res.duration_ms} ms]`;

    writeOutput(out, !res.ok);
    els.cmdMeta.textContent = res.ok ? `ok · ${res.duration_ms} ms` : `exit ${res.exit_code} · ${res.duration_ms} ms`;
    if (res.ok) rememberCommand(cmd);
    if (!res.ok) toast(`Command exited with code ${res.exit_code}`, true);
  } catch (err) {
    writeOutput(`$ ${cmd}\n\n[local error] ${err.message}`, true);
    els.cmdMeta.textContent = 'failed';
    toast(err.message, true);
  } finally {
    state.running = false;
    els.runBtn.disabled = false;
  }
}

// ---------- file transfer ----------
function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('Could not read local file'));
    reader.onload = () => {
      const result = String(reader.result || '');
      const idx = result.indexOf(',');
      resolve(idx >= 0 ? result.slice(idx + 1) : result);
    };
    reader.readAsDataURL(file);
  });
}

function setStatus(el, text, kind = '') {
  el.textContent = text;
  el.className = `status-line${kind ? ' ' + kind : ''}`;
}

async function uploadFile() {
  if (!can('upload.files')) return toast('Permission denied: upload.files required.', true);
  if (!state.selected) return toast('Select a server first.', true);
  const file = els.uploadFile.files && els.uploadFile.files[0];
  const remotePath = els.uploadRemotePath.value.trim();
  if (!file) return toast('Choose a local file to upload.', true);
  if (!remotePath) return toast('Enter a remote destination path.', true);

  els.uploadBtn.disabled = true;
  setStatus(els.uploadStatus, `Uploading ${file.name} (${formatBytes(file.size)})…`);
  try {
    const b64 = await fileToBase64(file);
    const res = await api('/api/upload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: state.selected,
        remote_path: remotePath,
        filename: file.name,
        content_base64: b64,
      }),
    });
    setStatus(els.uploadStatus, `Uploaded ${formatBytes(res.bytes)} → ${res.target}`, 'ok');
    toast(`Uploaded ${file.name}`);
  } catch (err) {
    setStatus(els.uploadStatus, `Upload failed: ${err.message}`, 'err');
    toast(`Upload failed: ${err.message}`, true);
  } finally {
    els.uploadBtn.disabled = false;
  }
}

async function downloadFile() {
  if (!can('download.files')) return toast('Permission denied: download.files required.', true);
  if (!state.selected) return toast('Select a server first.', true);
  const remotePath = els.downloadRemotePath.value.trim();
  if (!remotePath) return toast('Enter a remote file path to download.', true);

  els.downloadBtn.disabled = true;
  setStatus(els.downloadStatus, `Downloading ${remotePath}…`);
  try {
    const q = `id=${encodeURIComponent(state.selected)}&path=${encodeURIComponent(remotePath)}`;
    const res = await fetch(`/api/download?${q}`);
    if (!res.ok) {
      const text = await res.text();
      let message = text.slice(0, 300);
      try {
        const data = JSON.parse(text);
        message = data.error || message;
      } catch {}
      throw new Error(message || `HTTP ${res.status}`);
    }
    const blob = await res.blob();
    const disposition = res.headers.get('Content-Disposition') || '';
    const match = /filename="([^"]+)"/.exec(disposition);
    const filename = match ? match[1] : remotePath.split('/').pop() || 'download';

    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objectUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 10000);

    setStatus(els.downloadStatus, `Downloaded ${filename} (${formatBytes(blob.size)})`, 'ok');
    toast(`Downloaded ${filename}`);
  } catch (err) {
    setStatus(els.downloadStatus, `Download failed: ${err.message}`, 'err');
    toast(`Download failed: ${err.message}`, true);
  } finally {
    els.downloadBtn.disabled = false;
  }
}

// ---------- status history charts ----------
function loadChartHistory() {
  try {
    const raw = JSON.parse(localStorage.getItem(CHART_HISTORY_KEY) || '{}');
    if (raw && typeof raw === 'object') {
      for (const [sid, samples] of Object.entries(raw)) {
        if (Array.isArray(samples)) {
          state.chartHistory[sid] = samples.slice(-CHART_MAX_SAMPLES);
        }
      }
    }
  } catch {
    state.chartHistory = {};
  }
}

function persistChartHistory() {
  try {
    const out = {};
    for (const [sid, samples] of Object.entries(state.chartHistory)) {
      out[sid] = (samples || []).slice(-CHART_MAX_SAMPLES);
    }
    localStorage.setItem(CHART_HISTORY_KEY, JSON.stringify(out));
  } catch {}
}

function numOrNull(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function cpuLoadPercent(st) {
  const load1 = numOrNull(st && st.load1);
  const cores = numOrNull(st && st.cpu_count);
  if (load1 == null || !cores) return null;
  return Math.round((load1 / cores) * 1000) / 10;
}

function recordChartSample(sid, st) {
  if (!st || st.checked_at == null) return;
  const list = state.chartHistory[sid] || (state.chartHistory[sid] = []);
  if (list.length && list[list.length - 1].t === st.checked_at) return;
  const sample = {
    t: st.checked_at,
    ok: Boolean(st.ok),
    cpu: st.ok ? cpuLoadPercent(st) : null,
    mem: st.ok && numOrNull(st.mem_pct) != null ? Math.round(st.mem_pct * 10) / 10 : null,
    disk: st.ok && numOrNull(st.disk_pct) != null ? Math.round(st.disk_pct * 10) / 10 : null,
    latency: numOrNull(st.latency_ms),
  };
  list.push(sample);
  if (list.length > CHART_MAX_SAMPLES) list.splice(0, list.length - CHART_MAX_SAMPLES);
  state.chartHistory[sid] = list;
  persistChartHistory();
}

function chartValueText(metric, value) {
  if (value == null) return '—';
  if (metric.key === 'latency') return `${Math.round(value)} ms`;
  if (metric.key === 'cpu') return `${value}%`;
  return `${value}${metric.unit || ''}`;
}

function chartTimeLabel(t) {
  const d = new Date(t * 1000);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  return el;
}

function chartMetricColor(metric) {
  if (typeof getComputedStyle === 'function' && document.documentElement) {
    try {
      const value = getComputedStyle(document.documentElement).getPropertyValue(`--chart-${metric.key}`).trim();
      if (value) return value;
    } catch {}
  }
  return metric.color;
}

function buildChartCard(metric, samples) {
  const card = document.createElement('div');
  card.className = 'chart-card';

  const pts = (samples || [])
    .map((s) => ({ t: s.t, v: numOrNull(s[metric.key]) }))
    .filter((p) => p.v != null);

  const head = document.createElement('div');
  head.className = 'chart-head';
  const title = document.createElement('span');
  title.className = 'chart-title';
  title.textContent = metric.label;
  const cur = document.createElement('span');
  cur.className = 'chart-current';
  cur.textContent = pts.length ? chartValueText(metric, pts[pts.length - 1].v) : '—';
  head.append(title, cur);
  card.append(head);

  const stats = document.createElement('div');
  stats.className = 'chart-stats';
  const vals = pts.map((p) => p.v);
  if (vals.length) {
    const min = Math.min(...vals);
    const max = Math.max(...vals);
    const avg = vals.reduce((a, b) => a + b, 0) / vals.length;
    stats.textContent = `min ${chartValueText(metric, Math.round(min * 10) / 10)} · avg ${chartValueText(metric, Math.round(avg * 10) / 10)} · max ${chartValueText(metric, Math.round(max * 10) / 10)} · ${vals.length} samples`;
    stats.title = stats.textContent;
  } else {
    stats.textContent = metric.sub;
  }
  card.append(stats);

  if (!pts.length) {
    const empty = document.createElement('div');
    empty.className = 'chart-empty';
    empty.textContent = 'Waiting for status samples…';
    card.append(empty);
    return card;
  }

  const W = 260;
  const H = 118;
  const padL = 38;
  const padR = 10;
  const padT = 10;
  const padB = 20;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  let yMax;
  if (metric.key === 'mem' || metric.key === 'disk') yMax = 100;
  else {
    const rawMax = Math.max(...vals);
    yMax = rawMax <= 0 ? 1 : rawMax * 1.2;
    if (metric.key === 'latency') yMax = Math.max(10, yMax);
    if (metric.key === 'cpu') yMax = Math.max(10, yMax);
  }
  const tMin = pts[0].t;
  const tMax = pts[pts.length - 1].t;
  const span = Math.max(1, tMax - tMin);
  const xFor = (t) => (pts.length === 1 ? padL + plotW / 2 : padL + ((t - tMin) / span) * plotW);
  const yFor = (v) => padT + plotH - (Math.max(0, Math.min(yMax, v)) / yMax) * plotH;

  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img' });
  svg.setAttribute('aria-label', `${metric.label} chart`);

  // horizontal grid + y labels
  for (let i = 0; i <= 3; i += 1) {
    const v = (yMax / 3) * i;
    const y = yFor(v);
    svg.append(svgEl('line', { x1: padL, x2: W - padR, y1: y, y2: y, class: 'chart-grid-line' }));
    const label = svgEl('text', { x: padL - 5, y: y + 3, 'text-anchor': 'end', class: 'chart-axis-label' });
    label.textContent = metric.key === 'cpu' || metric.key === 'mem' || metric.key === 'disk'
      ? `${Math.round(v)}%`
      : `${v >= 100 ? Math.round(v) : Math.round(v * 10) / 10}`;
    svg.append(label);
  }
  // x axis labels (first / last)
  const xLabels = [pts[0], pts[pts.length - 1]];
  if (pts.length > 2) xLabels.push(pts[Math.floor(pts.length / 2)]);
  const placed = new Set();
  for (const p of xLabels) {
    const key = p.t;
    if (placed.has(key)) continue;
    placed.add(key);
    const tx = svgEl('text', {
      x: xFor(p.t),
      y: H - 5,
      'text-anchor': p.t === tMin ? 'start' : p.t === tMax ? 'end' : 'middle',
      class: 'chart-axis-label',
    });
    tx.textContent = new Date(p.t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    svg.append(tx);
  }

  const coords = pts.map((p) => [xFor(p.t), yFor(p.v), p]);
  const lineD = coords
    .map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`)
    .join(' ');

  const seriesColor = chartMetricColor(metric);
  const gradId = `grad-${metric.key}-${Math.random().toString(36).slice(2, 8)}`;
  const defs = svgEl('defs');
  const grad = svgEl('linearGradient', { id: gradId, x1: 0, y1: 0, x2: 0, y2: 1 });
  grad.append(svgEl('stop', { offset: '0%', 'stop-color': seriesColor, 'stop-opacity': 0.42 }));
  grad.append(svgEl('stop', { offset: '100%', 'stop-color': seriesColor, 'stop-opacity': 0 }));
  defs.append(grad);
  svg.append(defs);

  if (coords.length > 1) {
    const areaD = `${lineD} L${coords[coords.length - 1][0].toFixed(1)},${(padT + plotH).toFixed(1)} L${coords[0][0].toFixed(1)},${(padT + plotH).toFixed(1)} Z`;
    svg.append(svgEl('path', { d: areaD, fill: `url(#${gradId})`, class: 'chart-area' }));
    svg.append(svgEl('path', { d: lineD, stroke: seriesColor, class: 'chart-line' }));
  }
  // dots when few samples
  if (coords.length <= 30) {
    for (const [x, y] of coords) {
      svg.append(svgEl('circle', { cx: x.toFixed(1), cy: y.toFixed(1), r: 2.2, fill: seriesColor, opacity: 0.85 }));
    }
  }
  const [lx, ly] = coords[coords.length - 1];
  svg.append(svgEl('circle', { cx: lx.toFixed(1), cy: ly.toFixed(1), r: 3.4, fill: seriesColor, class: 'chart-dot-last' }));

  const cross = svgEl('line', { x1: 0, x2: 0, y1: padT, y2: padT + plotH, class: 'chart-cross' });
  const hoverDot = svgEl('circle', { cx: 0, cy: 0, r: 4, fill: seriesColor, class: 'chart-hover-dot' });
  svg.append(cross, hoverDot);
  const overlay = svgEl('rect', { x: padL, y: padT, width: plotW, height: plotH, class: 'chart-overlay' });
  svg.append(overlay);

  const wrap = document.createElement('div');
  wrap.className = 'chart-wrap';
  const tip = document.createElement('div');
  tip.className = 'chart-tooltip';
  wrap.append(svg, tip);

  function showAt(clientX) {
    const rect = svg.getBoundingClientRect();
    if (!rect.width) return;
    const svgX = ((clientX - rect.left) / rect.width) * W;
    let nearest = coords[0];
    for (const c of coords) {
      if (Math.abs(c[0] - svgX) < Math.abs(nearest[0] - svgX)) nearest = c;
    }
    const [x, y, p] = nearest;
    cross.setAttribute('x1', x);
    cross.setAttribute('x2', x);
    cross.style.opacity = '1';
    hoverDot.setAttribute('cx', x);
    hoverDot.setAttribute('cy', y);
    hoverDot.style.opacity = '1';
    tip.innerHTML = `<span class="tt-time">${esc(chartTimeLabel(p.t))}</span><strong>${esc(metric.label)}:</strong> ${esc(chartValueText(metric, p.v))}`;
    const px = (x / W) * rect.width;
    const py = (y / H) * rect.height;
    const tipW = tip.offsetWidth || 120;
    tip.style.left = `${Math.max(2, Math.min(rect.width - tipW - 2, px + 8))}px`;
    tip.style.top = `${Math.max(0, py - 38)}px`;
    tip.classList.add('show');
  }
  function hide() {
    cross.style.opacity = '0';
    hoverDot.style.opacity = '0';
    tip.classList.remove('show');
  }
  overlay.addEventListener('mousemove', (e) => showAt(e.clientX));
  overlay.addEventListener('mouseleave', hide);
  overlay.addEventListener('touchstart', (e) => {
    if (e.touches && e.touches[0]) showAt(e.touches[0].clientX);
  }, { passive: true });
  overlay.addEventListener('touchmove', (e) => {
    if (e.touches && e.touches[0]) showAt(e.touches[0].clientX);
  }, { passive: true });

  card.append(wrap);
  return card;
}

function renderCharts() {
  if (!els.charts) return;
  const sid = state.selected ? String(state.selected) : '';
  const samples = sid ? state.chartHistory[sid] || [] : [];
  els.charts.innerHTML = '';
  if (!sid) {
    els.charts.innerHTML = '<div class="chart-empty">Select a server to see status history charts.</div>';
    return;
  }
  for (const metric of CHART_METRICS) {
    els.charts.append(buildChartCard(metric, samples));
  }
}

function clearSelectedChartHistory() {
  if (!state.selected) return;
  delete state.chartHistory[String(state.selected)];
  persistChartHistory();
  renderCharts();
  toast('History cleared for this server');
}

// ---------- per-server insights: top CPU, memory & disk consumers ----------
function emptyInsights() {
  return {
    available: true,
    error: null,
    cpu: [],
    mem: [],
    disk: [],
    cpu_count: null,
    disk_total_kb: null,
    disk_used_kb: null,
    disk_avail_kb: null,
    disk_pct: null,
    collected_at: null,
  };
}

function consumerBarPct(pct) {
  const n = Number(pct);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.max(1.5, Math.min(100, n));
}

function renderConsumerList(container, items, kind) {
  if (!container) return;
  if (!items || !items.length) {
    container.innerHTML = `<div class="consumer-empty">${
      state.insightsLoading
        ? 'Loading…'
        : state.insights.error
        ? esc(state.insights.error)
        : 'No data available.'
    }</div>`;
    return;
  }
  container.innerHTML = items
    .map((item, i) => {
      if (kind === 'cpu' || kind === 'mem') {
        const isCpu = kind === 'cpu';
        const pct = isCpu ? Number(item.cpu_share_pct) || 0 : Number(item.mem_pct) || 0;
        const raw = isCpu ? Number(item.cpu_pct) || 0 : 0;
        const sub = isCpu
          ? `pid ${esc(item.pid)} · ${esc(item.user)} · ${esc(raw)}% core time`
          : `pid ${esc(item.pid)} · ${esc(item.user)} · ${esc(formatMb(item.rss_mb))} RSS`;
        const title = isCpu
          ? `PID ${esc(item.pid)} · user ${esc(item.user)} · ${esc(pct)}% of the whole machine (${esc(raw)}% of one core)`
          : `PID ${esc(item.pid)} · user ${esc(item.user)} · ${esc(pct)}% of RAM`;
        return `
          <div class="consumer-row" title="${title}">
            <span class="consumer-rank">${i + 1}</span>
            <div class="consumer-main">
              <div class="consumer-name">${esc(item.name)}</div>
              <div class="consumer-sub">${sub}</div>
              <div class="consumer-bar-track"><div class="consumer-bar-fill ${isCpu ? 'cpu' : 'mem'}" style="width:${consumerBarPct(pct).toFixed(1)}%"></div></div>
            </div>
            <span class="consumer-actions">
              <span class="consumer-val">${esc(pct)}%</span>
              ${can('command.run') ? `<button class="consumer-kill" type="button" data-proc-kill="${esc(item.pid)}" data-proc-name="${esc(item.name)}" title="Send SIGTERM to PID ${esc(item.pid)}">kill</button>` : ''}
            </span>
          </div>`;
      }
      const pct = Number(item.pct) || 0;
      const usedKb = Number(state.insights.disk_used_kb);
      const totalKb = Number(state.insights.disk_total_kb);
      const sizeKb = Number(item.size_kb);
      const sizeLabel = formatMb(item.size_mb);
      const usedShare = usedKb > 0 && sizeKb >= 0 ? (sizeKb / usedKb * 100) : null;
      const usedShareLabel = usedShare != null ? `${usedShare.toFixed(usedShare >= 10 ? 0 : 1)}% of used space` : '';
      const subParts = [sizeLabel];
      if (usedShareLabel) subParts.push(usedShareLabel);
      if (totalKb > 0) subParts.push(`disk ${formatMb(totalKb / 1024)} total`);
      const titleParts = [item.path, sizeLabel, `${pct}% of /`];
      if (usedShareLabel) titleParts.push(usedShareLabel);
      if (totalKb > 0) titleParts.push(`${formatMb(totalKb / 1024)} total`);
      const topChild = item.top_child && item.top_child.path ? item.top_child : null;
      let topChildHtml = '';
      if (topChild) {
        const childSize = formatMb(topChild.size_mb);
        const childPct = Number(topChild.pct_of_parent);
        const childPctLabel = Number.isFinite(childPct)
          ? ` (${childPct.toFixed(childPct >= 10 ? 0 : 1)}% of ${item.path})`
          : '';
        const childSummary = `${childSize}${childPctLabel}`;
        titleParts.push(`top consumer ${topChild.path} · ${childSummary}`);
        topChildHtml = `<div class="consumer-sub consumer-top">top consumer: <span class="mono">${esc(topChild.path)}</span> · ${esc(childSummary)}</div>`;
      }
      return `
        <div class="consumer-row" title="${esc(titleParts.join(' · '))}">
          <span class="consumer-rank">${i + 1}</span>
          <div class="consumer-main">
            <div class="consumer-name mono">${esc(item.path)}</div>
            <div class="consumer-sub">${esc(subParts.join(' · '))}</div>
            ${topChildHtml}
            <div class="consumer-bar-track"><div class="consumer-bar-fill disk" style="width:${consumerBarPct(pct).toFixed(1)}%"></div></div>
          </div>
          <span class="consumer-val">${esc(pct)}%</span>
        </div>`;
    })
    .join('');
}

function formatMb(mb) {
  const n = Number(mb);
  if (!Number.isFinite(n)) return '—';
  if (n >= 1024) return `${(n / 1024).toFixed(2)} GB`;
  return `${n >= 100 ? Math.round(n) : n.toFixed(1)} MB`;
}

function renderInsights() {
  if (!els.memConsumers || !els.cpuConsumers) return;
  const sid = state.selected ? String(state.selected) : '';
  if (!sid) {
    els.cpuConsumers.innerHTML = '<div class="consumer-empty">Select a server to load CPU consumers…</div>';
    els.memConsumers.innerHTML = '<div class="consumer-empty">Select a server to load memory consumers…</div>';
    els.diskConsumers.innerHTML = '<div class="consumer-empty">Select a server to load disk usage…</div>';
    els.cpuMeta.textContent = 'processes by CPU';
    els.memMeta.textContent = 'processes by RSS';
    els.diskMeta.textContent = 'directories on /';
    return;
  }
  const st = statusFor(sid);
  if (st && !st.ok) {
    const short = esc(classifyError(st.error));
    els.cpuConsumers.innerHTML = `<div class="consumer-empty">Server unreachable — ${short}.<br>Top consumers appear once the server is online.</div>`;
    els.memConsumers.innerHTML = `<div class="consumer-empty">Server unreachable — ${short}.</div>`;
    els.diskConsumers.innerHTML = `<div class="consumer-empty">Server unreachable — ${short}.</div>`;
    els.cpuMeta.textContent = 'unavailable';
    els.memMeta.textContent = 'unavailable';
    els.diskMeta.textContent = 'unavailable';
    return;
  }
  if (state.insightsLoading && state.insightsServer === sid) {
    els.cpuConsumers.innerHTML = '<div class="consumer-empty">Loading top CPU consumers…</div>';
    els.memConsumers.innerHTML = '<div class="consumer-empty">Loading top memory consumers…</div>';
    els.diskConsumers.innerHTML = '<div class="consumer-empty">Loading disk usage…</div>';
    els.cpuMeta.textContent = 'loading…';
    els.memMeta.textContent = 'loading…';
    els.diskMeta.textContent = 'loading…';
    return;
  }
  const at = state.insights.collected_at
    ? ` · ${new Date(state.insights.collected_at * 1000).toLocaleTimeString()}`
    : '';
  const cores = state.insights.cpu_count;
  els.cpuMeta.textContent = `${state.insights.cpu.length} processes${cores ? ` · share of ${cores} core${cores === 1 ? '' : 's'}` : ''}${at}`;
  els.memMeta.textContent = `${state.insights.mem.length} processes by RSS${at}`;
  const diskMetaParts = [`${state.insights.disk.length} ${state.insights.disk.length === 1 ? 'directory' : 'directories'} on /`];
  if (state.insights.disk_pct != null) diskMetaParts.push(`${state.insights.disk_pct}% used`);
  if (state.insights.disk_used_kb != null && state.insights.disk_total_kb != null) {
    let diskUsage = `${formatMb(state.insights.disk_used_kb / 1024)} of ${formatMb(state.insights.disk_total_kb / 1024)}`;
    if (state.insights.disk_avail_kb != null) diskUsage += ` (${formatMb(state.insights.disk_avail_kb / 1024)} free)`;
    diskMetaParts.push(diskUsage);
  }
  els.diskMeta.textContent = `${diskMetaParts.join(' · ')}${at}`;
  if (!state.insights.available) {
    const msg = esc(state.insights.error || 'Could not collect insights.');
    els.cpuConsumers.innerHTML = `<div class="consumer-empty">${msg}</div>`;
    els.memConsumers.innerHTML = `<div class="consumer-empty">${msg}</div>`;
    els.diskConsumers.innerHTML = `<div class="consumer-empty">${msg}</div>`;
    return;
  }
  renderConsumerList(els.cpuConsumers, state.insights.cpu, 'cpu');
  renderConsumerList(els.memConsumers, state.insights.mem, 'mem');
  renderConsumerList(els.diskConsumers, state.insights.disk, 'disk');
}

async function loadInsights(sid, force = false) {
  if (!can('insights.view')) return;
  sid = String(sid);
  if (state.insightsLoading && state.insightsServer === sid && !force) return;
  if (force || state.insightsServer !== sid) {
    state.insights = emptyInsights();
    state.insightsServer = sid;
  }
  state.insightsLoading = true;
  if (state.selected === sid) renderInsights();
  try {
    const data = await api(`/api/insights?id=${encodeURIComponent(sid)}${force ? '&refresh=1' : ''}`);
    if (state.selected !== sid) return;
    state.insights = {
      available: data.available !== false,
      error: data.error || null,
      cpu: data.cpu || [],
      mem: data.mem || [],
      disk: data.disk || [],
      cpu_count: data.cpu_count || null,
      disk_total_kb: data.disk_total_kb ?? null,
      disk_used_kb: data.disk_used_kb ?? null,
      disk_avail_kb: data.disk_avail_kb ?? null,
      disk_pct: data.disk_pct ?? null,
      collected_at: data.collected_at || null,
    };
    state.insightsServer = sid;
  } catch (err) {
    if (state.selected === sid) {
      state.insights = { ...emptyInsights(), available: false, error: err.message };
    }
  } finally {
    if (state.selected === sid) {
      state.insightsLoading = false;
      renderInsights();
    }
  }
}

async function loadServerExtras(sid, force = false) {
  const st = statusFor(sid);
  if (st && !st.ok) {
    if (can('insights.view')) renderInsights();
    if (can('workloads.view')) renderWorkloads();
    if (can('alerts.view')) refreshAlerts();
    return;
  }
  // Load insights and workloads in parallel for this server only (permission-gated).
  const jobs = [];
  if (can('insights.view')) jobs.push(loadInsights(sid, force));
  if (can('workloads.view')) jobs.push(loadWorkloads(force, sid));
  await Promise.all(jobs);
  if (can('alerts.view')) refreshAlerts();
}

// ---------- nginx domains ----------
let domainsSeq = 0;

function domainsForServer(sid) {
  const entry = state.domains[String(sid)];
  return entry && Array.isArray(entry.domains) ? entry.domains : [];
}

function portIps(port) {
  return Array.isArray(port && port.ips) ? port.ips : [];
}

function formatIpPort(ip, port, proto) {
  const host = String(ip).includes(':') ? `[${ip}]` : ip;
  return `${host}:${port}/${proto || 'tcp'}`;
}

function portsSummary(ports, withIps = false) {
  return (ports || [])
    .map((p) => {
      const base = `${p.port}/${p.proto || 'tcp'}`;
      if (!withIps) return base;
      const ips = portIps(p);
      return ips.length ? ips.map((ip) => formatIpPort(ip, p.port, p.proto)).join(' + ') : base;
    })
    .join(', ');
}

function domainTagHtml(serverId, entry) {
  const summary = portsSummary(entry.ports);
  const title = summary
    ? `View ports for ${entry.domain} (${summary})`
    : `View ports for ${entry.domain}`;
  return `<button class="domain-tag" type="button" data-domain-server="${esc(serverId)}" data-domain="${esc(entry.domain)}" title="${esc(title)}"><span class="domain-tag-text">${esc(entry.domain)}</span></button>`;
}

function rerenderDomainTags() {
  renderServerList();
  renderOverview();
  renderDetailDomains();
}

function serverDomainTagsHtml(serverId, extraClass = '', limit = 6) {
  if (!can('domains.view')) return '';
  const items = domainsForServer(serverId);
  if (!items.length) return '';
  const key = String(serverId);
  const expanded = state.expandedDomains.has(key);
  const shown = limit > 0 && !expanded ? items.slice(0, limit) : items;
  const hidden = items.length - shown.length;
  const more = hidden > 0
    ? `<button class="domain-tag domain-more" type="button" data-domain-more="${esc(key)}" title="Show all ${items.length} domains">+${hidden} more</button>`
    : '';
  const less = expanded && limit > 0 && items.length > limit
    ? `<button class="domain-tag domain-more" type="button" data-domain-less="${esc(key)}" title="Collapse domain tags">show less</button>`
    : '';
  return `<div class="domain-tags${extraClass ? ` ${extraClass}` : ''}">${shown
    .map((d) => domainTagHtml(serverId, d))
    .join('')}${more}${less}</div>`;
}

function bindDomainTagClicks(root) {
  if (!root) return;
  root.querySelectorAll('.domain-tag').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (btn.dataset.domainMore) {
        state.expandedDomains.add(btn.dataset.domainMore);
        rerenderDomainTags();
        return;
      }
      if (btn.dataset.domainLess) {
        state.expandedDomains.delete(btn.dataset.domainLess);
        rerenderDomainTags();
        return;
      }
      openDomainModal(btn.dataset.domainServer, btn.dataset.domain);
    });
  });
}

function renderDetailDomains() {
  if (!els.detailDomains) return;
  const html = state.selected && can('domains.view') ? serverDomainTagsHtml(state.selected, '', 0) : '';
  els.detailDomains.innerHTML = html;
  els.detailDomains.classList.toggle('hidden', !html);
  bindDomainTagClicks(els.detailDomains);
}

function domainsUsingPorts(serverId, ports) {
  const rows = new Map();
  for (const p of ports || []) {
    const key = `${p.port}/${p.proto || 'tcp'}`;
    rows.set(key, { port: p.port, proto: p.proto || 'tcp', ips: [...portIps(p)], hosts: [] });
  }
  for (const d of domainsForServer(serverId)) {
    for (const p of d.ports || []) {
      const row = rows.get(`${p.port}/${p.proto || 'tcp'}`);
      if (!row) continue;
      if (!row.hosts.includes(d.domain)) row.hosts.push(d.domain);
      for (const ip of portIps(p)) if (!row.ips.includes(ip)) row.ips.push(ip);
    }
  }
  return [...rows.values()].sort((a, b) => a.port - b.port || a.proto.localeCompare(b.proto));
}

function routeTargetText(route) {
  if (!route) return '';
  if (route.scheme === 'unix') return route.target_host || route.proxy_pass || 'unix socket';
  const host = route.target_host || '';
  if (!host) return '';
  const port = route.target_port != null ? `:${route.target_port}` : '';
  return `upstream ${host}${port}`;
}

function domainRouteRowHtml(route) {
  const loc = route.location || route.path || '/';
  const pp = route.proxy_pass || '';
  const target = routeTargetText(route);
  const source = route.source_name
    ? `${route.source_type || ''} ${route.source_name}`.trim()
    : '';
  const subParts = [target, source].filter(Boolean);
  return `<div class="route-row" title="${esc(`${loc} → ${pp}`)}">
    <span class="route-location mono">${esc(loc)}</span>
    <span class="route-arrow">→</span>
    <span class="route-target mono">${esc(pp)}${subParts.length ? `<span class="route-upstream">${esc(subParts.join(' · '))}</span>` : ''}</span>
  </div>`;
}

function renderDomainRoutesHtml(routes) {
  const list = Array.isArray(routes) ? routes : [];
  if (!list.length) return '<span class="muted">No proxy_pass upstream routes were parsed for this domain.</span>';
  return list.map(domainRouteRowHtml).join('');
}

function renderDomainModalContent() {
  const ctx = state.domainModal;
  if (!ctx) return;
  const srv = serverById(ctx.server);
  const entry = domainsForServer(ctx.server).find((d) => d.domain === ctx.domain);
  els.domainTitle.textContent = ctx.domain;
  els.domainSubtitle.textContent = `${srv ? srv.label || srv.id : ctx.server} · ${ctx.server}`;
  if (!entry) {
    els.domainBody.innerHTML = '<div class="muted">This domain is no longer listed in the latest nginx scan for the server.</div>';
    return;
  }
  const portChips = (entry.ports || []).length
    ? entry.ports
        .map((p) => {
          const ips = portIps(p);
          const ipText = ips.length
            ? `<em class="domain-port-ips">${esc(ips.join(', '))}</em>`
            : '';
          return `<span class="domain-port-chip" title="${esc(portsSummary([p], true))}"><b>${esc(p.port)}</b><span>/${esc(p.proto || 'tcp')}</span>${ipText}</span>`;
        })
        .join('')
    : '<span class="muted">No ports detected</span>';
  const sources = (entry.sources || [])
    .map((src) => {
      if (src.type === 'service') {
        return `<div class="domain-source">
          <span class="source-kind">service</span>
          <div class="domain-source-main">
            <div class="domain-source-name">${esc(src.name || 'nginx')}</div>
            <div class="domain-source-sub">listens on <span class="mono">${esc(portsSummary(src.listen, true))}</span></div>
          </div>
        </div>`;
      }
      const listen = portsSummary(src.listen, true);
      const hostPorts = portsSummary(src.host, true);
      const detail = hostPorts
        ? `container <span class="mono">${esc(listen)}</span> → host <span class="mono">${esc(hostPorts)}</span>`
        : `listens on <span class="mono">${esc(listen)}</span> (not published)`;
      return `<div class="domain-source">
        <span class="source-kind docker">docker</span>
        <div class="domain-source-main">
          <div class="domain-source-name">${esc(src.name || 'container')}</div>
          <div class="domain-source-sub">${detail}</div>
        </div>
      </div>`;
    })
    .join('');
  const usage = domainsUsingPorts(ctx.server, entry.ports);
  const usageHtml = usage.length
    ? usage
        .map(
          (u) => `<div class="domain-usage-row">
            <span class="domain-usage-port mono">${esc(u.port)}/${esc(u.proto)}</span>
            <span class="domain-usage-meta">
              <span class="domain-usage-ips mono">bound to ${esc(u.ips.length ? u.ips.join(', ') : 'all interfaces')}</span>
              <span class="domain-usage-hosts">${u.hosts
                .map((h) => `<button class="domain-link${h === ctx.domain ? ' current' : ''}" type="button" data-domain="${esc(h)}">${esc(h)}</button>`)
                .join('')}</span>
            </span>
          </div>`
        )
        .join('')
    : '<span class="muted">No host information for these ports.</span>';
  const routesHtml = renderDomainRoutesHtml(entry.routes);
  const serverEntry = state.domains[ctx.server] || {};
  const localIps = Array.isArray(serverEntry.local_ips) ? serverEntry.local_ips : [];
  const localIpHtml = localIps.length
    ? `<div class="domain-section-label">Server local IPs</div>
       <div class="domain-ip-list">${localIps.map((ip) => `<span class="domain-ip-chip">${esc(ip)}</span>`).join('')}</div>`
    : '';
  els.domainBody.innerHTML = `
    <div class="domain-section-label">Attached ports</div>
    <div class="domain-port-list">${portChips}</div>
    <div class="domain-section-label">Proxy routes (location → upstream)</div>
    <div class="domain-routes">${routesHtml}</div>
    <div class="domain-section-label">Hosts using these ports</div>
    <div class="domain-port-usage">${usageHtml}</div>
    <div class="domain-section-label">Served by</div>
    <div class="domain-sources">${sources || '<span class="muted">No source details available.</span>'}</div>
    ${localIpHtml}`;
  els.domainBody.querySelectorAll('.domain-link').forEach((btn) => {
    btn.addEventListener('click', () => openDomainModal(ctx.server, btn.dataset.domain));
  });
}

function openDomainModal(serverId, domain) {
  if (!can('domains.view')) return;
  state.domainModal = { server: String(serverId), domain: String(domain) };
  renderDomainModalContent();
  els.domainModal.classList.remove('hidden');
  setTimeout(() => els.closeDomainBtn.focus(), 0);
}

function closeDomainModal() {
  state.domainModal = null;
  els.domainModal.classList.add('hidden');
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function refreshDomainModal() {
  if (!state.domainModal || !can('domains.view')) return;
  const target = { ...state.domainModal };
  els.refreshDomainBtn.disabled = true;
  els.refreshDomainBtn.textContent = 'Refreshing…';
  try {
    await refreshDomains(true, target.server);
    for (let i = 0; i < 60; i++) {
      if (!state.domainModal || state.domainModal.server !== target.server || state.domainModal.domain !== target.domain) return;
      const entry = state.domains[target.server];
      if (!entry || !entry.refreshing) break;
      await delay(1000);
      if (!state.domainModal || state.domainModal.server !== target.server || state.domainModal.domain !== target.domain) return;
      await refreshDomains(false);
    }
    if (state.domainModal && state.domainModal.server === target.server && state.domainModal.domain === target.domain) {
      const entry = state.domains[target.server];
      const found = domainsForServer(target.server).some((d) => d.domain === target.domain);
      if (entry && entry.reachable === false) {
        toast(`Domain refresh failed: ${entry.error || 'server unreachable'}`, true);
      } else if (!found) {
        toast('Domain is no longer present in nginx config.', true);
      }
      renderDomainModalContent();
    }
  } finally {
    els.refreshDomainBtn.disabled = false;
    els.refreshDomainBtn.textContent = 'Refresh domains';
  }
}

let domainsPollTimer = null;

async function refreshDomains(force = false, serverId = null) {
  if (!can('domains.view')) return;
  const seq = ++domainsSeq;
  if (domainsPollTimer) {
    clearTimeout(domainsPollTimer);
    domainsPollTimer = null;
  }
  try {
    const params = new URLSearchParams();
    if (force) params.set('refresh', '1');
    if (serverId) params.set('id', String(serverId));
    const query = params.toString();
    const data = await api(`/api/domains${query ? `?${query}` : ''}`);
    if (seq !== domainsSeq) return;
    state.domains = data.domains || {};
    renderServerList();
    renderOverview();
    renderDetailDomains();
    if (state.domainModal) renderDomainModalContent();
    renderNginxPanel();
    if (data.refreshing) {
      domainsPollTimer = setTimeout(() => {
        domainsPollTimer = null;
        if (seq === domainsSeq) refreshDomains(false);
      }, 4000);
    }
  } catch {}
}

function nginxDomainCardHtml(serverId, entry) {
  const ports = (entry.ports || []).length
    ? `<div class="nginx-domain-ports">${(entry.ports || [])
        .map((p) => `<span class="nginx-port-chip" title="${esc(portsSummary([p], true))}">${esc(p.port)}/${esc(p.proto || 'tcp')}</span>`)
        .join('')}</div>`
    : '';
  const routes = entry.routes || [];
  const routesHtml = routes.length
    ? `<div class="nginx-routes">${routes.map(domainRouteRowHtml).join('')}</div>`
    : '<div class="muted tiny">No proxy_pass routes parsed for this domain.</div>';
  const sources = (entry.sources || [])
    .map((src) => `<span class="tag">${esc(src.type || 'nginx')} · ${esc(src.name || 'config')}</span>`)
    .join('');
  return `<div class="nginx-domain-card" data-nginx-domain="${esc(entry.domain)}">
    <div class="nginx-domain-head">
      <div class="nginx-domain-name">${esc(entry.domain)}</div>
      ${ports}
    </div>
    ${routesHtml}
    <div class="nginx-domain-meta">
      ${sources}
      <span class="nginx-domain-meta-spacer"></span>
      <button class="btn btn-sm nginx-open" type="button" data-domain-server="${esc(serverId)}" data-domain="${esc(entry.domain)}">Ports &amp; details</button>
    </div>
  </div>`;
}

function updateNginxExpandedUI() {
  const expanded = !!state.nginxExpanded;
  if (els.nginxBody) els.nginxBody.classList.toggle('hidden', !expanded);
  if (els.nginxToggleBtn) {
    els.nginxToggleBtn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
    els.nginxToggleBtn.title = expanded ? 'Collapse nginx domains' : 'Expand nginx domains';
  }
  if (els.nginxToggleIcon) els.nginxToggleIcon.textContent = expanded ? '▾' : '▸';
}

function setNginxExpanded(expanded, options = {}) {
  state.nginxExpanded = !!expanded;
  if (options.persist !== false) {
    try {
      localStorage.setItem('opsdeck.nginxExpanded', state.nginxExpanded ? '1' : '0');
    } catch {}
  }
  updateNginxExpandedUI();
}

function renderNginxPanel() {
  if (!els.nginxPanel) return;
  if (!state.selected || !can('domains.view')) {
    els.nginxPanel.classList.add('hidden');
    return;
  }
  els.nginxPanel.classList.remove('hidden');
  updateNginxExpandedUI();
  const sid = String(state.selected);
  const entry = state.domains[sid];
  const domains = domainsForServer(sid);
  const scanning = !!(entry && entry.refreshing) || !!(entry && entry.pending && !domains.length);
  els.nginxRefreshBtn.disabled = scanning;
  els.nginxRefreshBtn.textContent = scanning ? 'Scanning…' : 'Refresh nginx';
  let meta = 'Waiting for nginx domain scan…';
  const messages = [];
  if (!entry) {
    messages.push('<div class="nginx-empty">Waiting for the nginx domain scan to start…</div>');
    meta = 'Waiting for scan…';
  } else {
    const checked = entry.checked_at ? ` · checked ${new Date(entry.checked_at * 1000).toLocaleTimeString()}` : '';
    if (entry.reachable === false) {
      meta = entry.pending ? 'Waiting for status check…' : `Server unreachable — ${entry.error || 'offline'}`;
      messages.push(`<div class="nginx-empty err">${entry.pending ? 'The server status is still being checked. Nginx domains appear once it is reachable.' : `Server is ${esc(entry.error || 'unreachable')}.${domains.length ? ' Showing cached nginx domains from the last scan.' : ''}`}</div>`);
    } else if (scanning) {
      meta = `Scanning nginx configs${checked}`;
      messages.push('<div class="nginx-empty">Scanning nginx configuration on the server — systemd nginx, sites-available, sites-enabled and conf.d plus Docker nginx containers…</div>');
    } else if (!domains.length) {
      meta = `No nginx domains detected${checked}`;
      messages.push('<div class="nginx-empty">No nginx server blocks or domains were found in the scan. Check that nginx is installed/running or that a Docker nginx container exposes configs.</div>');
    } else {
      const routes = domains.reduce((n, d) => n + ((d.routes || []).length), 0);
      meta = `${domains.length} domain${domains.length === 1 ? '' : 's'} · ${routes} proxy route${routes === 1 ? '' : 's'}${checked}`;
    }
    if (entry.error && entry.reachable !== false) {
      messages.push(`<div class="nginx-empty err">${esc(entry.error)}</div>`);
    }
  }
  els.nginxMeta.textContent = meta;
  const cards = domains.map((d) => nginxDomainCardHtml(sid, d)).join('');
  els.nginxBody.innerHTML = messages.join('') + cards;
  els.nginxBody.querySelectorAll('.nginx-open').forEach((btn) => {
    btn.addEventListener('click', () => openDomainModal(btn.dataset.domainServer, btn.dataset.domain));
  });
}

async function refreshServerNginx() {
  if (!state.selected || !can('domains.view')) return;
  const sid = String(state.selected);
  els.nginxRefreshBtn.disabled = true;
  els.nginxRefreshBtn.textContent = 'Scanning…';
  try {
    await refreshDomains(true, sid);
    for (let i = 0; i < 60; i++) {
      if (String(state.selected) !== sid) break;
      const entry = state.domains[sid];
      if (entry && !entry.refreshing) break;
      await delay(1000);
      if (String(state.selected) !== sid) break;
      await refreshDomains(false);
    }
    if (String(state.selected) === sid) {
      const entry = state.domains[sid];
      if (entry && entry.reachable === false) toast(`Nginx scan failed: ${entry.error || 'server unreachable'}`, true);
      else toast('Nginx domains refreshed');
    }
  } finally {
    renderNginxPanel();
  }
}

// ---------- alerts, thresholds & health watchlist ----------
let alertsSeq = 0;

function alertsForServer(sid) {
  return (state.alerts.alerts || []).filter((a) => String(a.server) === String(sid));
}

function alertConfigSummary(cfg) {
  const t = (cfg && cfg.thresholds) || {};
  const parts = [];
  if (t.mem_pct != null) parts.push(`mem ≥ ${t.mem_pct}%`);
  if (t.disk_pct != null) parts.push(`disk ≥ ${t.disk_pct}%`);
  if (t.load_pct != null) parts.push(`load ≥ ${t.load_pct}%`);
  if (t.latency_ms != null) parts.push(`latency ≥ ${t.latency_ms} ms`);
  if (t.offline === false) parts.push('offline alerts off');
  else parts.push('offline alerts on');
  return parts.join(' · ');
}

function renderAlerts() {
  if (!els.alertsList) return;
  const alerts = state.alerts.alerts || [];
  const cfg = state.alerts.config || null;
  els.alertCount.textContent = String(alerts.length);
  els.alertCount.classList.toggle('zero', alerts.length === 0);

  const shouldShow = state.alertsVisible || (alerts.length > 0 && !state.alertsDismissed);
  els.alertsPanel.classList.toggle('hidden', !shouldShow);
  if (!shouldShow) return;

  const evalAt = state.alerts.evaluated_at;
  const thresholdCount = cfg ? Object.keys(cfg.servers || {}).length : 0;
  els.alertsMeta.textContent = `${thresholdCount ? `${thresholdCount} server override${thresholdCount === 1 ? '' : 's'} · ` : ''}${
    cfg ? alertConfigSummary(cfg) : 'using default thresholds'
  }${evalAt ? ` · evaluated ${new Date(evalAt * 1000).toLocaleTimeString()}` : ''}`;

  if (!alerts.length) {
    els.alertsList.innerHTML = '<div class="alerts-empty">No active alerts — all checked servers are within thresholds and pinned workloads are healthy.</div>';
    return;
  }
  els.alertsList.innerHTML = alerts
    .map(
      (a) => `
      <button class="alert-item ${esc(a.severity)}" type="button" data-alert-server="${esc(a.server)}" data-alert-type="${esc(a.type)}">
        <span class="pill ${esc(a.severity)}">${esc(a.severity)}</span>
        <span class="alert-main">
          <div class="alert-title">${esc(a.title)}</div>
          <div class="alert-msg">${esc(a.message)}${a.detail ? ` · ${esc(a.detail)}` : ''}</div>
        </span>
        <span class="alert-server">${esc(a.server)}</span>
      </button>`
    )
    .join('');
  els.alertsList.querySelectorAll('[data-alert-server]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const sid = btn.dataset.alertServer;
      const type = btn.dataset.alertType;
      const alert = alerts.find((a) => a.server === sid && a.type === type);
      if (type === 'watchlist' && alert) {
        const match = (state.alerts.watchlist || []).find(
          (w) => w.server === sid && alert.message.startsWith(w.name + ' is ')
        );
        if (match) {
          openWorkloadForServer(sid, match.type, match.name);
          return;
        }
      }
      selectServer(sid);
    });
  });
}

function maybeNotifyAlerts() {
  const alerts = state.alerts.alerts || [];
  if (!state.alertsInitialized) {
    state.alertsInitialized = true;
    state.seenAlertIds = new Set(alerts.map((a) => a.id));
    return;
  }
  const current = new Set(alerts.map((a) => a.id));
  if (state.notifyEnabled && 'Notification' in window && Notification.permission === 'granted') {
    for (const a of alerts) {
      if (state.seenAlertIds.has(a.id)) continue;
      try {
        new Notification(`OpsDeck · ${a.title}`, {
          body: `${a.server}: ${a.message}`,
          tag: a.id,
        });
      } catch {}
    }
  }
  state.seenAlertIds = current;
}

function applyAlertsData(data) {
  state.alerts = {
    config: data.config || null,
    alerts: data.alerts || [],
    watchlist: data.watchlist || [],
    evaluated_at: data.evaluated_at || null,
  };
  renderAlerts();
  renderWatchlist();
  maybeNotifyAlerts();
  if (!state.selected) renderOverview();
}

async function refreshAlerts() {
  if (!can('alerts.view')) return;
  const seq = ++alertsSeq;
  try {
    const data = await api('/api/alerts');
    if (seq !== alertsSeq) return;
    applyAlertsData(data);
  } catch {}
}

function openAlertModal() {
  if (!can('alerts.manage')) return toast('Permission denied: alerts.manage required.', true);
  const cfg = state.alerts.config || { thresholds: {}, servers: {} };
  const t = cfg.thresholds || {};
  els.alertMem.value = t.mem_pct ?? 90;
  els.alertDisk.value = t.disk_pct ?? 85;
  els.alertLoad.value = t.load_pct ?? 100;
  els.alertLatency.value = t.latency_ms ?? 5000;
  els.alertOffline.checked = t.offline !== false;
  els.alertFormError.textContent = '';
  const overrides = cfg.servers || {};
  let html = `
    <div class="alert-server-row alert-server-row-head">
      <span>Server</span><span>Mem %</span><span>Disk %</span><span>Load %</span><span>Latency ms</span>
    </div>`;
  for (const s of state.servers) {
    const ov = overrides[String(s.id)] || {};
    const input = (key, min, max) =>
      `<input class="input mono" type="number" data-key="${key}" min="${min}" max="${max}" step="any" placeholder="inherit" value="${ov[key] != null ? esc(ov[key]) : ''}">`;
    html += `
      <div class="alert-server-row" data-alert-sid="${esc(s.id)}">
        <span class="srv-name mono" title="${esc(s.label || s.id)}">${esc(s.id)}</span>
        ${input('mem_pct', 1, 100)}
        ${input('disk_pct', 1, 100)}
        ${input('load_pct', 1, 10000)}
        ${input('latency_ms', 50, 600000)}
      </div>`;
  }
  els.alertServerRows.innerHTML = html;
  els.alertModal.classList.remove('hidden');
  setTimeout(() => els.alertMem.focus(), 0);
}

function closeAlertModal() {
  els.alertModal.classList.add('hidden');
}

async function submitAlertConfig(e) {
  e.preventDefault();
  if (!can('alerts.manage')) return toast('Permission denied: alerts.manage required.', true);
  els.alertFormError.textContent = '';
  const payload = {
    thresholds: {
      offline: els.alertOffline.checked,
      mem_pct: els.alertMem.value,
      disk_pct: els.alertDisk.value,
      load_pct: els.alertLoad.value,
      latency_ms: els.alertLatency.value,
    },
    servers: {},
  };
  els.alertServerRows.querySelectorAll('[data-alert-sid]').forEach((row) => {
    const sid = row.dataset.alertSid;
    const override = {};
    row.querySelectorAll('input[data-key]').forEach((inp) => {
      if (inp.value !== '') override[inp.dataset.key] = inp.value;
    });
    if (Object.keys(override).length) payload.servers[sid] = override;
  });
  els.saveAlertBtn.disabled = true;
  try {
    const data = await api('/api/alerts/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    alertsSeq += 1;
    closeAlertModal();
    applyAlertsData(data);
    toast('Alert thresholds saved');
  } catch (err) {
    els.alertFormError.textContent = err.message;
  } finally {
    els.saveAlertBtn.disabled = false;
  }
}

function isPinned(type, name) {
  return (state.alerts.watchlist || []).some(
    (w) => String(w.server) === String(state.selected) && w.type === type && w.name === name
  );
}

async function toggleWatchlist(type, name, pinned) {
  if (!can('alerts.manage')) return toast('Permission denied: alerts.manage required.', true);
  if (!state.selected) return;
  try {
    const data = await api('/api/watchlist', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ server: state.selected, type, name, pinned }),
    });
    alertsSeq += 1;
    applyAlertsData(data);
    renderWorkloads();
    toast(pinned ? `Pinned ${type} ${name} to watchlist` : `Unpinned ${name}`);
  } catch (err) {
    toast(`Could not update watchlist: ${err.message}`, true);
  }
}

function openWorkloadForServer(server, type, name) {
  const tab = type === 'service' ? 'services' : 'docker';
  if (String(state.selected) !== String(server)) {
    state.workloadTab = tab;
    state.pendingWorkload = { server: String(server), type, name };
    selectServer(server);
    return;
  }
  state.workloadTab = tab;
  const list = workloadsForTab();
  const item = list.find((w) => w.name === name);
  if (!item) {
    renderWorkloads();
    toast(`${type} ${name} is not in the current list — click Scan to refresh.`, true);
    return;
  }
  state.selectedWorkloadKey = workloadKey(tab, item);
  els.wlCmdInput.value = '';
  els.wlCmdMeta.textContent = '';
  writeWlOutput('No command run yet.');
  renderWorkloads();
}

function renderWatchlist() {
  if (!els.watchItems) return;
  const sid = state.selected ? String(state.selected) : '';
  if (!sid) {
    els.watchMeta.textContent = 'Pin services or containers to monitor their health';
    els.watchItems.innerHTML = '<div class="watch-empty">Select a server to see its pinned workloads.</div>';
    return;
  }
  const items = (state.alerts.watchlist || []).filter((w) => String(w.server) === sid);
  if (!items.length) {
    els.watchMeta.textContent = 'No pinned workloads on this server';
    els.watchItems.innerHTML =
      '<div class="watch-empty">Pin any service or container with the ☆ button in the list below. Pinned workloads that go down trigger alerts.</div>';
    return;
  }
  const up = items.filter((w) => w.status === 'up').length;
  els.watchMeta.textContent = `${up}/${items.length} healthy · alerts fire when a pinned workload is down or missing`;
  els.watchItems.innerHTML = items
    .map((w) => {
      const dot = w.status === 'up' ? 'online' : w.status === 'unknown' ? 'unknown' : 'offline';
      const pillCls = w.status === 'up' ? 'ok' : w.status === 'down' || w.status === 'missing' ? 'critical' : 'neutral';
      return `
        <div class="watch-item ${esc(w.status)}">
          <span class="dot ${dot}"></span>
          <div class="watch-main">
            <div class="watch-name">${esc(w.name)} <span class="tag">${esc(w.type)}</span></div>
            <div class="watch-sub">${esc(w.detail || w.status)}</div>
          </div>
          <div class="watch-actions">
            <span class="pill ${pillCls}">${esc(w.status)}</span>
            ${can('logs.view') ? '<button class="btn btn-sm" type="button" data-watch-logs="1">Logs</button>' : ''}
            ${can('workloads.view') ? '<button class="btn btn-sm" type="button" data-watch-open="1">Open</button>' : ''}
            ${can('alerts.manage') ? '<button class="link-btn" type="button" data-watch-unpin="1">unpin</button>' : ''}
          </div>
        </div>`;
    })
    .join('');
  els.watchItems.querySelectorAll('.watch-item').forEach((row, idx) => {
    const w = items[idx];
    const logBtn = row.querySelector('[data-watch-logs]');
    if (logBtn) logBtn.addEventListener('click', () => {
      openLogModal(w.type === 'service' ? 'service' : 'docker', w.name, {
        label: w.name,
        subtitle: `${w.type} · ${w.status}`,
      });
    });
    const openBtn = row.querySelector('[data-watch-open]');
    if (openBtn) openBtn.addEventListener('click', () => openWorkloadForServer(sid, w.type, w.name));
    const unpinBtn = row.querySelector('[data-watch-unpin]');
    if (unpinBtn) unpinBtn.addEventListener('click', () => toggleWatchlist(w.type, w.name, false));
  });
}

// ---------- live log streaming ----------
function setLogStatus(text, cls = '') {
  els.logStatus.textContent = text;
  els.logStatus.className = `log-status${cls ? ` ${cls}` : ''}`;
}

function appendLogText(text) {
  els.logOutput.textContent += `${text}\n`;
  if (els.logOutput.textContent.length > 600000) {
    els.logOutput.textContent = els.logOutput.textContent.slice(-450000);
  }
  if (els.logAutoScroll.checked) {
    els.logOutput.scrollTop = els.logOutput.scrollHeight;
  }
}

function connectLogStream() {
  const session = state.logSession;
  if (!session) return;
  if (session.es) {
    try {
      session.es.close();
    } catch {}
    session.es = null;
  }
  setLogStatus('connecting…');
  const es = new EventSource(session.url);
  session.es = es;
  es.onopen = () => {
    if (state.logSession === session) setLogStatus('live', 'live');
  };
  es.onmessage = (ev) => {
    if (state.logSession !== session) return;
    let msg;
    try {
      msg = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (msg.type === 'line') {
      if (session.paused) {
        session.pending.push(msg.text);
        if (session.pending.length > 2000) session.pending.shift();
      } else {
        appendLogText(msg.text);
      }
    } else if (msg.type === 'exit') {
      setLogStatus(`stream ended (exit ${msg.code})`);
      try {
        es.close();
      } catch {}
      session.es = null;
    }
  };
  es.onerror = () => {
    if (state.logSession !== session) return;
    try {
      es.close();
    } catch {}
    session.es = null;
    setLogStatus('disconnected — click Reconnect', 'err');
  };
}

function openLogModal(kind, name, options = {}) {
  if (!can('logs.view')) return toast('Permission denied: logs.view required.', true);
  const sid = state.selected ? String(state.selected) : '';
  if (!sid) return toast('Select a server first.', true);
  const label = options.label || name;
  els.logTitle.textContent = `Live logs · ${label}`;
  els.logSubtitle.textContent = `${kind} · ${workloadServerLabel(sid)} (${sid})${options.subtitle ? ` · ${options.subtitle}` : ''}`;
  els.logOutput.textContent = '';
  els.logPauseBtn.textContent = 'Pause';
  const params = new URLSearchParams({ id: sid, kind, tail: '200' });
  if (kind === 'compose') params.set('project', name);
  else params.set('name', name);
  state.logSession = {
    url: `/api/logs/stream?${params.toString()}`,
    es: null,
    paused: false,
    pending: [],
  };
  els.logModal.classList.remove('hidden');
  connectLogStream();
}

function closeLogModal() {
  if (state.logSession && state.logSession.es) {
    try {
      state.logSession.es.close();
    } catch {}
  }
  state.logSession = null;
  els.logModal.classList.add('hidden');
}

function toggleLogPause() {
  const session = state.logSession;
  if (!session) return;
  session.paused = !session.paused;
  els.logPauseBtn.textContent = session.paused ? 'Resume' : 'Pause';
  if (!session.paused) {
    const pending = session.pending;
    session.pending = [];
    for (const line of pending) appendLogText(line);
  }
}

function clearLogOutput() {
  if (state.logSession) state.logSession.pending = [];
  els.logOutput.textContent = '';
}

// ---------- workloads: systemd services & docker containers ----------
function workloadServerLabel(sid) {
  const srv = serverById(sid);
  return srv ? `${srv.label || srv.id}` : sid;
}

function workloadKey(type, item) {
  return `${type}|${item.server}|${item.name}`;
}

function workloadsForTab() {
  return state.workloadTab === 'services' ? state.workloads.services : state.workloads.docker;
}

function selectedWorkload() {
  if (!state.selectedWorkloadKey) return null;
  const [type, ...rest] = state.selectedWorkloadKey.split('|');
  const keyServer = rest[0];
  const keyName = rest.slice(1).join('|');
  const list = type === 'services' ? state.workloads.services : state.workloads.docker;
  return list.find((w) => `${w.server}|${w.name}` === `${keyServer}|${keyName}`) || null;
}

function workloadStatusClass(type, item) {
  if (type === 'services') {
    if (item.active === 'failed' || item.sub === 'failed') return 'offline';
    if (item.active === 'active' && item.sub === 'running') return 'online';
    return 'unknown';
  }
  if (item.state === 'running') return 'online';
  if (item.state === 'exited' || item.state === 'dead' || item.state === 'created') return 'offline';
  return 'unknown';
}

function dockerPrefixFor(item) {
  const prefix = String((item && item.docker_prefix) || '').trim();
  return prefix ? `${prefix} ` : '';
}

function composeCmd(item, subcmd) {
  const dp = dockerPrefixFor(item);
  const project = item.compose_project;
  const base = project ? `-p ${shq(project)} ` : '';
  if (item.compose_workdir) {
    return `cd ${shq(item.compose_workdir)} && ${dp}docker compose ${base}${subcmd}`;
  }
  if (item.compose_config) {
    const files = item.compose_config
      .split(',')
      .map((f) => f.trim())
      .filter(Boolean)
      .map((f) => `-f ${shq(f)}`)
      .join(' ');
    return `${dp}docker compose ${base}${files} ${subcmd}`;
  }
  return `${dp}docker compose ${base}${subcmd}`;
}

function workloadTemplates(item) {
  if (!item) return [];
  if (state.workloadTab === 'services') {
    const q = shq(item.name);
    return [
      { label: 'Status', cmd: `systemctl status ${q} --no-pager -l` },
      { label: 'Logs (last 200)', cmd: `journalctl -u ${q} -n 200 --no-pager` },
      { label: 'Restart', cmd: `systemctl restart ${q}` },
      { label: 'Start', cmd: `systemctl start ${q}` },
      { label: 'Stop', cmd: `systemctl stop ${q}` },
      { label: 'Reload', cmd: `systemctl reload ${q}` },
      { label: 'Is enabled?', cmd: `systemctl is-enabled ${q}` },
      { label: 'Unit details', cmd: `systemctl show ${q} -p MainPID,ExecStart,ActiveState,SubState` },
      { label: 'Unit file', cmd: `systemctl cat ${q}` },
      { label: 'Logs since 1h', cmd: `journalctl -u ${q} --since '1 hour ago' --no-pager` },
    ];
  }
  const q = shq(item.name);
  const dp = dockerPrefixFor(item);
  const templates = [
    { label: 'Logs (last 200)', cmd: `${dp}docker logs --tail 200 ${q}` },
    { label: 'Restart', cmd: `${dp}docker restart ${q}` },
    { label: 'Start', cmd: `${dp}docker start ${q}` },
    { label: 'Stop', cmd: `${dp}docker stop ${q}` },
    { label: 'Inspect', cmd: `${dp}docker inspect ${q}` },
    { label: 'Stats', cmd: `${dp}docker stats --no-stream ${q}` },
    { label: 'Processes', cmd: `${dp}docker top ${q}` },
    { label: 'Health/state', cmd: `${dp}docker inspect --format '{{.State.Status}} health={{if .State.Health}}{{.State.Health.Status}}{{end}}' ${q}` },
  ];
  if (item.compose_project) {
    templates.push({ label: 'Compose ps', cmd: composeCmd(item, 'ps') });
    templates.push({ label: 'Compose logs', cmd: composeCmd(item, 'logs --tail 100') });
    templates.push({ label: 'Compose up -d', cmd: composeCmd(item, 'up -d') });
    templates.push({ label: 'Compose restart', cmd: composeCmd(item, 'restart') });
  }
  return templates;
}

function workloadActions(item) {
  if (!item) return [];
  const type = state.workloadTab;
  const pinType = type === 'services' ? 'service' : 'docker';
  const pinLabel = isPinned(pinType, item.name) ? 'Unpin from watchlist' : 'Pin to watchlist';
  let actions = [];
  if (type === 'services') {
    const q = shq(item.name);
    actions = [
      { label: 'Live logs', live: true },
      { label: 'Status', cmd: `systemctl status ${q} --no-pager -l` },
      { label: 'Logs (snapshot)', cmd: `journalctl -u ${q} -n 200 --no-pager` },
      { label: 'Start', cmd: `systemctl start ${q}` },
      { label: 'Restart', cmd: `systemctl restart ${q}`, confirm: true },
      { label: 'Stop', cmd: `systemctl stop ${q}`, confirm: true },
      { label: pinLabel, pin: true },
    ];
  } else {
    const q = shq(item.name);
    const dp = dockerPrefixFor(item);
    actions = [
      { label: 'Live logs', live: true },
      { label: 'Logs (snapshot)', cmd: `${dp}docker logs --tail 200 ${q}` },
      { label: 'Start', cmd: `${dp}docker start ${q}` },
      { label: 'Restart', cmd: `${dp}docker restart ${q}`, confirm: true },
      { label: 'Stop', cmd: `${dp}docker stop ${q}`, confirm: true },
    ];
    if (item.compose_project) {
      actions.push({
        label: `Start stack (${item.compose_project})`,
        cmd: composeCmd(item, 'up -d'),
        confirm: true,
      });
    }
    actions.push({ label: pinLabel, pin: true });
  }
  return actions.filter((a) => (a.pin ? can('alerts.manage') : a.live ? can('logs.view') : can('command.run')));
}

function renderWorkloadsMeta() {
  els.svcCount.textContent = String(state.workloads.services.length);
  els.dockerCount.textContent = String(state.workloads.docker.length);
  const st = state.selected ? statusFor(state.selected) : null;
  if (st && !st.ok) {
    els.workloadsMeta.textContent = `Server unreachable — ${classifyError(st.error)}`;
    return;
  }
  if (state.workloadsLoading) {
    els.workloadsMeta.textContent = 'Scanning this server…';
    return;
  }
  const at = state.workloads.scanned_at;
  const errKeys = Object.keys(state.workloads.errors || {});
  const dockerErr = state.workloads.docker_error;
  if (errKeys.length) {
    els.workloadsMeta.textContent = `Scan error: ${Object.values(state.workloads.errors)[0]}`;
  } else if (dockerErr) {
    els.workloadsMeta.textContent = `Docker scan failed: ${String(dockerErr).slice(0, 180)} · press Scan to retry`;
  } else {
    const atText = at
      ? `Last scanned ${new Date(at * 1000).toLocaleTimeString()} on ${workloadServerLabel(state.selected)}`
      : 'Not scanned yet';
    const suffix = state.workloads.docker_installed === false
      ? ' · Docker not installed'
      : state.workloads.docker_mode === 'sudo'
        ? ' · Docker via sudo'
        : state.workloads.docker_mode === 'rootless'
          ? ' · Docker rootless'
          : '';
    els.workloadsMeta.textContent = `${atText}${at ? suffix : ''}`;
  }
}

function renderWorkloadList() {
  const type = state.workloadTab;
  els.tabServices.classList.toggle('active', type === 'services');
  els.tabDocker.classList.toggle('active', type === 'docker');
  const list = workloadsForTab();
  const q = state.workloadFilter.trim().toLowerCase();
  const filtered = q
    ? list.filter((item) =>
        [
          item.name,
          item.server,
          workloadServerLabel(item.server),
          item.description,
          item.image,
          item.state,
          item.status,
          item.ports,
          item.compose_project,
        ]
          .filter(Boolean)
          .some((v) => String(v).toLowerCase().includes(q))
      )
    : list;

  if (!filtered.length) {
    const st = state.selected ? statusFor(state.selected) : null;
    const err = Object.values(state.workloads.errors || {})[0];
    const dockerErr = state.workloads.docker_error;
    els.workloadList.innerHTML = `<div class="wl-empty-list">${
      st && !st.ok
        ? `Server unreachable — ${esc(classifyError(st.error))}`
        : state.workloadsLoading
        ? 'Scanning this server…'
        : err
        ? esc(err)
        : type === 'docker' && dockerErr
        ? `Docker scan failed: ${esc(dockerErr)} Press Scan to retry.`
        : type === 'docker' && state.workloads.docker_installed === false
        ? 'Docker is not installed on this server.'
        : q
        ? 'Nothing matches your filter.'
        : type === 'services'
        ? 'No matching services found on this server.'
        : 'No Docker containers found on this server.'
    }</div>`;
    return;
  }

  // Group by server in inventory order
  const byServer = new Map();
  for (const item of filtered) {
    if (!byServer.has(item.server)) byServer.set(item.server, []);
    byServer.get(item.server).push(item);
  }
  const order = state.servers.map((s) => String(s.id));
  const serverIds = [...byServer.keys()].sort((a, b) => {
    const ia = order.indexOf(a);
    const ib = order.indexOf(b);
    return (ia === -1 ? 9999 : ia) - (ib === -1 ? 9999 : ib);
  });

  let html = '';
  for (const sid of serverIds) {
    const items = byServer.get(sid);
    const srv = serverById(sid);
    html += `<div class="wl-group-title">${esc(workloadServerLabel(sid))} · ${esc(sid)} · ${items.length}</div>`;
    for (const item of items) {
      const key = workloadKey(type, item);
      const cls = workloadStatusClass(type, item);
      const active = state.selectedWorkloadKey === key ? ' active' : '';
      const sub =
        type === 'services'
          ? item.description || `${item.active} / ${item.sub}`
          : `${item.image || 'image'} · ${item.status || item.state}`;
      const stateLabel = type === 'services' ? `${item.active}/${item.sub}` : item.state || item.status;
      const pinType = type === 'services' ? 'service' : 'docker';
      const pinned = isPinned(pinType, item.name);
      html += `
        <div class="wl-item-wrap">
          <div class="wl-item${active}" data-wl-key="${esc(key)}" role="button" tabindex="0" title="${esc(item.name)}">
            <span class="dot ${cls}"></span>
            <span class="wl-item-text">
              <span class="wl-item-name">${esc(item.name)}</span>
              <div class="wl-item-sub">${esc(sub)}</div>
            </span>
            <span class="tag">${esc(stateLabel)}</span>
          </div>
          ${can('alerts.manage') ? `<button class="wl-pin${pinned ? ' active' : ''}" type="button" data-pin-type="${pinType}" data-pin-name="${esc(item.name)}" title="${pinned ? 'Unpin from watchlist' : 'Pin to watchlist'}" aria-label="${pinned ? 'Unpin' : 'Pin'} ${esc(item.name)}">${pinned ? '★' : '☆'}</button>` : ''}
        </div>`;
    }
  }
  els.workloadList.innerHTML = html;
  els.workloadList.querySelectorAll('[data-wl-key]').forEach((row) => {
    const activate = () => selectWorkload(row.dataset.wlKey);
    row.addEventListener('click', activate);
    row.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        activate();
      }
    });
  });
  els.workloadList.querySelectorAll('[data-pin-name]').forEach((btn) => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const typ = btn.dataset.pinType;
      const name = btn.dataset.pinName;
      toggleWatchlist(typ, name, !isPinned(typ, name));
    });
  });
}

function selectWorkload(key) {
  if (state.selectedWorkloadKey === key) return;
  state.selectedWorkloadKey = key;
  els.wlCmdInput.value = '';
  els.wlCmdMeta.textContent = '';
  writeWlOutput('No command run yet.');
  renderWorkloadList();
  renderWorkloadDetail();
}

function writeWlOutput(text, failed = false) {
  els.wlOutput.textContent = text;
  els.wlOutput.classList.toggle('has-error', !!failed);
}

function renderWorkloadDetail() {
  const item = selectedWorkload();
  if (!item) {
    els.workloadEmpty.classList.remove('hidden');
    els.workloadSelected.classList.add('hidden');
    return;
  }
  const type = state.workloadTab;
  els.workloadEmpty.classList.add('hidden');
  els.workloadSelected.classList.remove('hidden');

  els.wlName.textContent = item.name;
  const stateLabel = type === 'services' ? `${item.active}/${item.sub}` : item.state || item.status;
  const pillCls = workloadStatusClass(type, item);
  els.wlState.className = `pill ${pillCls === 'online' ? 'online' : pillCls === 'offline' ? 'offline' : 'warn'}`;
  els.wlState.textContent = stateLabel;

  if (type === 'services') {
    els.wlMeta.textContent = `systemd service · ${workloadServerLabel(item.server)} (${item.server}) · ${item.description || 'no description'}`;
    els.wlBadges.innerHTML = `
      <span class="tag">${esc(item.active)}</span>
      <span class="tag">${esc(item.sub)}</span>`;
  } else {
    els.wlMeta.textContent = `docker container · ${workloadServerLabel(item.server)} (${item.server}) · image ${item.image || '?'}${item.id ? ` · ${item.id}` : ''}`;
    els.wlBadges.innerHTML = `
      <span class="tag">${esc(item.state || 'unknown')}</span>
      ${item.ports ? `<span class="tag">${esc(item.ports)}</span>` : ''}
      ${item.compose_project ? `<span class="tag">compose: ${esc(item.compose_project)}</span>` : ''}`;
  }

  const actions = workloadActions(item);
  els.wlActions.innerHTML = actions
    .map(
      (a, i) =>
        `<button class="btn btn-sm${a.confirm ? '' : ''}" data-wl-action="${i}" type="button">${esc(a.label)}</button>`
    )
    .join('');
  els.wlActions.querySelectorAll('[data-wl-action]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const action = actions[Number(btn.dataset.wlAction)];
      if (!action) return;
      if (action.pin) {
        const pinType = type === 'services' ? 'service' : 'docker';
        toggleWatchlist(pinType, item.name, !isPinned(pinType, item.name));
        return;
      }
      if (action.live) {
        const logKind = type === 'services' ? 'service' : 'docker';
        openLogModal(logKind, item.name, {
          label: item.name,
          subtitle: type === 'services' ? `${item.active}/${item.sub}` : item.state || item.status,
        });
        return;
      }
      if (action.confirm && !window.confirm(`${action.label} "${item.name}" on ${item.server}?`)) return;
      els.wlCmdInput.value = action.cmd;
      runWorkloadCommand(action.cmd);
    });
  });

  const templates = can('command.run') ? workloadTemplates(item) : [];
  els.wlTemplates.innerHTML = templates
    .map((t, i) => `<button class="btn btn-sm" data-wl-tpl="${i}" type="button">${esc(t.label)}</button>`)
    .join('');
  els.wlTemplates.querySelectorAll('[data-wl-tpl]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const tpl = templates[Number(btn.dataset.wlTpl)];
      if (!tpl) return;
      els.wlCmdInput.value = tpl.cmd;
      els.wlCmdInput.focus();
      try {
        els.wlCmdInput.setSelectionRange(els.wlCmdInput.value.length, els.wlCmdInput.value.length);
      } catch {}
    });
  });
  const canRun = can('command.run');
  els.wlCmdLabel.classList.toggle('hidden', !canRun);
  els.wlTemplates.classList.toggle('hidden', !canRun);
  els.wlCmdForm.classList.toggle('hidden', !canRun);
  els.wlOutputHead.classList.toggle('hidden', !canRun);
  els.wlOutput.classList.toggle('hidden', !canRun);
}

function composeProjectsForSelected() {
  const groups = new Map();
  for (const c of state.workloads.docker || []) {
    const project = c.compose_project;
    if (!project) continue;
    if (!groups.has(project)) {
      groups.set(project, {
        project,
        workdir: c.compose_workdir || '',
        config: c.compose_config || '',
        total: 0,
        running: 0,
      });
    }
    const g = groups.get(project);
    g.total += 1;
    if (String(c.state || '').toLowerCase() === 'running') g.running += 1;
    if (!g.workdir && c.compose_workdir) g.workdir = c.compose_workdir;
    if (!g.config && c.compose_config) g.config = c.compose_config;
  }
  return [...groups.values()].sort((a, b) => a.project.localeCompare(b.project));
}

function renderComposeStacks() {
  if (!els.composeStacks) return;
  const st = state.selected ? statusFor(state.selected) : null;
  if (state.workloadTab !== 'docker' || (st && !st.ok)) {
    els.composeStacks.classList.add('hidden');
    els.composeStacks.innerHTML = '';
    return;
  }
  const stacks = composeProjectsForSelected();
  if (!stacks.length) {
    els.composeStacks.classList.add('hidden');
    els.composeStacks.innerHTML = '';
    return;
  }
  els.composeStacks.classList.remove('hidden');
  const canManage = can('workloads.manage');
  const canLogs = can('logs.view');
  const busy = state.wlActionRunning || !canManage ? ' disabled' : '';
  let html = `<div class="compose-stacks-title">Compose stacks · ${stacks.length}</div>`;
  for (const s of stacks) {
    const ok = s.running === s.total && s.total > 0;
    const cls = ok ? 'online' : s.running > 0 ? 'unknown' : 'offline';
    const manageBtns = canManage
      ? `<button class="btn btn-sm" type="button" data-stack-action="up"${busy}>Up -d</button>
          <button class="btn btn-sm" type="button" data-stack-action="restart"${busy}>Restart</button>
          <button class="btn btn-sm" type="button" data-stack-action="stop"${busy}>Stop</button>
          <button class="btn btn-sm" type="button" data-stack-action="down"${busy}>Down</button>
          <button class="btn btn-sm" type="button" data-stack-action="pull_up"${busy}>Pull &amp; update</button>`
      : '';
    const logBtn = canLogs ? `<button class="btn btn-sm" type="button" data-stack-action="logs"${state.wlActionRunning ? ' disabled' : ''}>Logs</button>` : '';
    html += `
      <div class="compose-stack" data-stack-project="${esc(s.project)}">
        <span class="dot ${cls}"></span>
        <div class="compose-stack-main">
          <div class="compose-stack-name">${esc(s.project)} <span class="tag">${s.running}/${s.total} running</span></div>
          <div class="compose-stack-sub mono">${esc(s.workdir || s.config || 'compose project')}</div>
        </div>
        <div class="compose-stack-actions">
          ${manageBtns}${logBtn}
        </div>
      </div>`;
  }
  els.composeStacks.innerHTML = html;
  els.composeStacks.querySelectorAll('[data-stack-action]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const card = btn.closest('[data-stack-project]');
      if (!card) return;
      const project = card.dataset.stackProject;
      const action = btn.dataset.stackAction;
      if (action === 'logs') {
        openLogModal('compose', project, { label: `stack ${project}`, subtitle: 'compose project' });
        return;
      }
      if (!can('workloads.manage')) return toast('Permission denied: workloads.manage required.', true);
      const labels = {
        up: 'Start stack',
        restart: 'Restart stack',
        stop: 'Stop stack',
        down: 'Stop and remove stack (down)',
        pull_up: 'Pull images and recreate stack',
      };
      const label = labels[action] || action;
      if (action !== 'up' && !window.confirm(`${label} "${project}" on ${state.selected}?`)) return;
      runWorkloadAction('compose', action, { project, label: `${label} · ${project}` });
    });
  });
}

function renderBulkActions() {
  if (!els.bulkActions) return;
  if (!can('workloads.manage')) {
    els.bulkActions.innerHTML = '';
    return;
  }
  const sid = state.selected ? String(state.selected) : '';
  if (!sid) {
    els.bulkActions.innerHTML = '';
    return;
  }
  const st = statusFor(sid);
  const offline = st && !st.ok;
  const dis = offline || state.wlActionRunning ? ' disabled' : '';
  const btn = (kind, action, label, confirm = false) =>
    `<button class="btn btn-sm" type="button" data-bulk-kind="${kind}" data-bulk-action="${action}" data-bulk-label="${esc(label)}"${confirm ? ' data-confirm="1"' : ''}${dis}>${esc(label)}</button>`;
  let html = '<span class="bulk-label">Bulk</span>';
  if (state.workloadTab === 'services') {
    html += btn('bulk', 'services_failed_start', 'Start failed services');
    html += btn('bulk', 'services_failed_restart', 'Restart failed services', true);
  } else {
    html += btn('bulk', 'docker_start_stopped', 'Start stopped containers');
    html += btn('bulk', 'docker_restart_all', 'Restart all containers', true);
    html += btn('bulk', 'docker_stop_all', 'Stop all running', true);
  }
  html += '<span class="bulk-label" style="margin-left:6px">Maintenance</span>';
  html += btn('maintenance', 'docker_df', 'Docker disk usage');
  html += btn('maintenance', 'docker_prune_containers', 'Prune stopped containers', true);
  html += btn('maintenance', 'docker_prune_images', 'Prune unused images', true);
  html += btn('maintenance', 'journal_vacuum', 'Vacuum journal 7d', true);
  els.bulkActions.innerHTML = html;
  els.bulkActions.querySelectorAll('[data-bulk-action]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const kind = btn.dataset.bulkKind;
      const action = btn.dataset.bulkAction;
      const label = btn.dataset.bulkLabel || action;
      if (btn.dataset.confirm && !window.confirm(`Run "${label}" on ${sid}?`)) return;
      runWorkloadAction(kind, action, { label });
    });
  });
}

function showWorkloadActionResult(text, failed = false) {
  if (!els.workloadActionResult) return;
  els.workloadActionResult.classList.remove('hidden');
  els.workloadActionResult.textContent = text;
  els.workloadActionResult.classList.toggle('has-error', !!failed);
}

async function runWorkloadAction(kind, action, extra = {}) {
  if (!can('workloads.manage')) return toast('Permission denied: workloads.manage required.', true);
  const sid = state.selected ? String(state.selected) : '';
  if (!sid) return;
  if (state.wlActionRunning) return toast('Another workload action is still running.', true);
  const label = extra.label || action;
  state.wlActionRunning = true;
  renderWorkloads();
  showWorkloadActionResult(`$ ${label}\n\nrunning…`);
  const payload = { id: sid, kind, action, timeout: 180 };
  if (extra.name) payload.name = extra.name;
  if (extra.project) payload.project = extra.project;
  try {
    const data = await api('/api/workloads/action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const res = data.result || {};
    let out = `$ ${label}\n`;
    if (res.stdout) out += res.stdout + (res.stdout.endsWith('\n') ? '' : '\n');
    if (res.stderr) {
      if (res.stdout) out += '\n';
      out += `[stderr]\n${res.stderr}${res.stderr.endsWith('\n') ? '' : '\n'}`;
    }
    if (!res.stdout && !res.stderr) out += res.ok ? '(no output)\n' : '[command failed with no output]\n';
    if (res.affected && res.affected.length) out += `\n[affected: ${res.affected.join(', ')}]\n`;
    out += `[exit ${res.exit_code} · ${res.duration_ms} ms]`;
    showWorkloadActionResult(out, !res.ok);
    if (res.ok) {
      const n = (res.affected || []).length;
      toast(n ? `${label} completed (${n} target${n === 1 ? '' : 's'})` : `${label} completed`);
    } else {
      toast(`${label} exited with code ${res.exit_code}`, true);
    }
    if (state.selected === sid) {
      setTimeout(() => {
        if (state.selected !== sid) return;
        loadWorkloads(true, sid);
        refreshStatus(true, sid);
        loadInsights(sid, true);
        refreshAlerts();
        refreshDomains();
      }, 900);
    }
  } catch (err) {
    showWorkloadActionResult(`$ ${label}\n\n[local error] ${err.message}`, true);
    toast(`${label} failed: ${err.message}`, true);
  } finally {
    state.wlActionRunning = false;
    renderWorkloads();
  }
}

function renderWorkloads() {
  if (!els.workloadList) return;
  renderWorkloadsMeta();
  renderBulkActions();
  renderComposeStacks();
  renderWorkloadList();
  renderWorkloadDetail();
}

async function loadWorkloads(force = false, sid = null) {
  if (!can('workloads.view')) return;
  sid = String(sid || state.selected || '');
  if (!sid) return;
  if (state.workloadsLoading && state.workloadServer === sid && !force) return;
  const switching = state.workloadServer !== sid;
  state.workloadsLoading = true;
  state.workloadServer = sid;
  els.scanWorkloadsBtn.disabled = true;
  if (state.selected === sid) renderWorkloadsMeta();
  try {
    const data = await api(`/api/workloads?id=${encodeURIComponent(sid)}${force ? '&refresh=1' : ''}`);
    if (state.selected !== sid) return;
    state.workloads = {
      services: data.services || [],
      docker: data.docker || [],
      scanned: data.scanned || [],
      skipped: data.skipped || [],
      errors: data.errors || {},
      docker_error: data.docker_error || null,
      docker_installed: data.docker_installed,
      docker_mode: data.docker_mode || '',
      scanned_at: data.scanned_at || null,
    };
    if (switching) {
      state.selectedWorkloadKey = '';
      els.wlCmdInput.value = '';
      els.wlCmdMeta.textContent = '';
      writeWlOutput('No command run yet.');
    } else if (state.selectedWorkloadKey && !selectedWorkload()) {
      state.selectedWorkloadKey = '';
    }
    const pending = state.pendingWorkload;
    if (pending && pending.server === sid && state.selected === sid) {
      state.pendingWorkload = null;
      state.workloadTab = pending.type === 'service' ? 'services' : 'docker';
      const list = workloadsForTab();
      const match = list.find((w) => w.name === pending.name);
      state.selectedWorkloadKey = match ? workloadKey(state.workloadTab, match) : '';
    }
  } catch (err) {
    if (state.selected === sid) {
      state.workloads.errors = { [sid]: err.message };
      toast(`Workload scan failed: ${err.message}`, true);
    }
  } finally {
    state.workloadsLoading = false;
    els.scanWorkloadsBtn.disabled = false;
    if (state.selected === sid) renderWorkloads();
  }
}

async function runWorkloadCommand(rawCmd) {
  if (!can('command.run')) return toast('Permission denied: command.run required.', true);
  const item = selectedWorkload();
  if (!item) return toast('Select a service or container first.', true);
  const cmd = String(rawCmd || '').trim();
  if (!cmd) return toast('Choose or type a command first.', true);
  if (state.wlRunning) return toast('A workload command is already running.', true);

  state.wlRunning = true;
  els.wlRunBtn.disabled = true;
  els.wlCmdInput.value = cmd;
  els.wlCmdMeta.textContent = 'running…';
  writeWlOutput(`$ ${cmd}\n\n`);

  try {
    const res = await api('/api/exec', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: item.server, command: cmd, timeout: 120 }),
    });
    let out = `$ ${cmd}\n`;
    if (res.stdout) out += res.stdout + (res.stdout.endsWith('\n') ? '' : '\n');
    if (res.stderr) {
      if (res.stdout) out += '\n';
      out += `[stderr]\n${res.stderr}${res.stderr.endsWith('\n') ? '' : '\n'}`;
    }
    if (!res.stdout && !res.stderr) out += res.ok ? '(no output)\n' : '';
    out += `\n[exit ${res.exit_code} · ${res.duration_ms} ms]`;
    writeWlOutput(out, !res.ok);
    els.wlCmdMeta.textContent = res.ok ? `ok · ${res.duration_ms} ms` : `exit ${res.exit_code} · ${res.duration_ms} ms`;
    if (!res.ok) toast(`Command exited with code ${res.exit_code}`, true);
    if (/(systemctl\s+(start|stop|restart|reload|enable|disable)|docker\s+(start|stop|restart)|docker compose\s+.*\b(up|down|restart|start|stop)\b)/.test(cmd)) {
      setTimeout(() => {
        if (state.selected === item.server) {
          loadWorkloads(true, item.server);
          refreshDomains();
        }
      }, 1500);
    }
  } catch (err) {
    writeWlOutput(`$ ${cmd}\n\n[local error] ${err.message}`, true);
    els.wlCmdMeta.textContent = 'failed';
    toast(err.message, true);
  } finally {
    state.wlRunning = false;
    els.wlRunBtn.disabled = false;
  }
}

// ---------- events & init ----------
function bindEvents() {
  if (els.themeToggle) els.themeToggle.addEventListener('click', toggleTheme);
  if (els.authThemeToggle) els.authThemeToggle.addEventListener('click', toggleTheme);
  updateThemeUI();
  els.search.addEventListener('input', () => {
    state.filter = els.search.value;
    renderServerList();
    renderOverview();
  });
  els.hideOfflineBtn.addEventListener('click', () => {
    state.hideOffline = !state.hideOffline;
    localStorage.setItem('opsdeck.hideOffline', state.hideOffline ? '1' : '0');
    renderServerList();
    renderOverview();
  });
  if (els.groupScopeSelect) {
    els.groupScopeSelect.addEventListener('change', () => setOnlyGroup(els.groupScopeSelect.value));
  }
  if (els.hiddenGroupsBar) {
    els.hiddenGroupsBar.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-group-unhide]');
      if (btn) setGroupHidden(btn.dataset.groupUnhide, false);
    });
  }

  els.refreshBtn.addEventListener('click', () => refreshStatus(true));
  els.checkOneBtn.addEventListener('click', () => {
    if (state.selected) refreshStatus(true, state.selected);
  });
  els.showOverviewBtn.addEventListener('click', showOverview);
  els.clearHistoryBtn.addEventListener('click', clearSelectedChartHistory);
  els.tabServices.addEventListener('click', () => {
    if (state.workloadTab === 'services') return;
    state.workloadTab = 'services';
    state.selectedWorkloadKey = '';
    els.wlCmdInput.value = '';
    els.wlCmdMeta.textContent = '';
    writeWlOutput('No command run yet.');
    renderWorkloads();
  });
  els.tabDocker.addEventListener('click', () => {
    if (state.workloadTab === 'docker') return;
    state.workloadTab = 'docker';
    state.selectedWorkloadKey = '';
    els.wlCmdInput.value = '';
    els.wlCmdMeta.textContent = '';
    writeWlOutput('No command run yet.');
    renderWorkloads();
  });
  els.workloadSearch.addEventListener('input', () => {
    state.workloadFilter = els.workloadSearch.value;
    renderWorkloadList();
  });
  els.scanWorkloadsBtn.addEventListener('click', () => {
    if (!state.selected) return;
    const sid = state.selected;
    loadWorkloads(true, sid).then(() => {
      refreshAlerts();
      refreshDomains();
    });
  });
  els.wlCmdForm.addEventListener('submit', (e) => {
    e.preventDefault();
    runWorkloadCommand(els.wlCmdInput.value);
  });

  // alerts & thresholds
  els.alertsBtn.addEventListener('click', async () => {
    const visible = !els.alertsPanel.classList.contains('hidden');
    if (visible) {
      state.alertsVisible = false;
      state.alertsDismissed = true;
    } else {
      state.alertsVisible = true;
      state.alertsDismissed = false;
      if (!state.alerts.evaluated_at) await refreshAlerts();
    }
    renderAlerts();
  });
  els.dismissAlertsBtn.addEventListener('click', () => {
    state.alertsVisible = false;
    state.alertsDismissed = true;
    renderAlerts();
  });
  els.alertSettingsBtn.addEventListener('click', async () => {
    if (!state.alerts.config) await refreshAlerts();
    openAlertModal();
  });
  els.closeAlertModalBtn.addEventListener('click', closeAlertModal);
  els.cancelAlertBtn.addEventListener('click', closeAlertModal);
  els.alertForm.addEventListener('submit', submitAlertConfig);
  els.alertModal.addEventListener('click', (e) => {
    if (e.target === els.alertModal) closeAlertModal();
  });
  updateNotifyUI();
  els.notifyToggle.addEventListener('change', async () => {
    const want = els.notifyToggle.checked;
    await applyNotifyPreference(want);
  });
  if (els.accountNotifyToggle) {
    els.accountNotifyToggle.addEventListener('change', async () => {
      const want = els.accountNotifyToggle.checked;
      await applyNotifyPreference(want);
    });
  }
  if (els.accountNotifyTestBtn) {
    els.accountNotifyTestBtn.addEventListener('click', async () => {
      if (!state.notifyEnabled) {
        toast('Enable desktop notifications first.', true);
        return;
      }
      let permission = browserNotifyPermission();
      if (permission === 'unsupported') {
        toast('This browser does not support desktop notifications.', true);
        return;
      }
      if (permission !== 'granted') {
        try {
          permission = await Notification.requestPermission();
        } catch (err) {
          toast(`Could not request notification permission: ${err.message}`, true);
          updateNotifyUI();
          return;
        }
      }
      updateNotifyUI();
      if (permission !== 'granted') {
        toast('Notification permission was not granted by this browser.', true);
        return;
      }
      try {
        new Notification('OpsDeck · Test notification', {
          body: 'Desktop notifications are working for this browser.',
          tag: 'opsdeck-test',
        });
        if (els.accountNotifyStatus) {
          els.accountNotifyStatus.textContent = 'Test notification sent to this browser.';
          els.accountNotifyStatus.className = 'status-line ok';
        }
      } catch (err) {
        if (els.accountNotifyStatus) {
          els.accountNotifyStatus.textContent = `Could not show notification: ${err.message}`;
          els.accountNotifyStatus.className = 'status-line err';
        }
        toast(`Could not show notification: ${err.message}`, true);
      }
    });
  }

  // live logs modal
  els.closeLogBtn.addEventListener('click', closeLogModal);
  els.logModal.addEventListener('click', (e) => {
    if (e.target === els.logModal) closeLogModal();
  });
  els.logPauseBtn.addEventListener('click', toggleLogPause);
  els.logClearBtn.addEventListener('click', clearLogOutput);
  els.logReconnectBtn.addEventListener('click', () => {
    if (state.logSession) {
      state.logSession.pending = [];
      connectLogStream();
    }
  });
  els.logAutoScroll.addEventListener('change', () => {
    if (els.logAutoScroll.checked) els.logOutput.scrollTop = els.logOutput.scrollHeight;
  });

  // domain ports modal
  els.closeDomainModalBtn.addEventListener('click', closeDomainModal);
  els.closeDomainBtn.addEventListener('click', closeDomainModal);
  els.refreshDomainBtn.addEventListener('click', refreshDomainModal);
  els.domainModal.addEventListener('click', (e) => {
    if (e.target === els.domainModal) closeDomainModal();
  });

  // process kill from top CPU / memory consumers
  [els.cpuConsumers, els.memConsumers].forEach((container) => {
    if (!container) return;
    container.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-proc-kill]');
      if (!btn || !state.selected) return;
      const pid = btn.dataset.procKill;
      const name = btn.dataset.procName || 'process';
      if (!/^\d+$/.test(pid)) return;
      if (!window.confirm(`Send SIGTERM to PID ${pid} (${name}) on ${state.selected}?`)) return;
      try {
        await api('/api/exec', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id: state.selected, command: `kill -TERM ${pid}`, timeout: 15 }),
        });
        toast(`Sent SIGTERM to PID ${pid} (${name})`);
        setTimeout(() => {
          if (state.selected) loadInsights(String(state.selected), true);
        }, 1000);
      } catch (err) {
        toast(`Kill failed: ${err.message}`, true);
      }
    });
  });

  els.cmdForm.addEventListener('submit', (e) => {
    e.preventDefault();
    state.historyIndex = -1;
    runCommand(els.cmdInput.value);
  });

  els.cmdInput.addEventListener('keydown', (e) => {
    if (!state.history.length) return;
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      state.historyIndex = Math.min(state.historyIndex + 1, state.history.length - 1);
      els.cmdInput.value = state.history[state.historyIndex] || '';
      setTimeout(() => els.cmdInput.setSelectionRange(els.cmdInput.value.length, els.cmdInput.value.length), 0);
    } else if (e.key === 'ArrowDown' && state.historyIndex >= 0) {
      e.preventDefault();
      state.historyIndex -= 1;
      els.cmdInput.value = state.historyIndex >= 0 ? state.history[state.historyIndex] || '' : '';
    }
  });

  els.clearOutputBtn.addEventListener('click', () => {
    writeOutput('No command run yet.');
    els.cmdMeta.textContent = '';
  });

  els.uploadBtn.addEventListener('click', uploadFile);
  els.downloadBtn.addEventListener('click', downloadFile);

  els.keySelect.addEventListener('change', updateKeyPreview);
  els.customKey.addEventListener('input', updateKeyPreview);
  els.authorizeKeyBtn.addEventListener('click', authorizeKey);

  els.addServerBtn.addEventListener('click', () => openServerModal(null));
  els.editServerBtn.addEventListener('click', () => {
    if (!state.selected) return;
    const srv = serverById(state.selected);
    if (srv) openServerModal(srv);
  });
  els.closeAddModalBtn.addEventListener('click', closeAddModal);
  els.cancelAddBtn.addEventListener('click', closeAddModal);
  els.addServerForm.addEventListener('submit', submitAddServer);
  els.addModal.addEventListener('click', (e) => {
    if (e.target === els.addModal) closeAddModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (!els.domainModal.classList.contains('hidden')) closeDomainModal();
    else if (!els.logModal.classList.contains('hidden')) closeLogModal();
    else if (!els.alertModal.classList.contains('hidden')) closeAlertModal();
    else if (!els.addModal.classList.contains('hidden')) closeAddModal();
    else if (els.accountModal && !els.accountModal.classList.contains('hidden')) closeAccountModal();
    else if (els.adminModal && !els.adminModal.classList.contains('hidden')) closeAdminModal();
  });

  const mainScroller = document.querySelector('.main');
  const topbar = document.querySelector('.topbar');
  if (mainScroller && topbar) {
    const syncTopbar = () => topbar.classList.toggle('is-stuck', mainScroller.scrollTop > 8);
    mainScroller.addEventListener('scroll', syncTopbar, { passive: true });
    syncTopbar();
  }

  els.autoRefresh.addEventListener('change', () => {
    toast(els.autoRefresh.checked ? 'Auto-refresh enabled (30s)' : 'Auto-refresh paused');
  });
}

// ---------- authentication flow ----------
async function authFetch(url, options = {}) {
  const res = await fetch(url, options);
  const text = await res.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(text.slice(0, 300) || `HTTP ${res.status}`);
  }
  if (!res.ok || data.ok === false) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

function authPost(url, payload) {
  return authFetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload || {}),
  });
}

function showAuth(panel, options = {}) {
  state.auth.panel = panel;
  els.authScreen.classList.remove('hidden');
  const panels = {
    setup: els.setupPanel,
    login: els.loginPanel,
    'login-otp': els.loginOtpPanel,
    signup: els.signupPanel,
    'signup-otp': els.signupOtpPanel,
    'signup-pending': els.signupPendingPanel,
    'force-password': els.forcePasswordPanel,
  };
  Object.entries(panels).forEach(([key, el]) => {
    if (el) el.classList.toggle('hidden', key !== panel);
  });
  if (!options.keepNotice) {
    [els.loginOtpNotice, els.signupOtpNotice].forEach((el) => {
      if (el) { el.classList.add('hidden'); el.textContent = ''; el.classList.remove('dev'); }
    });
  }
  if (panel !== 'login-otp' && panel !== 'signup-otp') resetResendButtons();
  const focusMap = {
    setup: els.setupName,
    login: els.loginEmail,
    'login-otp': els.loginOtpCode,
    signup: els.signupName,
    'signup-otp': els.signupOtpCode,
    'signup-pending': els.signupPendingLoginBtn,
    'force-password': els.forceCurrent,
  };
  const target = focusMap[panel];
  if (target) setTimeout(() => { try { target.focus(); } catch {} }, 40);
}

function hideAuth() {
  state.auth.panel = null;
  els.authScreen.classList.add('hidden');
}

function resetResendButtons() {
  if (state.auth.resendTimer) {
    clearInterval(state.auth.resendTimer);
    state.auth.resendTimer = null;
  }
  [els.loginResendBtn, els.signupResendBtn].forEach((btn) => {
    if (!btn) return;
    btn.disabled = false;
    btn.textContent = 'Resend code';
  });
}

function startResendCooldown(btn) {
  if (!btn) return;
  if (state.auth.resendTimer) clearInterval(state.auth.resendTimer);
  [els.loginResendBtn, els.signupResendBtn].forEach((b) => {
    if (b && b !== btn) { b.disabled = true; b.textContent = 'Resend code'; }
  });
  const until = Date.now() + 20000;
  const tick = () => {
    const remaining = Math.ceil((until - Date.now()) / 1000);
    if (remaining <= 0) {
      clearInterval(state.auth.resendTimer);
      state.auth.resendTimer = null;
      [els.loginResendBtn, els.signupResendBtn].forEach((b) => {
        if (!b) return;
        b.disabled = false;
        b.textContent = 'Resend code';
      });
      return;
    }
    btn.disabled = true;
    btn.textContent = `Resend code (${remaining}s)`;
  };
  tick();
  state.auth.resendTimer = setInterval(tick, 1000);
}

function showOtpNotice(purpose, data, email) {
  const el = purpose === 'signup' ? els.signupOtpNotice : els.loginOtpNotice;
  if (!el) return;
  el.classList.remove('dev');
  if (data.dev_code) {
    el.textContent = `Development mode OTP: ${data.dev_code} — SMTP delivery is bypassed because OPSDECK_DEV_OTP is enabled.`;
    el.classList.add('dev');
  } else if (data.sent) {
    el.textContent = `Verification code sent to ${email}. Check your inbox and spam folder.`;
  } else if (data.configured === false) {
    el.textContent = 'Email delivery is not configured on this server. Ask an administrator to configure SMTP before signing in.';
  } else {
    el.textContent = `Verification code requested for ${email}.`;
  }
  el.classList.remove('hidden');
}

function updateOidcLoginUI() {
  const enabled = !!state.auth.oidcEnabled;
  if (els.oidcLoginBlock) els.oidcLoginBlock.classList.toggle('hidden', !enabled);
  if (els.oidcLoginBtn) {
    els.oidcLoginBtn.textContent = state.auth.oidcButtonLabel || 'Sign in with Keycloak';
    els.oidcLoginBtn.href = state.auth.oidcLoginUrl || '/api/auth/oidc/start';
  }
}

function syncAuthFromStatus(data) {
  state.auth.setupRequired = !!data.setup_required;
  state.auth.devOtp = !!data.dev_otp;
  state.auth.smtpConfigured = !!data.smtp_configured;
  state.auth.oidcEnabled = !!data.oidc_enabled;
  state.auth.oidcLoginUrl = data.oidc_login_url || '';
  state.auth.oidcButtonLabel = data.oidc_button_label || 'Sign in with Keycloak';
  updateOidcLoginUI();
  if (Array.isArray(data.permissions_catalog) && data.permissions_catalog.length) {
    state.auth.permissionsCatalog = data.permissions_catalog;
  }
  syncAuthUser(data.user || null);
}

async function refreshAuthStatus(options = {}) {
  const data = await authFetch('/api/auth/status');
  syncAuthFromStatus(data);
  if (data.setup_required) {
    showAuth('setup');
    return false;
  }
  if (!data.authenticated || !data.user) {
    if (!options.preservePanel) showAuth('login');
    return false;
  }
  if (data.user.must_change_password) {
    showAuth('force-password');
    return false;
  }
  hideAuth();
  await initDashboard();
  return true;
}

function onSessionExpired() {
  if (state.auth.panel) return;
  resetDashboardState();
  syncAuthUser(null);
  showAuth('login');
  toast('Your session expired. Sign in again.', true);
}

function resetDashboardState() {
  if (state.logSession) closeLogModal();
  clearTimeout(domainsPollTimer);
  domainsPollTimer = null;
  state.servers = [];
  state.statuses = {};
  state.selected = null;
  state.filter = '';
  if (els.search) els.search.value = '';
  state.credKeys = new Set();
  state.localKeys = [];
  state.editingId = null;
  state.workloads = { services: [], docker: [], scanned: [], skipped: [], errors: {}, scanned_at: null };
  state.workloadServer = null;
  state.selectedWorkloadKey = '';
  state.workloadFilter = '';
  if (els.workloadSearch) els.workloadSearch.value = '';
  state.insights = emptyInsights();
  state.insightsServer = null;
  state.insightsLoading = false;
  state.domains = {};
  state.expandedDomains.clear();
  state.domainModal = null;
  if (els.domainModal) els.domainModal.classList.add('hidden');
  state.alerts = { config: null, alerts: [], watchlist: [], evaluated_at: null };
  state.alertsVisible = false;
  state.alertsDismissed = false;
  state.alertsInitialized = false;
  state.seenAlertIds = new Set();
  state.pendingWorkload = null;
  state.wlActionRunning = false;
  state.running = false;
  state.refreshing = false;
  state.lastUpdated = null;
  closeAddModal();
  closeAlertModal();
  closeDomainModal();
  closeAdminModal();
  closeAccountModal();
}

async function doLogout() {
  try { await authFetch('/api/auth/logout', { method: 'POST' }); } catch {}
  resetResendButtons();
  state.auth.user = null;
  state.auth.authenticated = false;
  state.auth.permissions = [];
  state.auth.allowedServers = [];
  resetDashboardState();
  syncAuthUser(null);
  showAuth('login');
  toast('Signed out');
}

async function initDashboard() {
  resetDashboardState();
  syncAuthUser(state.auth.user);
  loadHistory();
  loadChartHistory();
  renderPresets();
  renderCharts();
  renderServerList();
  renderOverview();
  renderWatchlist();
  updateSelectionUI();
  applyPermissionsUI();

  let inv;
  try {
    inv = await api('/api/inventory');
    state.servers = inv.servers || [];
  } catch (err) {
    if (err.status === 401) return;
    const msg = err.status === 403
      ? 'You do not have permission to view servers (servers.view required).'
      : `Failed to load inventory: ${err.message}`;
    els.serverList.innerHTML = `<div class="empty-state">${esc(msg)}</div>`;
    els.overview.innerHTML = `<div class="empty-state">${esc(msg)}</div>`;
    els.summary.innerHTML = '<span class="dot unknown"></span><span>No server access</span>';
    if (err.status !== 403) toast(msg, true);
  }

  if (state.servers.length) {
    if (can('credentials.manage')) await refreshCredKeys();
    if (can('ssh.authorize')) {
      try {
        const keysData = await api('/api/keys');
        state.localKeys = keysData.keys || [];
      } catch {}
    }
  }

  renderSummary();
  renderServerList();
  renderOverview();
  renderWatchlist();
  updateSelectionUI();
  applyPermissionsUI();
  if (can('alerts.view')) refreshAlerts();

  const hash = decodeURIComponent(window.location.hash.replace(/^#/, ''));
  if (hash && serverById(hash)) selectServer(hash);

  if (can('status.view')) refreshStatus(false);
  else if (can('domains.view') && state.servers.length) refreshDomains();

  if (!state.auth.booted) {
    state.auth.booted = true;
    setInterval(() => {
      refreshSessionPermissions();
      autoRefreshTick();
    }, 30000);
    window.addEventListener('focus', refreshSessionPermissions);
  }
}

// ---------- account modal ----------
async function copyToClipboard(text) {
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {}
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.className = 'copy-helper';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } finally {
    ta.remove();
  }
  if (!ok) throw new Error('Clipboard is not available in this browser.');
}

function downloadTextFile(text, filename) {
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename || 'opsdeck-ssh-config.conf';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function setAccountConfigButtons(enabled) {
  [els.accountConfigCopyBtn, els.accountConfigDownloadBtn].forEach((btn) => {
    if (btn) btn.disabled = !enabled;
  });
}

async function loadAccountSshConfig() {
  const requestId = (state.accountConfig.requestId || 0) + 1;
  state.accountConfig.requestId = requestId;
  state.accountConfig.text = '';
  state.accountConfig.hostCount = 0;
  setAccountConfigButtons(false);
  if (els.accountSshConfig) els.accountSshConfig.textContent = 'Generating SSH config…';
  if (els.accountConfigMeta) els.accountConfigMeta.textContent = 'generating…';
  if (els.accountConfigStatus) {
    els.accountConfigStatus.textContent = '';
    els.accountConfigStatus.className = 'status-line';
  }
  try {
    const res = await api('/api/auth/ssh-config');
    if (requestId !== state.accountConfig.requestId) return;
    state.accountConfig.text = res.config || '';
    state.accountConfig.filename = res.filename || 'opsdeck-ssh-config.conf';
    state.accountConfig.hostCount = Number(res.host_count || 0);
    if (els.accountSshConfig) els.accountSshConfig.textContent = state.accountConfig.text;
    if (els.accountConfigMeta) {
      els.accountConfigMeta.textContent = `${state.accountConfig.hostCount} host${state.accountConfig.hostCount === 1 ? '' : 's'}`;
    }
    setAccountConfigButtons(!!state.accountConfig.text);
  } catch (err) {
    if (requestId !== state.accountConfig.requestId) return;
    if (els.accountSshConfig) els.accountSshConfig.textContent = `Could not generate SSH config: ${err.message}`;
    if (els.accountConfigMeta) els.accountConfigMeta.textContent = 'error';
    if (els.accountConfigStatus) {
      els.accountConfigStatus.textContent = err.message;
      els.accountConfigStatus.className = 'status-line err';
    }
  }
}

async function copyAccountSshConfig() {
  if (!state.accountConfig.text) return;
  try {
    await copyToClipboard(state.accountConfig.text);
    if (els.accountConfigStatus) {
      els.accountConfigStatus.textContent = 'SSH config copied to clipboard.';
      els.accountConfigStatus.className = 'status-line ok';
    }
    toast('SSH config copied');
  } catch (err) {
    if (els.accountConfigStatus) {
      els.accountConfigStatus.textContent = err.message;
      els.accountConfigStatus.className = 'status-line err';
    }
  }
}

function downloadAccountSshConfig() {
  if (!state.accountConfig.text) return;
  downloadTextFile(state.accountConfig.text, state.accountConfig.filename);
  if (els.accountConfigStatus) {
    els.accountConfigStatus.textContent = `Downloaded ${state.accountConfig.filename}.`;
    els.accountConfigStatus.className = 'status-line ok';
  }
}

const MAX_ACCOUNT_SSH_KEYS = 12;

function accountKeyCore(line) {
  const parts = String(line || '').trim().split(/\s+/);
  return parts.length >= 2 ? `${parts[0]} ${parts[1]}` : String(line || '').trim();
}

function accountKeyType(line) {
  const key = String(line || '').trim();
  if (!key) return '';
  const parts = key.split(/\s+/);
  const type = parts[0] || '';
  if (!/^(ssh-|ecdsa-sha2-|sk-ssh-|sk-ecdsa-)/.test(type)) return '';
  return type;
}

function accountKeyComment(line) {
  const key = String(line || '').trim();
  const parts = key.split(/\s+/, 3);
  return parts.length >= 3 ? parts[2] : '';
}

function accountInitialKeyEntries(u) {
  const entries = Array.isArray(u && u.ssh_key_entries) ? u.ssh_key_entries : [];
  let list;
  if (entries.length) {
    list = entries.map((e) => ({
      label: String((e && e.label) || ''),
      key: String((e && e.key) || ''),
      type: String((e && e.type) || ''),
      comment: String((e && e.comment) || ''),
      fingerprint: String((e && e.fingerprint) || ''),
    }));
  } else {
    const keys = Array.isArray(u && u.ssh_keys) ? u.ssh_keys : [];
    const labels = Array.isArray(u && u.ssh_key_labels) ? u.ssh_key_labels : [];
    list = keys.map((key, idx) => ({
      label: String(labels[idx] || ''),
      key: String(key || ''),
      type: accountKeyType(key),
      comment: accountKeyComment(key),
      fingerprint: '',
    }));
  }
  return list.map((item) => ({
    ...item,
    existing: true,
    savedKey: item.key,
    savedLabel: item.label,
  }));
}

function accountKeyIsChanged(item) {
  if (!item.existing) return true;
  return String(item.key || '').trim() !== String(item.savedKey || '').trim()
    || String(item.label || '').trim() !== String(item.savedLabel || '').trim();
}

function accountKeyMetaHtml(item, idx) {
  const key = String(item.key || '').trim();
  const changed = accountKeyIsChanged(item);
  if (!key) {
    return `<span class="key-meta-hint">Paste the public key from this computer (usually <span class="mono">~/.ssh/id_ed25519.pub</span>).</span>`;
  }
  const type = accountKeyType(key);
  if (!type) {
    return `<span class="key-meta-warn">Does not look like an OpenSSH public key — it should start with <span class="mono">ssh-ed25519</span>, <span class="mono">ssh-rsa</span>, or <span class="mono">ecdsa-sha2-…</span>.</span>`;
  }
  const comment = accountKeyComment(key);
  const fingerprint = !changed && item.fingerprint
    ? `<span class="key-fp mono" title="SHA256 fingerprint">${esc(item.fingerprint)}</span>`
    : (item.existing && changed ? '<span class="key-meta-hint">Fingerprint updates after save.</span>' : '');
  return `<span class="admin-chip">${esc(type)}</span>${comment ? `<span class="key-comment mono">${esc(comment)}</span>` : ''}${fingerprint}`;
}

function renderAccountKeys() {
  const draft = state.accountKeys.draft || [];
  if (!draft.length) {
    els.accountKeysList.innerHTML = `<div class="ssh-key-empty">
      <b>No SSH keys yet</b>
      <span class="muted tiny">Add a public key for each computer you use to connect to your servers.</span>
    </div>`;
  } else {
    els.accountKeysList.innerHTML = draft.map((item, idx) => {
      const changed = accountKeyIsChanged(item);
      const badge = item.existing
        ? (changed ? '<span class="key-badge changed">Unsaved changes</span>' : '<span class="key-badge saved">Saved</span>')
        : '<span class="key-badge new">New key</span>';
      const label = item.label ? item.label : `Computer ${idx + 1}`;
      return `<div class="ssh-key-card${changed ? ' edited' : ''}" data-key-index="${idx}">
        <div class="ssh-key-card-head">
          <div class="ssh-key-title">
            <span class="ssh-key-avatar" aria-hidden="true">${idx + 1}</span>
            <span class="ssh-key-name" data-key-title>${esc(label)}</span>
            ${badge}
          </div>
          <button class="btn btn-sm btn-ghost ssh-key-remove" type="button" data-key-action="remove" data-key-index="${idx}">Remove</button>
        </div>
        <div class="ssh-key-fields">
          <div class="form-field">
            <label for="accountKeyLabel${idx}">Device / computer name</label>
            <input id="accountKeyLabel${idx}" class="input" data-key-field="label" maxlength="80" autocomplete="off"
              placeholder="e.g. Work laptop, Home desktop" value="${esc(item.label || '')}">
          </div>
          <div class="form-field">
            <label for="accountKeyValue${idx}">Public key</label>
            <textarea id="accountKeyValue${idx}" class="input mono" data-key-field="key" rows="2" spellcheck="false"
              placeholder="ssh-ed25519 AAAA… you@laptop">${esc(item.key || '')}</textarea>
          </div>
        </div>
        <div class="ssh-key-meta" data-key-meta>${accountKeyMetaHtml(item, idx)}</div>
      </div>`;
    }).join('');
  }
  updateAccountKeysSummary();
}

function updateAccountKeysSummary() {
  const draft = state.accountKeys.draft || [];
  const original = (state.accountKeys.original || []).filter((item) => item.savedKey);
  const originalCores = new Set(original.map((item) => accountKeyCore(item.savedKey)));
  const filled = draft.filter((item) => String(item.key || '').trim());
  const draftCores = new Set(filled.map((item) => accountKeyCore(item.key)));
  const added = filled.filter((item) => !originalCores.has(accountKeyCore(item.key))).length;
  const removed = original.filter((item) => !draftCores.has(accountKeyCore(item.savedKey))).length;
  const renamed = draft.filter((item) => item.existing && draftCores.has(accountKeyCore(item.savedKey))
    && String(item.label || '').trim() !== String(item.savedLabel || '').trim()).length;
  const chunks = [];
  chunks.push(`<span class="key-count">${filled.length} of ${MAX_ACCOUNT_SSH_KEYS} key${filled.length === 1 ? '' : 's'}</span>`);
  if (added) chunks.push(`<span class="key-diff add">+${added} new</span>`);
  if (removed) chunks.push(`<span class="key-diff remove">−${removed} removed (revoked from servers on save)</span>`);
  if (renamed) chunks.push(`<span class="key-diff rename">${renamed} renamed</span>`);
  if (!added && !removed && !renamed && filled.length) chunks.push('<span class="key-diff none">no unsaved changes</span>');
  if (els.accountKeysSummary) els.accountKeysSummary.innerHTML = chunks.join('');
  if (els.accountAddKeyBtn) {
    const atLimit = draft.length >= MAX_ACCOUNT_SSH_KEYS;
    els.accountAddKeyBtn.disabled = atLimit;
    els.accountAddKeyBtn.textContent = atLimit ? `Limit reached (${MAX_ACCOUNT_SSH_KEYS})` : '+ Add another computer key';
  }
}

function syncAccountKeyCard(card, item, idx) {
  if (!card) return;
  const changed = accountKeyIsChanged(item);
  card.classList.toggle('edited', changed);
  const titleEl = card.querySelector('[data-key-title]');
  if (titleEl) titleEl.textContent = item.label || `Computer ${idx + 1}`;
  const badgeHost = card.querySelector('.ssh-key-title');
  if (badgeHost) {
    const badge = badgeHost.querySelector('.key-badge');
    if (badge) {
      badge.className = `key-badge ${item.existing ? (changed ? 'changed' : 'saved') : 'new'}`;
      badge.textContent = item.existing ? (changed ? 'Unsaved changes' : 'Saved') : 'New key';
    }
  }
  const metaEl = card.querySelector('[data-key-meta]');
  if (metaEl) metaEl.innerHTML = accountKeyMetaHtml(item, idx);
}

function openAccountModal() {
  const u = state.auth.user;
  if (!u) return;
  els.accountSubtitle.textContent = `${u.email} · ${u.role ? u.role.name : 'No role assigned'}`;
  els.accountIdentity.innerHTML = `
    <b>${esc(u.name || u.email)}</b>
    <span class="admin-chip">${esc(u.email)}</span>
    <span class="tag">${esc(u.role ? u.role.name : 'No role')}</span>
    <span class="tag ${u.all_servers ? 'ok' : ''}">${u.all_servers ? 'All servers' : `${(u.allowed_servers || []).length} server(s)`}</span>
    ${u.auth_provider === 'oidc' ? '<span class="tag">Keycloak / OIDC</span>' : ''}`;
  if (els.accountPasswordForm) {
    els.accountPasswordForm.classList.toggle('hidden', u.has_password === false);
  }
  state.accountKeys.draft = accountInitialKeyEntries(u);
  state.accountKeys.original = state.accountKeys.draft.map((item) => ({ ...item }));
  renderAccountKeys();
  els.accountKeysStatus.textContent = '';
  els.accountKeysStatus.className = 'status-line';
  if (els.accountNotifyStatus) {
    els.accountNotifyStatus.textContent = '';
    els.accountNotifyStatus.className = 'status-line';
  }
  updateNotifyUI();
  els.accountCurrent.value = '';
  els.accountNew.value = '';
  els.accountConfirm.value = '';
  els.accountPasswordStatus.textContent = '';
  els.accountPasswordStatus.className = 'status-line';
  els.accountModal.classList.remove('hidden');
  loadAccountSshConfig();
}

function closeAccountModal() {
  if (els.accountModal) els.accountModal.classList.add('hidden');
}

function addAccountKeyCard() {
  const draft = state.accountKeys.draft;
  if (draft.length >= MAX_ACCOUNT_SSH_KEYS) {
    els.accountKeysStatus.textContent = `You can store up to ${MAX_ACCOUNT_SSH_KEYS} SSH keys.`;
    els.accountKeysStatus.className = 'status-line err';
    return;
  }
  draft.push({
    label: '',
    key: '',
    type: '',
    comment: '',
    fingerprint: '',
    existing: false,
    savedKey: '',
    savedLabel: '',
  });
  renderAccountKeys();
  const cards = els.accountKeysList.querySelectorAll('.ssh-key-card');
  const last = cards[cards.length - 1];
  if (last) {
    last.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    const labelInput = last.querySelector('[data-key-field="label"]');
    if (labelInput) labelInput.focus();
  }
}

async function submitAccountKeys(e) {
  e.preventDefault();
  els.accountKeysStatus.textContent = '';
  els.accountKeysStatus.className = 'status-line';
  const entries = (state.accountKeys.draft || [])
    .map((item) => ({ label: String(item.label || '').trim(), key: String(item.key || '').trim() }))
    .filter((item) => item.key);
  if (!entries.length) {
    els.accountKeysStatus.textContent = 'Add at least one SSH public key before saving.';
    els.accountKeysStatus.className = 'status-line err';
    return;
  }
  if (entries.length > MAX_ACCOUNT_SSH_KEYS) {
    els.accountKeysStatus.textContent = `At most ${MAX_ACCOUNT_SSH_KEYS} SSH keys can be stored per account.`;
    els.accountKeysStatus.className = 'status-line err';
    return;
  }
  els.accountKeysBtn.disabled = true;
  try {
    const res = await authPost('/api/auth/keys', { ssh_key_entries: entries });
    if (res.user) {
      syncAuthUser(res.user);
      state.auth.user = res.user;
      state.accountKeys.draft = accountInitialKeyEntries(res.user);
      state.accountKeys.original = state.accountKeys.draft.map((item) => ({ ...item }));
      renderAccountKeys();
    }
    const prov = res.provisioning || [];
    const revs = res.revocations || [];
    const failed = prov.filter((p) => p.status === 'failed' || p.status === 'skipped');
    const failedRevs = revs.filter((p) => p.status === 'failed');
    const parts = [`Saved ${entries.length} key${entries.length === 1 ? '' : 's'}.`];
    if (prov.length) parts.push(`Installing keys on ${prov.length} accessible server(s) in the background.`);
    if (revs.length) parts.push(`Removing deleted keys from ${revs.length} server(s) in the background.`);
    if (failed.length) parts.push(`Provisioning failed on: ${failed.map((p) => p.server_id).join(', ')}.`);
    if (failedRevs.length) parts.push(`Key removal failed on: ${failedRevs.map((p) => p.server_id).join(', ')}.`);
    const hasError = failed.length > 0 || failedRevs.length > 0;
    els.accountKeysStatus.textContent = parts.join(' ');
    els.accountKeysStatus.className = `status-line ${hasError ? 'err' : 'ok'}`;
    loadAccountSshConfig();
    toast(hasError ? 'Keys saved (some server sync failed)' : 'SSH keys synced', hasError);
  } catch (err) {
    els.accountKeysStatus.textContent = err.message;
    els.accountKeysStatus.className = 'status-line err';
  } finally {
    els.accountKeysBtn.disabled = false;
  }
}

async function submitAccountPassword(e) {
  e.preventDefault();
  els.accountPasswordStatus.textContent = '';
  els.accountPasswordStatus.className = 'status-line';
  const current = els.accountCurrent.value;
  const next = els.accountNew.value;
  if (next !== els.accountConfirm.value) {
    els.accountPasswordStatus.textContent = 'New passwords do not match.';
    els.accountPasswordStatus.className = 'status-line err';
    return;
  }
  els.accountPasswordBtn.disabled = true;
  try {
    const res = await authPost('/api/auth/change-password', {
      current_password: current,
      new_password: next,
    });
    if (res.user) {
      syncAuthUser(res.user);
      state.auth.user = res.user;
    }
    els.accountCurrent.value = '';
    els.accountNew.value = '';
    els.accountConfirm.value = '';
    els.accountPasswordStatus.textContent = 'Password updated.';
    els.accountPasswordStatus.className = 'status-line ok';
    toast('Password updated');
  } catch (err) {
    els.accountPasswordStatus.textContent = err.message;
    els.accountPasswordStatus.className = 'status-line err';
  } finally {
    els.accountPasswordBtn.disabled = false;
  }
}

// ---------- admin modal ----------
function adminAvailableTabs() {
  const tabs = [];
  if (can('users.manage')) tabs.push({ key: 'users', label: 'Users' });
  if (canAny('roles.manage', 'users.manage')) tabs.push({ key: 'roles', label: 'Roles' });
  if (can('settings.manage')) tabs.push({ key: 'smtp', label: 'Email / SMTP' });
  if (can('audit.view')) tabs.push({ key: 'audit', label: 'Audit log' });
  return tabs;
}

function renderAdminTabs() {
  const tabs = adminAvailableTabs();
  if (els.adminFootNote) {
    els.adminFootNote.textContent = can('roles.manage') || can('users.manage')
      ? 'Changes are audit-logged.'
      : 'Some tabs are read-only for your role.';
  }
  els.adminTabs.innerHTML = tabs
    .map((t) => `<button class="admin-tab${t.key === state.admin.tab ? ' active' : ''}" data-admin-tab="${t.key}" type="button">${esc(t.label)}</button>`)
    .join('');
}

async function openAdminModal(tab = null) {
  const tabs = adminAvailableTabs();
  if (!tabs.length) return toast('No admin permissions on this account.', true);
  if (tab && tabs.some((t) => t.key === tab)) state.admin.tab = tab;
  else if (!tabs.some((t) => t.key === state.admin.tab)) state.admin.tab = tabs[0].key;
  state.admin.error = '';
  state.admin.notice = '';
  els.adminModal.classList.remove('hidden');
  renderAdminTabs();
  await loadAdminTab();
}

function closeAdminModal() {
  clearTimeout(state.admin.pollTimer);
  state.admin.pollTimer = null;
  if (els.adminModal) els.adminModal.classList.add('hidden');
}

function adminErrorHtml() {
  let html = '';
  if (state.admin.error) html += `<div class="admin-error">${esc(state.admin.error)}</div>`;
  if (state.admin.notice) html += `<div class="admin-notice ok">${esc(state.admin.notice)}</div>`;
  return html;
}

async function loadAdminTab() {
  const tab = state.admin.tab;
  state.admin.error = '';
  try {
    if (tab === 'users') {
      const reqs = [api('/api/admin/users')];
      if (canAny('roles.manage', 'users.manage')) reqs.push(api('/api/admin/roles'));
      const [usersRes, rolesRes] = await Promise.all(reqs);
      state.admin.users = usersRes.users || [];
      if (rolesRes) state.admin.roles = rolesRes.roles || [];
      if (Array.isArray(usersRes.permissions_catalog) && usersRes.permissions_catalog.length) {
        state.auth.permissionsCatalog = usersRes.permissions_catalog;
      }
    } else if (tab === 'roles') {
      const rolesRes = await api('/api/admin/roles');
      state.admin.roles = rolesRes.roles || [];
      if (Array.isArray(rolesRes.permissions_catalog) && rolesRes.permissions_catalog.length) {
        state.auth.permissionsCatalog = rolesRes.permissions_catalog;
      }
    } else if (tab === 'smtp') {
      const settings = await api('/api/admin/settings');
      state.admin.smtp = settings.smtp || {};
    } else if (tab === 'audit') {
      const audit = await api('/api/admin/audit?limit=300');
      state.admin.audit = audit.entries || [];
    }
  } catch (err) {
    if (err.status === 401) return;
    state.admin.error = err.message;
  }
  renderAdminBody();
}

function scheduleAdminUsersPoll() {
  clearTimeout(state.admin.pollTimer);
  state.admin.pollTimer = null;
  const running = (state.admin.users || []).some((u) =>
    (u.provisioning || []).some((p) => p.status === 'queued' || p.status === 'running') ||
    (u.revocations || []).some((p) => p.status === 'queued' || p.status === 'running')
  );
  if (!running || state.admin.tab !== 'users' || !can('users.manage')) return;
  state.admin.pollTimer = setTimeout(async () => {
    if (els.adminModal.classList.contains('hidden') || state.admin.tab !== 'users') return;
    try {
      const data = await api('/api/admin/users');
      state.admin.users = data.users || [];
      if (!state.admin.userFormOpen) renderAdminBody();
    } catch {}
    scheduleAdminUsersPoll();
  }, 3000);
}

function formatTs(ts) {
  return ts ? new Date(ts * 1000).toLocaleString() : '—';
}

function statusPill(status) {
  const cls = status === 'active' ? 'ok' : status === 'pending_approval' ? 'warning' : status === 'disabled' ? 'critical' : 'neutral';
  return `<span class="pill ${cls}">${esc(status || 'unknown')}</span>`;
}

function keySummaryChips(user) {
  const count = Number((user && user.ssh_key_count) || 0);
  if (!count) return '<span class="admin-chip">no SSH keys</span>';
  return `<span class="admin-chip" title="SSH public keys are private to each user; only the owner can view them.">${count} SSH key${count === 1 ? '' : 's'} configured (hidden)</span>`;
}

function provisioningHtml(list) {
  const entries = Array.isArray(list) ? list : [];
  if (!entries.length) return '';
  return `<div class="provision-row"><span class="muted tiny">Key provisioning:</span>${entries.map((p) => {
    const status = p.status || 'unknown';
    const cls = status === 'ok' ? 'ok' : (status === 'failed' ? 'failed' : 'running');
    const title = p.errors && p.errors.length ? p.errors.join('; ') : `keys ${p.keys_authorized || 0} installed, ${p.keys_already || 0} already present`;
    const count = p.keys_total ? ` (${(p.keys_authorized || 0) + (p.keys_already || 0)}/${p.keys_total})` : '';
    return `<span class="provision-chip ${cls}" title="${esc(title)}">${esc(p.server_id)}: ${esc(status)}${esc(count)}</span>`;
  }).join('')}</div>`;
}

function revocationHtml(list) {
  const entries = Array.isArray(list) ? list : [];
  if (!entries.length) return '';
  return `<div class="provision-row"><span class="muted tiny">Key removal:</span>${entries.map((p) => {
    const status = p.status || 'unknown';
    const cls = (status === 'removed' || status === 'not_found')
      ? 'ok'
      : (status === 'failed')
        ? 'failed'
        : (status === 'kept_shared' || status === 'skipped')
          ? 'skipped'
          : 'running';
    const label = status === 'removed' && p.keys_removed
      ? `removed (${p.keys_removed})`
      : status;
    const title = p.errors && p.errors.length
      ? p.errors.join('; ')
      : (p.detail || status);
    return `<span class="provision-chip ${cls}" title="${esc(title)}">${esc(p.server_id)}: ${esc(label)}</span>`;
  }).join('')}</div>`;
}

function hasFailedRevocations(u) {
  return Array.isArray(u && u.revocations) && u.revocations.some((p) => p.status === 'failed');
}

function invalidateAdminSshConfigs() {
  state.admin.configCache = {};
  state.admin.configOpenId = null;
}

function adminConfigEntry(uid) {
  const cache = state.admin.configCache || {};
  return cache[String(uid)] || null;
}

function adminUserSshConfigHtml(u) {
  if (Number(state.admin.configOpenId) !== Number(u.id)) return '';
  const entry = adminConfigEntry(u.id);
  if (!entry || entry.loading) {
    return `<div class="ssh-config-panel"><div class="muted tiny">Generating SSH config for ${esc(u.email)}…</div></div>`;
  }
  if (entry.error) {
    return `<div class="ssh-config-panel"><div class="admin-error">${esc(entry.error)}</div></div>`;
  }
  return `<div class="ssh-config-panel">
    <div class="ssh-config-head">
      <span class="muted tiny">SSH config for ${esc(u.email)} · ${Number(entry.host_count || 0)} host(s) · ${esc(entry.filename || 'ssh_config')}</span>
      <span class="config-actions">
        <button class="btn btn-sm btn-ghost" type="button" data-admin-action="user-config-copy" data-user-id="${u.id}">Copy</button>
        <button class="btn btn-sm btn-ghost" type="button" data-admin-action="user-config-download" data-user-id="${u.id}">Download</button>
      </span>
    </div>
    <pre class="ssh-config-pre mono">${esc(entry.config || '')}</pre>
  </div>`;
}

async function fetchAdminUserSshConfig(uid) {
  const key = String(uid);
  state.admin.configCache = state.admin.configCache || {};
  state.admin.configCache[key] = { loading: true, error: '', config: '', filename: '', host_count: 0 };
  if (state.admin.tab === 'users') renderAdminBody();
  try {
    const res = await api(`/api/admin/users/ssh-config?id=${encodeURIComponent(uid)}`);
    state.admin.configCache[key] = {
      loading: false,
      error: '',
      config: res.config || '',
      filename: res.filename || 'opsdeck-ssh-config.conf',
      host_count: Number(res.host_count || 0),
    };
  } catch (err) {
    state.admin.configCache[key] = { loading: false, error: err.message, config: '', filename: '', host_count: 0 };
  }
  if (Number(state.admin.configOpenId) === Number(uid) && state.admin.tab === 'users') renderAdminBody();
}

function renderUsersTabHtml() {
  const roles = state.admin.roles || [];
  const editingUser = state.admin.editingUserId
    ? (state.admin.users || []).find((u) => Number(u.id) === Number(state.admin.editingUserId))
    : null;
  let html = '';
  if (state.admin.lastTemp) {
    html += `<div class="admin-notice">
      Temporary password for <code>${esc(state.admin.lastTemp.email)}</code>: <code>${esc(state.admin.lastTemp.password)}</code><br>
      Share it securely. The user must change it on first sign-in.
      <button class="link-btn" type="button" data-admin-action="dismiss-temp">dismiss</button>
    </div>`;
  }
  if (state.admin.userFormOpen) {
    const isEdit = !!editingUser;
    const u = editingUser || {};
    const roleOptions = '<option value="">— No role —</option>' + roles.map((r) => {
      const perms = Array.isArray(r.effective_permissions) ? r.effective_permissions : (Array.isArray(r.permissions) ? r.permissions : []);
      const all = perms.includes('*') ? ' data-all="1"' : '';
      return `<option value="${r.id}"${all}${Number(u.role_id || (u.role && u.role.id) || 0) === Number(r.id) ? ' selected' : ''}>${esc(r.name)}</option>`;
    }).join('');
    const statuses = ['active', 'pending_approval', 'pending', 'disabled'];
    const currentStatus = u.status || 'active';
    const statusOptions = statuses.map((s) => `<option value="${s}"${s === currentStatus ? ' selected' : ''}>${esc(s)}</option>`).join('');
    const allServers = state.servers || [];
    const checkedServers = new Set(u.all_servers ? allServers.map((s) => String(s.id)) : (u.allowed_servers || []).map(String));
    const serverGroups = [...new Set(allServers.map((srv) => String(srv.group || '').trim() || 'Servers'))].sort((a, b) => a.localeCompare(b));
    const groupOptions = serverGroups.map((g) => `<option value="${esc(g)}">${esc(g)}</option>`).join('');
    const serverCards = allServers.map((srv) => {
      const sid = String(srv.id);
      const group = String(srv.group || '').trim() || 'Servers';
      const checked = checkedServers.has(sid);
      const port = Number(srv.port || 22);
      const hostMeta = `${srv.user || 'root'}@${srv.host || 'unknown host'}${port !== 22 ? `:${port}` : ''}`;
      const search = [srv.id, srv.label, srv.host, srv.user, group, srv.port, srv.proxy_jump]
        .filter((v) => v !== undefined && v !== null && v !== '').join(' ').toLowerCase();
      return `<label class="server-pick${checked ? ' granted' : ''}" data-server-id="${esc(sid)}" data-group="${esc(group)}" data-search="${esc(search)}">
        <input type="checkbox" name="ufServer" value="${esc(sid)}"${checked ? ' checked' : ''}>
        <span class="sp-check" aria-hidden="true"></span>
        <span class="sp-body">
          <span class="sp-top">
            <span class="sp-id mono">${esc(sid)}</span>
            <span class="sp-label">${esc(srv.label || sid)}</span>
          </span>
          <span class="sp-meta">${esc(hostMeta)} · ${esc(group)}</span>
        </span>
        <span class="sp-state">${checked ? 'Granted' : 'No access'}</span>
      </label>`;
    }).join('');
    html += `<form id="userForm" class="admin-form" autocomplete="off">
      <div class="admin-toolbar">
        <div><b>${isEdit ? `Edit user: ${esc(u.email)}` : 'Create user'}</b></div>
        <button class="btn btn-sm btn-ghost" type="button" data-admin-action="user-cancel">Cancel</button>
      </div>
      <div class="form-grid">
        <div class="form-field"><label for="ufName">Full name *</label><input id="ufName" class="input" required maxlength="120" value="${esc(u.name || '')}"></div>
        <div class="form-field"><label for="ufEmail">Email *</label><input id="ufEmail" class="input" type="email" required maxlength="254" value="${esc(u.email || '')}"></div>
        <div class="form-field"><label for="ufRole">Role</label><select id="ufRole" class="input">${roleOptions}</select></div>
        <div class="form-field"><label for="ufStatus">Status</label><select id="ufStatus" class="input">${statusOptions}</select></div>
        <div class="form-field">
          <label for="ufPassword">${isEdit ? 'New password (optional)' : 'Initial password (leave blank to generate)'}</label>
          <input id="ufPassword" class="input" type="text" autocomplete="off" placeholder="${isEdit ? 'Leave blank to keep current password' : 'Generated if left blank'}">
        </div>
        <div class="form-field">
          <label>Password options</label>
          <label class="auth-switch" style="border:0;margin:0;padding:0;text-align:left;display:flex;align-items:center;gap:7px;color:var(--text)">
            <input id="ufGenerate" type="checkbox"> ${isEdit ? 'Generate a new temporary password' : 'Always generate randomly'}
          </label>
        </div>
        <div class="form-field form-full">
          <label for="ufKeys">SSH public keys (one per line)${isEdit ? ' — replace keys' : ''}</label>
          <textarea id="ufKeys" class="input mono" rows="3" spellcheck="false" placeholder="${isEdit && u.ssh_key_count ? 'Existing keys are hidden — leave blank to keep them, or paste new keys to replace' : 'ssh-ed25519 AAAA... user@laptop'}"></textarea>
          ${isEdit ? `<span class="muted tiny">Existing SSH public keys are hidden for privacy${u.ssh_key_count ? ` (${Number(u.ssh_key_count)} configured)` : ''}. Leave blank to keep them unchanged, or paste one or more new keys to replace them.</span>` : ''}
        </div>
        <div class="form-field form-full">
          <label>Server access</label>
          <div id="ufServerPicker" class="server-access-picker">
            <div class="sap-top">
              <div class="sap-top-left">
                <span class="sap-stat"><b id="ufServerSelectedCount">${checkedServers.size}</b> selected</span>
                <span id="ufServerTotalMeta" class="muted tiny">of ${allServers.length} server${allServers.length === 1 ? '' : 's'}</span>
              </div>
              <div class="sap-actions">
                <button class="btn btn-sm btn-ghost" type="button" data-sap-action="select-visible">Grant visible</button>
                <button class="btn btn-sm btn-ghost" type="button" data-sap-action="select-all">Grant all</button>
                <button class="btn btn-sm btn-ghost" type="button" data-sap-action="clear">Clear all</button>
              </div>
            </div>
            <div class="sap-tools">
              <input id="ufServerSearch" class="input" type="search" autocomplete="off" placeholder="Search by name, host, user, group…" aria-label="Search servers">
              <select id="ufServerGroup" class="input" aria-label="Filter by group"><option value="">All groups</option>${groupOptions}</select>
              <select id="ufServerFilter" class="input" aria-label="Filter by access"><option value="">All access</option><option value="granted">Granted</option><option value="available">No access</option></select>
            </div>
            <div id="ufServerRoleHint" class="sap-role-hint muted tiny"></div>
            <div class="server-pick-grid" id="ufServers">${serverCards || '<span class="muted tiny">No inventory servers available.</span>'}</div>
            <div id="ufServersEmpty" class="sap-empty muted tiny hidden">No servers match these filters.</div>
            <div id="ufAccessChanges" class="access-changes"></div>
          </div>
          <span class="muted tiny">Click a server card to grant or revoke access. Granting a server installs this user's SSH keys on it automatically. Revoking a server, disabling, or deleting the user removes those keys from <span class="mono">~/.ssh/authorized_keys</span> on the affected servers. Server access is always explicit: only roles with <span class="mono">*</span> see all servers; <span class="mono">servers.manage</span> only allows adding/editing inventory entries.</span>
        </div>
      </div>
      <div id="userFormError" class="admin-error"></div>
      <div class="admin-card-actions">
        <button class="btn btn-primary" type="submit">${isEdit ? 'Save user' : 'Create user'}</button>
        <button class="btn btn-ghost" type="button" data-admin-action="user-cancel">Cancel</button>
      </div>
    </form>`;
    return html;
  }

  html += `<div class="admin-toolbar">
    <div class="admin-toolbar-left">
      <b>Users</b><span class="muted tiny">${(state.admin.users || []).length} account(s)</span>
    </div>
    <button class="btn btn-primary btn-sm" type="button" data-admin-action="user-new">+ New user</button>
  </div>`;
  if (!(state.admin.users || []).length) {
    html += '<div class="empty-state">No users yet.</div>';
    return html;
  }
  const selfId = state.auth.user && state.auth.user.id;
  for (const u of state.admin.users || []) {
    const roleName = u.role ? u.role.name : 'No role';
    const serverChips = u.all_servers
      ? '<span class="admin-chip">all servers</span>'
      : (u.allowed_servers || []).length
        ? (u.allowed_servers || []).map((sid) => `<span class="admin-chip">${esc(sid)}</span>`).join('')
        : '<span class="admin-chip">no server access</span>';
    html += `<div class="admin-card" data-user-card="${u.id}">
      <div class="admin-card-head">
        <div>
          <div class="admin-card-title">${esc(u.name)} <span class="muted">· ${esc(u.email)}</span></div>
          <div class="admin-card-sub">Role: ${esc(roleName)} · Joined ${esc(formatTs(u.created_at))} · Last login ${esc(formatTs(u.last_login_at))}</div>
        </div>
        <div class="admin-card-meta">
          ${statusPill(u.status)}
          ${u.auth_provider === 'oidc' ? '<span class="tag">Keycloak / OIDC</span>' : ''}
          ${u.must_change_password ? '<span class="tag bad">password change required</span>' : ''}
        </div>
      </div>
      <div class="admin-chips">${keySummaryChips(u)}</div>
      <div class="admin-chips"><span class="muted tiny">Servers:</span>${serverChips}</div>
      ${provisioningHtml(u.provisioning)}
      ${revocationHtml(u.revocations)}
      <div class="admin-card-actions">
        <button class="btn btn-sm" type="button" data-admin-action="user-edit" data-user-id="${u.id}">Edit / approve</button>
        <button class="btn btn-sm" type="button" data-admin-action="user-config" data-user-id="${u.id}">${Number(state.admin.configOpenId) === Number(u.id) ? 'Hide SSH config' : 'SSH config'}</button>
        <button class="btn btn-sm" type="button" data-admin-action="user-provision" data-user-id="${u.id}" data-all-servers="${u.all_servers ? '1' : '0'}">Provision keys</button>
        ${hasFailedRevocations(u) ? `<button class="btn btn-sm" type="button" data-admin-action="user-retry-revoke" data-user-id="${u.id}">Retry key removal</button>` : ''}
        ${Number(u.id) === Number(selfId) ? '' : `<button class="btn btn-sm btn-ghost" type="button" data-admin-action="user-delete" data-user-id="${u.id}" data-email="${esc(u.email)}">Delete</button>`}
      </div>
      ${adminUserSshConfigHtml(u)}
    </div>`;
  }
  return html;
}

function bindServerAccessPicker(form) {
  const picker = form.querySelector('#ufServerPicker');
  if (!picker) return;
  const list = form.querySelector('#ufServers');
  const cards = list ? [...list.querySelectorAll('.server-pick')] : [];
  const search = form.querySelector('#ufServerSearch');
  const groupSel = form.querySelector('#ufServerGroup');
  const accessSel = form.querySelector('#ufServerFilter');
  const empty = form.querySelector('#ufServersEmpty');
  const changes = form.querySelector('#ufAccessChanges');
  const roleHint = form.querySelector('#ufServerRoleHint');
  const roleSel = form.querySelector('#ufRole');
  const selectedCount = form.querySelector('#ufServerSelectedCount');
  const totalMeta = form.querySelector('#ufServerTotalMeta');
  const checkboxOf = (card) => card.querySelector('input[name="ufServer"]');
  const original = new Set(
    cards.filter((card) => checkboxOf(card) && checkboxOf(card).checked).map((card) => card.dataset.serverId)
  );
  const roleAllowsAll = () => {
    const opt = roleSel && roleSel.options ? roleSel.options[roleSel.selectedIndex] : null;
    return !!(opt && opt.dataset.all === '1');
  };

  function updateRoleHint() {
    if (!roleHint || !roleSel) return;
    roleHint.innerHTML = roleAllowsAll()
      ? '<span class="role-scope-badge all">All-server role</span> This role (<span class="mono">*</span>) can already see every server. Explicit selections are kept in case the role changes.'
      : '<span class="role-scope-badge">Explicit access</span> Only checked servers will be visible to this user.';
  }

  function matchesFilters(card) {
    const q = (search && search.value ? search.value : '').trim().toLowerCase();
    const group = groupSel ? groupSel.value : '';
    const access = accessSel ? accessSel.value : '';
    if (group && card.dataset.group !== group) return false;
    if (q && !String(card.dataset.search || '').includes(q)) return false;
    const cb = checkboxOf(card);
    const checked = !!(cb && cb.checked);
    if (access === 'granted' && !checked) return false;
    if (access === 'available' && checked) return false;
    return true;
  }

  function applyVisual() {
    const checkedIds = new Set();
    let visible = 0;
    for (const card of cards) {
      const cb = checkboxOf(card);
      if (!cb) continue;
      const id = card.dataset.serverId;
      const checked = cb.checked;
      if (checked) checkedIds.add(id);
      const was = original.has(id);
      const isVisible = matchesFilters(card);
      card.classList.toggle('hidden', !isVisible);
      if (isVisible) visible += 1;
      card.classList.toggle('granted', checked);
      card.classList.toggle('pending-add', checked && !was);
      card.classList.toggle('pending-remove', !checked && was);
      const stateEl = card.querySelector('.sp-state');
      if (stateEl) {
        if (checked && !was) stateEl.textContent = 'Will grant';
        else if (checked) stateEl.textContent = 'Granted';
        else if (was) stateEl.textContent = 'Will revoke';
        else stateEl.textContent = 'No access';
      }
    }
    if (empty) empty.classList.toggle('hidden', visible > 0 || cards.length === 0);
    if (selectedCount) selectedCount.textContent = String(checkedIds.size);
    if (totalMeta) {
      totalMeta.textContent = `of ${cards.length} server${cards.length === 1 ? '' : 's'} · ${visible} shown`;
    }
    if (!changes) return;
    const grants = [...checkedIds].filter((id) => !original.has(id));
    const revokes = [...original].filter((id) => !checkedIds.has(id));
    if (!grants.length && !revokes.length) {
      changes.innerHTML = '<span class="changes-none muted tiny">No server access changes yet. Click a server card to grant or revoke access.</span>';
      return;
    }
    const chip = (id, kind) => `<span class="access-change-chip ${kind}">${kind === 'add' ? '+' : '−'} ${esc(id)}</span>`;
    const summarize = (ids, kind) => {
      const shown = ids.slice(0, 8).map((id) => chip(id, kind)).join('');
      const more = ids.length > 8 ? `<span class="access-change-chip more">+${ids.length - 8} more</span>` : '';
      return shown + more;
    };
    changes.innerHTML = `
      <div class="changes-line"><span class="muted tiny">Pending changes:</span>
        ${grants.length ? `<span class="changes-group"><span class="changes-label ok">Grant ${grants.length}</span>${summarize(grants, 'add')}</span>` : ''}
        ${revokes.length ? `<span class="changes-group"><span class="changes-label bad">Revoke ${revokes.length}</span>${summarize(revokes, 'remove')}</span>` : ''}
      </div>
      ${revokes.length
        ? (roleAllowsAll()
          ? '<div class="changes-warn">This role has all-server access, so these explicit revokes will not remove access until the role changes.</div>'
          : '<div class="changes-warn">Revoking access also removes this user\'s SSH keys from those server(s) on save.</div>')
        : ''}`;
  }

  if (list) {
    list.addEventListener('change', (e) => {
      if (e.target && e.target.name === 'ufServer') applyVisual();
    });
  }
  if (search) search.addEventListener('input', applyVisual);
  if (groupSel) groupSel.addEventListener('change', applyVisual);
  if (accessSel) accessSel.addEventListener('change', applyVisual);
  if (roleSel) roleSel.addEventListener('change', () => { updateRoleHint(); applyVisual(); });
  picker.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-sap-action]');
    if (!btn) return;
    e.preventDefault();
    const action = btn.dataset.sapAction;
    if (action === 'select-visible') {
      for (const card of cards) {
        if (matchesFilters(card)) {
          const cb = checkboxOf(card);
          if (cb) cb.checked = true;
        }
      }
    } else if (action === 'select-all') {
      for (const card of cards) {
        const cb = checkboxOf(card);
        if (cb) cb.checked = true;
      }
    } else if (action === 'clear') {
      for (const card of cards) {
        const cb = checkboxOf(card);
        if (cb) cb.checked = false;
      }
    }
    applyVisual();
  });
  updateRoleHint();
  applyVisual();
}

function bindUsersTab() {
  const body = els.adminBody;
  body.querySelectorAll('[data-admin-action]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const action = btn.dataset.adminAction;
      if (action === 'dismiss-temp') {
        state.admin.lastTemp = null;
        renderAdminBody();
        return;
      }
      if (action === 'user-new') {
        state.admin.editingUserId = null;
        state.admin.userFormOpen = true;
        state.admin.error = '';
        state.admin.notice = '';
        renderAdminBody();
        return;
      }
      if (action === 'user-cancel') {
        state.admin.userFormOpen = false;
        state.admin.editingUserId = null;
        state.admin.error = '';
        renderAdminBody();
        return;
      }
      const uid = Number(btn.dataset.userId || 0);
      if (action === 'user-config') {
        if (Number(state.admin.configOpenId) === uid) {
          state.admin.configOpenId = null;
          renderAdminBody();
          return;
        }
        state.admin.configOpenId = uid;
        await fetchAdminUserSshConfig(uid);
        return;
      }
      if (action === 'user-config-copy') {
        const entry = adminConfigEntry(uid);
        if (!entry || !entry.config) return;
        try {
          await copyToClipboard(entry.config);
          toast('SSH config copied');
        } catch (err) {
          state.admin.error = err.message;
          renderAdminBody();
        }
        return;
      }
      if (action === 'user-config-download') {
        const entry = adminConfigEntry(uid);
        if (!entry || !entry.config) return;
        downloadTextFile(entry.config, entry.filename);
        return;
      }
      if (action === 'user-edit') {
        state.admin.editingUserId = uid;
        state.admin.userFormOpen = true;
        state.admin.error = '';
        state.admin.notice = '';
        renderAdminBody();
        return;
      }
      const user = (state.admin.users || []).find((u) => Number(u.id) === uid);
      if (action === 'user-provision') {
        if (!user) return;
        const payload = { id: user.id };
        if (btn.dataset.allServers === '1') payload.all = true;
        try {
          const res = await api('/api/admin/users/provision', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          state.admin.notice = `Provisioning started for ${res.provisioning ? res.provisioning.length : 0} server(s) for ${user.email}.`;
          state.admin.error = '';
          await loadAdminTab();
        } catch (err) {
          state.admin.error = err.message;
          renderAdminBody();
        }
        return;
      }
      if (action === 'user-retry-revoke') {
        if (!user) return;
        try {
          const res = await api('/api/admin/users/revoke', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: user.id }),
          });
          state.admin.notice = `Retrying SSH key removal on ${res.revocations ? res.revocations.length : 0} server(s) for ${user.email}.`;
          state.admin.error = '';
          await loadAdminTab();
        } catch (err) {
          state.admin.error = err.message;
          renderAdminBody();
        }
        return;
      }
      if (action === 'user-delete') {
        if (!window.confirm(`Delete user ${btn.dataset.email}? This cannot be undone.`)) return;
        try {
          const res = await api('/api/admin/users/delete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: uid }),
          });
          const revCount = Array.isArray(res.revocations) ? res.revocations.length : 0;
          state.admin.notice = `Deleted user ${btn.dataset.email}.${revCount ? ` Removing SSH keys from ${revCount} server(s).` : ''}`;
          state.admin.error = '';
          invalidateAdminSshConfigs();
          await loadAdminTab();
        } catch (err) {
          state.admin.error = err.message;
          renderAdminBody();
        }
      }
    });
  });

  const form = body.querySelector('#userForm');
  if (!form) return;
  bindServerAccessPicker(form);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = form.querySelector('#userFormError');
    errEl.textContent = '';
    const isEdit = !!state.admin.editingUserId;
    const name = form.querySelector('#ufName').value.trim();
    const email = form.querySelector('#ufEmail').value.trim();
    const roleRaw = form.querySelector('#ufRole').value;
    const status = form.querySelector('#ufStatus').value;
    const password = form.querySelector('#ufPassword').value;
    const generate = form.querySelector('#ufGenerate').checked;
    const keys = form.querySelector('#ufKeys').value;
    const servers = [...form.querySelectorAll('input[name="ufServer"]:checked')].map((el) => el.value);
    const original = isEdit
      ? (state.admin.users || []).find((u) => Number(u.id) === Number(state.admin.editingUserId))
      : null;
    const normKeys = (txt) => String(txt || '').split('\n').map((l) => l.trim()).filter(Boolean).join('\n');
    const keysChanged = !original || normKeys(keys) !== normKeys((original.ssh_keys || []).join('\n'));
    const payload = {
      name,
      email,
      role_id: roleRaw ? Number(roleRaw) : null,
      status,
      servers,
    };
    if (isEdit) {
      payload.id = state.admin.editingUserId;
      if (keysChanged) payload.ssh_keys = keys;
      if (generate) payload.generate_password = true;
      else if (password) payload.new_password = password;
    } else {
      payload.ssh_keys = keys;
      if (password) payload.password = password;
    }
    const submitBtn = form.querySelector('button[type="submit"]');
    if (submitBtn) submitBtn.disabled = true;
    try {
      const url = isEdit ? '/api/admin/users/update' : '/api/admin/users';
      const res = await api(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (res.temporary_password) {
        state.admin.lastTemp = { email: (res.user && res.user.email) || email, password: res.temporary_password };
      }
      state.admin.userFormOpen = false;
      state.admin.editingUserId = null;
      state.admin.error = '';
      const revCount = Array.isArray(res.revocations) ? res.revocations.length : 0;
      let accessSummary = '';
      if (isEdit && original) {
        const originalSet = new Set(original.all_servers
          ? (state.servers || []).map((s) => String(s.id))
          : (original.allowed_servers || []).map(String));
        const newSet = new Set(servers);
        const grantedCount = [...newSet].filter((sid) => !originalSet.has(sid)).length;
        const revokedCount = [...originalSet].filter((sid) => !newSet.has(sid)).length;
        const bits = [];
        if (grantedCount) bits.push(`granted access to ${grantedCount} server${grantedCount === 1 ? '' : 's'}`);
        if (revokedCount) bits.push(`revoked access to ${revokedCount} server${revokedCount === 1 ? '' : 's'}`);
        if (bits.length) accessSummary = ` ${bits.join('; ')}.`;
      }
      state.admin.notice = isEdit
        ? `Saved user ${email}.${accessSummary}${revCount ? ` Removing SSH keys from ${revCount} server(s) where access was removed.` : ''}`
        : `Created user ${email}.${res.temporary_password ? '' : ' They can now sign in after email verification.'}`;
      invalidateAdminSshConfigs();
      await loadAdminTab();
    } catch (err) {
      errEl.textContent = err.message;
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}

function renderRolesTabHtml() {
  const canManage = can('roles.manage');
  const catalog = state.auth.permissionsCatalog || [];
  const editingRole = state.admin.editingRoleId
    ? (state.admin.roles || []).find((r) => Number(r.id) === Number(state.admin.editingRoleId))
    : null;
  let html = '';
  if (state.admin.roleFormOpen) {
    const r = editingRole || { name: '', description: '', permissions: [] };
    const selected = new Set(r.permissions || []);
    const groups = new Map();
    for (const p of catalog) {
      if (!groups.has(p.group)) groups.set(p.group, []);
      groups.get(p.group).push(p);
    }
    let permHtml = '';
    for (const [group, perms] of groups.entries()) {
      permHtml += `<div class="perm-group-title">${esc(group)}</div>`;
      permHtml += perms.map((p) => `<label><input type="checkbox" name="rolePerm" value="${esc(p.key)}"${selected.has(p.key) ? ' checked' : ''}><span>${esc(p.label)} <span class="muted mono">${esc(p.key)}</span></span></label>`).join('');
    }
    html += `<form id="roleForm" class="admin-form" autocomplete="off">
      <div class="admin-toolbar">
        <div><b>${editingRole ? `Edit role: ${esc(r.name)}` : 'Create role'}</b></div>
        <button class="btn btn-sm btn-ghost" type="button" data-role-action="cancel">Cancel</button>
      </div>
      <div class="form-grid">
        <div class="form-field"><label for="rfName">Role name *</label><input id="rfName" class="input" required maxlength="60" value="${esc(r.name || '')}"></div>
        <div class="form-field"><label for="rfDescription">Description</label><input id="rfDescription" class="input" maxlength="300" value="${esc(r.description || '')}"></div>
        <div class="form-field form-full">
          <label>Permissions</label>
          <div class="checkbox-grid" id="rfPerms">${permHtml}</div>
        </div>
      </div>
      <div id="roleFormError" class="admin-error"></div>
      <div class="admin-card-actions">
        <button class="btn btn-primary" type="submit">${editingRole ? 'Save role' : 'Create role'}</button>
        <button class="btn btn-ghost" type="button" data-role-action="cancel">Cancel</button>
      </div>
    </form>`;
    return html;
  }
  html += `<div class="admin-toolbar">
    <div class="admin-toolbar-left"><b>Roles</b><span class="muted tiny">${(state.admin.roles || []).length} role(s)</span></div>
    ${canManage ? '<button class="btn btn-primary btn-sm" type="button" data-role-action="new">+ New role</button>' : '<span class="muted tiny">Read-only (roles.manage required)</span>'}
  </div>`;
  if (!(state.admin.roles || []).length) {
    html += '<div class="empty-state">No roles defined.</div>';
    return html;
  }
  for (const r of state.admin.roles || []) {
    const perms = r.effective_permissions || r.permissions || [];
    const permText = perms.includes('*')
      ? 'All permissions (*)'
      : (perms.length ? perms.join(', ') : 'No permissions');
    html += `<div class="admin-card">
      <div class="admin-card-head">
        <div>
          <div class="admin-card-title">${esc(r.name)} ${r.is_system ? '<span class="tag">system</span>' : ''}</div>
          <div class="admin-card-sub">${esc(r.description || 'No description')} · ${r.user_count || 0} user(s)</div>
        </div>
      </div>
      <div class="admin-chips">${perms.includes('*') ? '<span class="admin-chip">* all permissions</span>' : perms.map((p) => `<span class="admin-chip">${esc(p)}</span>`).join('')}</div>
      ${canManage && !r.is_system ? `<div class="admin-card-actions">
        <button class="btn btn-sm" type="button" data-role-action="edit" data-role-id="${r.id}">Edit</button>
        <button class="btn btn-sm btn-ghost" type="button" data-role-action="delete" data-role-id="${r.id}" data-role-name="${esc(r.name)}">Delete</button>
      </div>` : ''}
    </div>`;
  }
  return html;
}

function bindRolesTab() {
  const body = els.adminBody;
  body.querySelectorAll('[data-role-action]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const action = btn.dataset.roleAction;
      if (action === 'new') {
        state.admin.editingRoleId = null;
        state.admin.roleFormOpen = true;
        state.admin.error = '';
        renderAdminBody();
        return;
      }
      if (action === 'cancel') {
        state.admin.roleFormOpen = false;
        state.admin.editingRoleId = null;
        state.admin.error = '';
        renderAdminBody();
        return;
      }
      const rid = Number(btn.dataset.roleId || 0);
      if (action === 'edit') {
        if (!can('roles.manage')) return toast('Permission denied: roles.manage required.', true);
        state.admin.editingRoleId = rid;
        state.admin.roleFormOpen = true;
        state.admin.error = '';
        renderAdminBody();
        return;
      }
      if (action === 'delete') {
        if (!can('roles.manage')) return toast('Permission denied: roles.manage required.', true);
        if (!window.confirm(`Delete role "${btn.dataset.roleName}"?`)) return;
        try {
          await api('/api/admin/roles/delete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: rid }),
          });
          state.admin.notice = `Deleted role ${btn.dataset.roleName}.`;
          state.admin.error = '';
          invalidateAdminSshConfigs();
          await loadAdminTab();
        } catch (err) {
          state.admin.error = err.message;
          renderAdminBody();
        }
      }
    });
  });
  const form = body.querySelector('#roleForm');
  if (!form) return;
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const errEl = form.querySelector('#roleFormError');
    errEl.textContent = '';
    const permissions = [...form.querySelectorAll('input[name="rolePerm"]:checked')].map((el) => el.value);
    const payload = {
      name: form.querySelector('#rfName').value.trim(),
      description: form.querySelector('#rfDescription').value.trim(),
      permissions,
    };
    if (state.admin.editingRoleId) payload.id = state.admin.editingRoleId;
    const submitBtn = form.querySelector('button[type="submit"]');
    if (submitBtn) submitBtn.disabled = true;
    try {
      const res = await api('/api/admin/roles', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const revCount = Array.isArray(res.revocations) ? res.revocations.length : 0;
      const provCount = Array.isArray(res.provisioning) ? res.provisioning.length : 0;
      state.admin.roleFormOpen = false;
      state.admin.editingRoleId = null;
      state.admin.error = '';
      state.admin.notice = `Role saved.${revCount ? ` Removing SSH keys from ${revCount} server(s).` : ''}${provCount ? ` Provisioning SSH keys on ${provCount} server(s).` : ''}`;
      invalidateAdminSshConfigs();
      await loadAdminTab();
    } catch (err) {
      errEl.textContent = err.message;
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  });
}

function renderSmtpTabHtml() {
  const s = state.admin.smtp || {};
  const env = Array.isArray(s.env_overrides) ? s.env_overrides : [];
  const sec = (v) => `<option value="${v}"${(s.security || 'starttls') === v ? ' selected' : ''}>${v}</option>`;
  return `<form id="smtpForm" class="admin-form" autocomplete="off">
    <div class="admin-toolbar">
      <div class="admin-toolbar-left">
        <b>Email / SMTP</b>
        <span class="tag ${s.configured ? 'ok' : 'bad'}">${s.configured ? 'configured' : 'not configured'}</span>
        ${s.dev_otp ? '<span class="tag">dev OTP enabled</span>' : ''}
      </div>
    </div>
    ${env.length ? `<div class="admin-notice">These environment variables override saved values: <span class="mono">${esc(env.join(', '))}</span></div>` : ''}
    <p class="muted tiny">OpsDeck sends 6-digit login and signup verification codes through this SMTP server. If SMTP is not configured, OTP email delivery will fail unless OPSDECK_DEV_OTP=1 is set for testing.</p>
    <label class="auth-switch" style="border:0;margin:0;padding:0;text-align:left;display:flex;align-items:center;gap:8px;color:var(--text)">
      <input id="smtpEnabled" type="checkbox"${s.enabled !== false ? ' checked' : ''}> Enable SMTP email delivery
    </label>
    <div class="form-grid">
      <div class="form-field"><label for="smtpHost">SMTP host *</label><input id="smtpHost" class="input mono" value="${esc(s.host || '')}" placeholder="smtp.example.com"></div>
      <div class="form-field"><label for="smtpPort">Port</label><input id="smtpPort" class="input mono" type="number" min="1" max="65535" value="${esc(s.port || 587)}"></div>
      <div class="form-field"><label for="smtpSecurity">Security</label><select id="smtpSecurity" class="input">${sec('starttls')}${sec('ssl')}${sec('none')}</select></div>
      <div class="form-field"><label for="smtpUser">Username</label><input id="smtpUser" class="input mono" value="${esc(s.username || '')}" autocomplete="off"></div>
      <div class="form-field"><label for="smtpPassword">Password ${s.has_password ? '(saved — leave blank to keep)' : ''}</label><input id="smtpPassword" class="input" type="password" autocomplete="new-password" placeholder="${s.has_password ? '•••••••• (unchanged)' : ''}"></div>
      <div class="form-field"><label for="smtpFrom">From address *</label><input id="smtpFrom" class="input mono" value="${esc(s.from || '')}" placeholder="OpsDeck &lt;ops@example.com&gt;"></div>
      <div class="form-field form-full"><label for="smtpPublicUrl">Public URL (used in OTP emails)</label><input id="smtpPublicUrl" class="input mono" value="${esc(s.public_url || '')}" placeholder="https://opsdeck.example.com"></div>
      ${s.has_password ? '<div class="form-field form-full"><label class="auth-switch" style="border:0;margin:0;padding:0;text-align:left;display:flex;align-items:center;gap:8px;color:var(--text)"><input id="smtpClearPassword" type="checkbox"> Clear saved SMTP password</label></div>' : ''}
    </div>
    <div id="smtpFormError" class="admin-error"></div>
    <div class="admin-card-actions">
      <button class="btn btn-primary" type="submit">Save SMTP settings</button>
    </div>
  </form>
  <form id="smtpTestForm" class="admin-form" autocomplete="off">
    <h3 style="margin:4px 0 0;font-size:13px">Send a test email</h3>
    <div class="form-grid">
      <div class="form-field"><label for="smtpTestEmail">Recipient email</label><input id="smtpTestEmail" class="input" type="email" placeholder="you@example.com" required></div>
      <div class="form-field" style="align-self:end"><button class="btn" type="submit">Send test email</button></div>
    </div>
    <div id="smtpTestStatus" class="status-line"></div>
  </form>`;
}

function bindSmtpTab() {
  const form = els.adminBody.querySelector('#smtpForm');
  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const errEl = form.querySelector('#smtpFormError');
      errEl.textContent = '';
      const payload = {
        enabled: form.querySelector('#smtpEnabled').checked,
        host: form.querySelector('#smtpHost').value.trim(),
        port: Number(form.querySelector('#smtpPort').value || 587),
        security: form.querySelector('#smtpSecurity').value,
        username: form.querySelector('#smtpUser').value.trim(),
        from: form.querySelector('#smtpFrom').value.trim(),
        public_url: form.querySelector('#smtpPublicUrl').value.trim(),
      };
      const pw = form.querySelector('#smtpPassword').value;
      if (pw) payload.password = pw;
      const clear = form.querySelector('#smtpClearPassword');
      if (clear && clear.checked) payload.clear_password = true;
      const btn = form.querySelector('button[type="submit"]');
      if (btn) btn.disabled = true;
      try {
        const res = await api('/api/admin/settings', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        state.admin.smtp = res.smtp || {};
        state.auth.smtpConfigured = !!(state.admin.smtp && state.admin.smtp.configured);
        state.admin.error = '';
        state.admin.notice = 'SMTP settings saved.';
        renderAdminBody();
        toast('SMTP settings saved');
      } catch (err) {
        errEl.textContent = err.message;
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }
  const testForm = els.adminBody.querySelector('#smtpTestForm');
  if (testForm) {
    testForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const status = testForm.querySelector('#smtpTestStatus');
      const email = testForm.querySelector('#smtpTestEmail').value.trim();
      status.textContent = 'Sending test email…';
      status.className = 'status-line';
      const btn = testForm.querySelector('button[type="submit"]');
      if (btn) btn.disabled = true;
      try {
        await api('/api/admin/settings/test-email', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ email }),
        });
        status.textContent = `Test email sent to ${email}.`;
        status.className = 'status-line ok';
        toast('Test email sent');
      } catch (err) {
        status.textContent = err.message;
        status.className = 'status-line err';
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }
}

function renderAuditTabHtml() {
  const entries = state.admin.audit || [];
  let html = `<div class="admin-toolbar">
    <div class="admin-toolbar-left"><b>Audit log</b><span class="muted tiny">${entries.length} latest event(s)</span></div>
    <button class="btn btn-sm" type="button" data-audit-refresh="1">Refresh</button>
  </div>`;
  if (!entries.length) {
    html += '<div class="empty-state">No audit events recorded yet.</div>';
    return html;
  }
  html += `<div style="overflow-x:auto"><table class="audit-table">
    <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead>
    <tbody>${entries.map((e) => `<tr>
      <td>${esc(formatTs(e.ts))}</td>
      <td class="mono">${esc(e.actor_email || '—')}</td>
      <td><span class="admin-chip">${esc(e.action)}</span></td>
      <td class="mono">${esc(e.target || '—')}</td>
      <td>${esc(e.detail || '')}</td>
    </tr>`).join('')}</tbody>
  </table></div>`;
  return html;
}

function bindAuditTab() {
  const btn = els.adminBody.querySelector('[data-audit-refresh]');
  if (btn) btn.addEventListener('click', () => loadAdminTab());
}

function renderAdminBody() {
  if (!els.adminBody) return;
  let inner = adminErrorHtml();
  if (state.admin.tab === 'users') inner += renderUsersTabHtml();
  else if (state.admin.tab === 'roles') inner += renderRolesTabHtml();
  else if (state.admin.tab === 'smtp') inner += renderSmtpTabHtml();
  else if (state.admin.tab === 'audit') inner += renderAuditTabHtml();
  else inner += '<div class="empty-state">Select an admin tab.</div>';
  els.adminBody.innerHTML = inner;
  if (state.admin.tab === 'users') { bindUsersTab(); scheduleAdminUsersPoll(); }
  else if (state.admin.tab === 'roles') bindRolesTab();
  else if (state.admin.tab === 'smtp') bindSmtpTab();
  else if (state.admin.tab === 'audit') bindAuditTab();
}

// ---------- auth / admin event bindings ----------
function bindAuthEvents() {
  els.setupForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    els.setupError.textContent = '';
    const password = els.setupPassword.value;
    if (password !== els.setupConfirm.value) {
      els.setupError.textContent = 'Passwords do not match.';
      return;
    }
    els.setupSubmitBtn.disabled = true;
    try {
      await authPost('/api/auth/setup', {
        name: els.setupName.value.trim(),
        email: els.setupEmail.value.trim(),
        password,
        ssh_public_key: els.setupKey.value,
      });
      els.setupForm.reset();
      const entered = await refreshAuthStatus();
      if (entered) toast('Administrator created. Configure Email / SMTP under Admin so OTP sign-in works.');
    } catch (err) {
      els.setupError.textContent = err.message;
    } finally {
      els.setupSubmitBtn.disabled = false;
    }
  });

  els.loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    els.loginError.textContent = '';
    els.loginSubmitBtn.disabled = true;
    try {
      const email = els.loginEmail.value.trim();
      const res = await authPost('/api/auth/login', { email, password: els.loginPassword.value });
      state.auth.pendingEmail = res.email || email;
      state.auth.pendingPurpose = 'login';
      els.loginOtpEmail.textContent = res.email || email;
      els.loginOtpForm.reset();
      els.loginOtpError.textContent = '';
      showAuth('login-otp', { keepNotice: true });
      showOtpNotice('login', res, res.email || email);
      startResendCooldown(els.loginResendBtn);
    } catch (err) {
      els.loginError.textContent = err.message;
    } finally {
      els.loginSubmitBtn.disabled = false;
    }
  });

  els.loginOtpForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    els.loginOtpError.textContent = '';
    els.loginOtpSubmitBtn.disabled = true;
    try {
      await authPost('/api/auth/login/verify', {
        email: state.auth.pendingEmail,
        code: els.loginOtpCode.value.trim(),
      });
      els.loginOtpForm.reset();
      resetResendButtons();
      const entered = await refreshAuthStatus();
      if (entered) toast('Signed in');
    } catch (err) {
      els.loginOtpError.textContent = err.message;
    } finally {
      els.loginOtpSubmitBtn.disabled = false;
    }
  });

  els.loginResendBtn.addEventListener('click', async () => {
    els.loginOtpError.textContent = '';
    try {
      const res = await authPost('/api/auth/resend-otp', {
        email: state.auth.pendingEmail,
        purpose: 'login',
      });
      showOtpNotice('login', res, state.auth.pendingEmail);
      startResendCooldown(els.loginResendBtn);
    } catch (err) {
      els.loginOtpError.textContent = err.message;
    }
  });

  els.loginBackBtn.addEventListener('click', () => {
    els.loginOtpForm.reset();
    showAuth('login');
  });

  els.goSignupBtn.addEventListener('click', () => {
    els.signupError.textContent = '';
    showAuth('signup');
  });
  els.goLoginBtn.addEventListener('click', () => {
    els.loginError.textContent = '';
    showAuth('login');
  });

  els.signupForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    els.signupError.textContent = '';
    const password = els.signupPassword.value;
    if (password !== els.signupConfirm.value) {
      els.signupError.textContent = 'Passwords do not match.';
      return;
    }
    els.signupSubmitBtn.disabled = true;
    try {
      const email = els.signupEmail.value.trim();
      const res = await authPost('/api/auth/register', {
        name: els.signupName.value.trim(),
        email,
        password,
        ssh_public_key: els.signupKey.value,
      });
      state.auth.pendingEmail = res.email || email;
      state.auth.pendingPurpose = 'signup';
      els.signupOtpEmail.textContent = res.email || email;
      els.signupOtpForm.reset();
      els.signupOtpError.textContent = '';
      showAuth('signup-otp', { keepNotice: true });
      showOtpNotice('signup', res, res.email || email);
      startResendCooldown(els.signupResendBtn);
    } catch (err) {
      els.signupError.textContent = err.message;
    } finally {
      els.signupSubmitBtn.disabled = false;
    }
  });

  els.signupOtpForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    els.signupOtpError.textContent = '';
    els.signupOtpSubmitBtn.disabled = true;
    try {
      await authPost('/api/auth/verify-signup', {
        email: state.auth.pendingEmail,
        code: els.signupOtpCode.value.trim(),
      });
      els.signupOtpForm.reset();
      resetResendButtons();
      showAuth('signup-pending');
    } catch (err) {
      els.signupOtpError.textContent = err.message;
    } finally {
      els.signupOtpSubmitBtn.disabled = false;
    }
  });

  els.signupResendBtn.addEventListener('click', async () => {
    els.signupOtpError.textContent = '';
    try {
      const res = await authPost('/api/auth/resend-otp', {
        email: state.auth.pendingEmail,
        purpose: 'signup',
      });
      showOtpNotice('signup', res, state.auth.pendingEmail);
      startResendCooldown(els.signupResendBtn);
    } catch (err) {
      els.signupOtpError.textContent = err.message;
    }
  });

  els.signupBackBtn.addEventListener('click', () => showAuth('login'));
  els.signupPendingLoginBtn.addEventListener('click', () => showAuth('login'));

  els.forcePasswordForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    els.forcePasswordError.textContent = '';
    const next = els.forceNew.value;
    if (next !== els.forceConfirm.value) {
      els.forcePasswordError.textContent = 'New passwords do not match.';
      return;
    }
    els.forcePasswordBtn.disabled = true;
    try {
      await authPost('/api/auth/change-password', {
        current_password: els.forceCurrent.value,
        new_password: next,
      });
      els.forcePasswordForm.reset();
      const entered = await refreshAuthStatus();
      if (entered) toast('Password updated. Welcome to OpsDeck.');
    } catch (err) {
      els.forcePasswordError.textContent = err.message;
    } finally {
      els.forcePasswordBtn.disabled = false;
    }
  });
  els.forceLogoutBtn.addEventListener('click', doLogout);

  els.logoutBtn.addEventListener('click', doLogout);
  els.accountBtn.addEventListener('click', openAccountModal);
  els.adminBtn.addEventListener('click', () => openAdminModal());

  els.closeAccountModalBtn.addEventListener('click', closeAccountModal);
  els.closeAccountBtn.addEventListener('click', closeAccountModal);
  els.accountModal.addEventListener('click', (e) => {
    if (e.target === els.accountModal) closeAccountModal();
  });
  els.accountKeysForm.addEventListener('submit', submitAccountKeys);
  els.accountAddKeyBtn.addEventListener('click', addAccountKeyCard);
  els.accountKeysList.addEventListener('input', (e) => {
    const field = e.target && e.target.dataset ? e.target.dataset.keyField : '';
    if (!field) return;
    const card = e.target.closest('.ssh-key-card');
    if (!card) return;
    const idx = Number(card.dataset.keyIndex);
    const item = state.accountKeys.draft[idx];
    if (!item) return;
    item[field] = e.target.value;
    syncAccountKeyCard(card, item, idx);
    updateAccountKeysSummary();
  });
  els.accountKeysList.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-key-action="remove"]');
    if (!btn) return;
    const idx = Number(btn.dataset.keyIndex);
    const item = state.accountKeys.draft[idx];
    if (!item) return;
    if (item.existing && item.savedKey) {
      const name = item.label || item.savedLabel || 'this saved key';
      if (!window.confirm(`Remove "${name}"? Saving will also remove it from your servers.`)) return;
    }
    state.accountKeys.draft.splice(idx, 1);
    renderAccountKeys();
  });
  els.accountPasswordForm.addEventListener('submit', submitAccountPassword);
  if (els.accountConfigCopyBtn) els.accountConfigCopyBtn.addEventListener('click', copyAccountSshConfig);
  if (els.accountConfigDownloadBtn) els.accountConfigDownloadBtn.addEventListener('click', downloadAccountSshConfig);

  els.closeAdminModalBtn.addEventListener('click', closeAdminModal);
  els.closeAdminBtn.addEventListener('click', closeAdminModal);
  els.adminModal.addEventListener('click', (e) => {
    if (e.target === els.adminModal) closeAdminModal();
  });
  els.adminTabs.addEventListener('click', async (e) => {
    const tabBtn = e.target.closest('[data-admin-tab]');
    if (!tabBtn) return;
    const tab = tabBtn.dataset.adminTab;
    if (!tab || tab === state.admin.tab) return;
    state.admin.tab = tab;
    state.admin.error = '';
    state.admin.notice = '';
    state.admin.userFormOpen = false;
    state.admin.editingUserId = null;
    state.admin.roleFormOpen = false;
    state.admin.editingRoleId = null;
    invalidateAdminSshConfigs();
    renderAdminTabs();
    await loadAdminTab();
  });

  els.nginxRefreshBtn.addEventListener('click', refreshServerNginx);
  if (els.nginxToggleBtn) {
    els.nginxToggleBtn.addEventListener('click', () => setNginxExpanded(!state.nginxExpanded));
  }
  updateNginxExpandedUI();

  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (!els.adminModal.classList.contains('hidden')) closeAdminModal();
    else if (!els.accountModal.classList.contains('hidden')) closeAccountModal();
  });
}

function consumeOidcReturn() {
  let params;
  try {
    params = new URLSearchParams(window.location.search || '');
  } catch {
    return;
  }
  const err = params.get('oidc_error');
  if (!err) return;
  try {
    const url = new URL(window.location.href);
    url.searchParams.delete('oidc_error');
    window.history.replaceState({}, '', url.pathname + (url.search || '') + (url.hash || ''));
  } catch {}
  if (state.auth.setupRequired) {
    showAuth('setup');
    if (els.setupError) els.setupError.textContent = err;
  } else if (!state.auth.authenticated) {
    showAuth('login');
    if (els.loginError) els.loginError.textContent = err;
  } else {
    toast(err, true);
  }
}

async function boot() {
  bindEvents();
  bindAuthEvents();
  try {
    await refreshAuthStatus();
  } catch (err) {
    showAuth('login');
    if (els.loginError) els.loginError.textContent = err.message;
  }
  consumeOidcReturn();
}

window.addEventListener('hashchange', () => {
  if (!state.auth.authenticated || !state.auth.user || state.auth.user.must_change_password) return;
  const id = decodeURIComponent(window.location.hash.replace(/^#/, ''));
  if (id && serverById(id) && id !== state.selected) {
    selectServer(id);
  }
});

document.addEventListener('DOMContentLoaded', boot);
