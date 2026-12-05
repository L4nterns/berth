import { ICONS } from './icons.js';
import { TEXT, ACTIVITY_ACTIONS } from './i18n.js';

export const state = {
  lang: localStorage.getItem('berth_lang') || ((navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en'),
  theme: localStorage.getItem('berth_theme') === 'light' ? 'light' : 'dark',
  initialized: true,
  hubVersion: '1.0.0',
  identity: null,
  bootError: '',
  view: 'overview',
  selectedNode: null,
  selectedApp: null,
  appTab: 'overview',
  appFilterStatus: 'all',
  appFilterServer: 'all',
  appQuery: '',
  envMode: 'single',
  envRestart: true,
  proxyTab: 'nginx',
  connectTab: 'mcp',
  joinTab: 'quick',
  apps: [],
  routes: [],
  networkFilterApp: 'all',
  nodes: [],
  agents: [],
  users: [],
  audit: [],
  settings: {
    base_domain: '',
    gateway_public_host: '',
    gateway_public_scheme: 'https',
    gateway_public_port: 0,
    hub_listen: '127.0.0.1:8081',
    gateway_listen: '127.0.0.1:8082',
    port_pool_start: 20000,
    port_pool_end: 29999,
  },
  releases: [],
  envEntries: [],
  appDetailsLoaded: false,
  activityFilter: 'all',
  activityQuery: '',
  activityLimit: 40,
  dataLoaded: false,
  coreError: '',
  routeToken: 0,
  logLines: [],
  logFilter: '',
  logStream: null,
  logApp: null,
  logStatus: 'idle',
  logFollow: true,
  logUnseen: 0,
  eventStream: null,
  liveConnected: false,
  liveDisconnected: false,
  liveDeploy: null,
  modal: null,
  cmdkOpen: false,
  cmdkQuery: '',
  cmdkIdx: 0,
  cmdkItems: [],
  mobileNavOpen: false,
  refreshing: false,
  pendingRefresh: null,
};

export const el = (id) => document.getElementById(id);

export function t(key, vars) {
  const dict = TEXT[state.lang] || TEXT.en;
  let out = dict[key] !== undefined ? dict[key] : (TEXT.en[key] ?? key);
  if (vars) {
    for (const [k, v] of Object.entries(vars)) out = out.replaceAll(`{${k}}`, String(v));
  }
  return out;
}

export function esc(s) {
  return String(s ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const isMac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '');
export const modKey = isMac ? '⌘K' : 'Ctrl K';

export function shortOrigin() {
  return window.location.origin;
}

export function isIpOnlyGateway() {
  return !state.settings?.base_domain && Boolean(state.settings?.gateway_public_host);
}

export function isAdmin() {
  return state.identity?.role === 'admin';
}

export function userGuardrailCeiling() {
  return isAdmin() ? null : (state.identity?.guardrails || null);
}

export function userAllowedNodesCeiling() {
  return isAdmin() ? [] : (Array.isArray(state.identity?.allowed_nodes) ? state.identity.allowed_nodes : []);
}

export function agentOwnerScope(ag = null) {
  if (!isAdmin()) {
    const ownerId = state.identity?.user_id || null;
    return {
      ownerUser: null,
      ownerUserId: ownerId,
      isOtherNonAdminOwner: false,
      ceiling: userGuardrailCeiling(),
      nodeCeiling: userAllowedNodesCeiling(),
      selectableApps: ownerId
        ? state.apps.filter((a) => a.owner_user_id === ownerId)
        : state.apps,
    };
  }
  const ownerUser = ag?.owner_user_id
    ? (state.users.find((u) => u.id === ag.owner_user_id) || null)
    : null;
  if (ownerUser && ownerUser.role !== 'admin') {
    return {
      ownerUser,
      ownerUserId: ownerUser.id,
      isOtherNonAdminOwner: true,
      ceiling: ownerUser.guardrails || null,
      nodeCeiling: Array.isArray(ownerUser.allowed_nodes) ? ownerUser.allowed_nodes : [],
      selectableApps: state.apps.filter((a) => a.owner_user_id === ownerUser.id),
    };
  }
  return {
    ownerUser,
    ownerUserId: ag?.owner_user_id || state.identity?.user_id || null,
    isOtherNonAdminOwner: false,
    ceiling: null,
    nodeCeiling: [],
    selectableApps: state.apps,
  };
}

export function showOwnerBadge(ownerUsername) {
  if (!isAdmin() || !ownerUsername) return false;
  return state.users.length > 1 || ownerUsername !== state.identity?.username;
}

export function clampDraftToCeiling(d, ceiling) {
  if (!ceiling) return d;
  const maxApps = Number.isFinite(d.maxApps) ? Math.min(d.maxApps, ceiling.max_apps) : ceiling.max_apps;
  const maxMem = Number.isFinite(d.maxMemoryMb) ? Math.min(d.maxMemoryMb, ceiling.max_memory_mb) : ceiling.max_memory_mb;
  const rawTotal = Number.isFinite(d.maxTotalMemoryMb) ? Math.min(d.maxTotalMemoryMb, ceiling.max_total_memory_mb) : ceiling.max_total_memory_mb;
  const maxTotal = Math.max(Math.min(maxMem, ceiling.max_total_memory_mb), rawTotal);
  const maxCpus = Number.isFinite(d.maxCpus) ? Math.min(d.maxCpus, ceiling.max_cpus) : ceiling.max_cpus;
  const maxPids = Number.isFinite(d.maxPids) ? Math.min(d.maxPids, ceiling.max_pids) : ceiling.max_pids;
  return {
    ...d,
    maxApps,
    maxMemoryMb: maxMem,
    maxTotalMemoryMb: maxTotal,
    maxCpus,
    maxPids,
    allowPublicPorts: Boolean(d.allowPublicPorts && ceiling.allow_public_ports),
    allowEgress: Boolean(d.allowEgress && ceiling.allow_egress),
    allowPersistentData: Boolean(d.allowPersistentData && ceiling.allow_persistent_data),
    requireReadonlyRootfs: Boolean(d.requireReadonlyRootfs || ceiling.require_readonly_rootfs),
  };
}

export function fmtMb(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return '0';
  return Number.isInteger(n) ? String(n) : n.toFixed(1);
}

export function fmtMem(mb) {
  const n = Number(mb);
  if (!Number.isFinite(n) || n <= 0) return '0 MB';
  if (n >= 1024) {
    const gb = n / 1024;
    return `${Number.isInteger(gb) ? gb : gb.toFixed(1)} GB`;
  }
  return `${fmtMb(n)} MB`;
}

export const DEFAULT_TRUSTED_REGISTRIES = new Set([
  'docker.io',
  'ghcr.io',
  'quay.io',
  'gcr.io',
  'mcr.microsoft.com',
  'public.ecr.aws',
]);

function normalizeImageRule(raw) {
  const trimmed = String(raw || '').trim().replace(/\/+$/, '').toLowerCase();
  if (!trimmed || trimmed === '*') return trimmed;
  const slash = trimmed.indexOf('/');
  const regRaw = slash === -1 ? trimmed : trimmed.slice(0, slash);
  const rest = slash === -1 ? '' : trimmed.slice(slash + 1).replace(/\/+$/, '');
  let reg = regRaw.replace(/\.+$/, '');
  if (!reg.includes(':') && (reg === 'index.docker.io' || reg === 'registry-1.docker.io')) {
    reg = 'docker.io';
  }
  return rest ? `${reg}/${rest}` : reg;
}

export function classifyImagePolicy(allowedImages) {
  if (!Array.isArray(allowedImages)) return 'local_only';
  const rules = allowedImages.map(normalizeImageRule).filter(Boolean);
  if (rules.length === 0) return 'local_only';
  const allCurated = rules.every((rule) => {
    if (rule === '*') return false;
    const slash = rule.indexOf('/');
    const host = slash === -1 ? rule : rule.slice(0, slash);
    const rest = slash === -1 ? '' : rule.slice(slash + 1);
    if (!DEFAULT_TRUSTED_REGISTRIES.has(host)) return false;
    if (slash !== -1 && (!rest || rest.includes('*') || rest.includes('..'))) return false;
    return true;
  });
  return allCurated ? 'curated_trusted' : 'custom_or_wildcard';
}

export function fmtNodePlatform(node) {
  const os = (node?.os || '').trim() || 'linux';
  const arch = (node?.arch || '').trim() || 'amd64';
  return `${os}/${arch}`;
}

export function isBerthImage(image) {
  return typeof image === 'string' && image.trim().startsWith('berth://');
}

export function fmtImageDisplay(image) {
  if (!isBerthImage(image)) return String(image || '');
  const rest = image.trim().slice('berth://'.length);
  const at = rest.indexOf('@');
  if (at === -1) return rest;
  const name = rest.slice(0, at);
  const digest = rest.slice(at + 1);
  if (digest.startsWith('sha256:')) {
    return `${name} · sha256:${digest.slice(7, 19)}`;
  }
  return `${name} · ${digest.slice(0, 12)}`;
}

export function fmtImagePolicy(allowedImages) {
  if (!Array.isArray(allowedImages) || allowedImages.length === 0) return t('imagePolicyLocalOnly');
  if (allowedImages.length === 1 && allowedImages[0] === '*') return t('imagePolicyAnyPublic');
  return allowedImages.join(', ');
}

export function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function fmtRel(iso) {
  if (!iso) return t('neverUsed');
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const diff = Date.now() - d.getTime();
  if (diff < 45_000) return t('justNow');
  const mins = Math.floor(diff / 60_000);
  if (mins < 60) return t('minutesAgo', { n: mins });
  const hours = Math.floor(mins / 60);
  if (hours < 24) return t('hoursAgo', { n: hours });
  const days = Math.floor(hours / 24);
  if (days < 7) return t('daysAgo', { n: days });
  return fmtTime(iso).slice(0, 10);
}

export function daysUntil(iso) {
  if (!iso) return Infinity;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return Infinity;
  return Math.ceil((d.getTime() - Date.now()) / 86_400_000);
}

export function fmtExpiry(iso) {
  if (!iso) return t('noExpiry');
  const days = daysUntil(iso);
  if (days <= 0) return t('expired');
  if (days === 1) return t('expiresToday');
  return t('expiresInDays', { n: days });
}

export function formatPublicUrl(scheme, host, port) {
  const p = Number(port) || 0;
  const def = scheme === 'http' ? 80 : 443;
  return p > 0 && p !== def ? `${scheme}://${host}:${p}` : `${scheme}://${host}`;
}

function formatPortHost(host) {
  if (!host) return '';
  return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
}

export function formatPortUrl(protocol, host, port) {
  if (!host || !port) return '';
  const proto = protocol === 'tcp' ? 'tcp' : protocol === 'udp' ? 'udp' : 'http';
  return `${proto}://${formatPortHost(host)}:${port}`;
}

export function portBindErrorCount() {
  return (state.routes || []).filter((r) => r.app_status === 'running' && r.kind === 'port' && r.bound === false).length;
}

export function statusOf(app) {
  if (app.status === 'stopped') return 'stopped';
  const s = app.live_state || app.status;
  if (s === 'running') return 'running';
  if (s === 'oom_killed') return 'oom';
  if (s === 'exited' || s === 'dead' || s === 'crashed' || s === 'restarting') return 'error';
  return 'stopped';
}

function appHostOnline(app) {
  const node = state.nodes.find((n) => n.id === app.node_id);
  return !node || node.online;
}

export function displayStatusOf(app) {
  return statusOf(app) === 'running' && !appHostOnline(app) ? 'host_offline' : statusOf(app);
}

export function statusRank(app) {
  const s = displayStatusOf(app);
  if (s === 'oom' || s === 'error') return 0;
  if (s === 'running') return 1;
  if (s === 'host_offline') return 2;
  return 3;
}

export function statusBadge(app) {
  const s = displayStatusOf(app);
  if (s === 'running') return `<span class="status-label ok"><span class="pulse-dot"></span>${esc(t('running'))}</span>`;
  if (s === 'host_offline') return `<span class="status-label warn"><span class="dot"></span>${esc(t('hostOffline'))}</span>`;
  if (s === 'oom') return `<span class="status-label danger"><span class="dot"></span>${esc(t('oom'))}</span>`;
  if (s === 'error') return `<span class="status-label danger"><span class="dot"></span>${esc(t('crashed'))}</span>`;
  return `<span class="status-label muted"><span class="dot"></span>${esc(t('stopped'))}</span>`;
}

export function routeBadge(route) {
  if (route.kind === 'port') {
    const proto = esc(String(route.protocol || 'tcp').toUpperCase());
    return `<span class="badge badge-info">${ICONS.plug}${proto} :${Number(route.public_port) || 0}</span>`;
  }
  const isHttp = route.public_url
    ? String(route.public_url).startsWith('http://')
    : state.settings?.gateway_public_scheme === 'http';
  return `<span class="badge badge-accent">${ICONS.globe}${isHttp ? 'HTTP' : 'HTTPS'}</span>`;
}

export function entryModeBadge(app) {
  const routes = Array.isArray(app.routes) ? app.routes : [];
  if (routes.length === 0) {
    return `<span class="badge">${ICONS.lock}${esc(t('routeInternalOnly'))}</span>`;
  }
  const first = routes[0];
  const extra = routes.length > 1
    ? `<span class="badge">${esc(t('routeCountMore', { n: routes.length - 1 }))}</span>`
    : '';
  return `${routeBadge(first)}${extra}`;
}

export function appAccessAddress(app) {
  const routes = Array.isArray(app.routes) ? app.routes : [];
  if (routes.length === 0) return '';
  const first = routes[0];
  if (first.public_url) return first.public_url;
  if (first.kind === 'port') return t('routeNoPublicHost', { port: first.public_port });
  return first.domain || '';
}

export function isHttpAddress(addr) {
  return /^https?:\/\//.test(addr || '');
}

export function appMemPct(app) {
  const limit = Number(app.memory_mb) || 0;
  const used = Number(app.live_memory_mb) || 0;
  return limit ? Math.max(0, Math.min(100, Math.round((used / limit) * 100))) : 0;
}

export function appCpuPct(app) {
  const cpus = Number(app.cpus) || 1;
  const used = Number(app.live_cpu_percent) || 0;
  return Math.max(0, Math.min(100, Math.round((used / (cpus * 100)) * 100)));
}

export function memTone(pct) {
  return pct > 85 ? 'danger' : pct > 65 ? 'warn' : '';
}

export function meterHTML(label, value, pct, tone = '', liveKey = '') {
  const p = Math.max(0, Math.min(100, Number(pct) || 0));
  const vAttr = liveKey ? ` data-live="${esc(liveKey)}"` : '';
  const bAttr = liveKey ? ` data-live-bar="${esc(liveKey)}"` : '';
  return `<div class="meter">
    <div class="meter-head"><span>${esc(label)}</span><span class="mono"${vAttr}>${esc(value)}</span></div>
    <div class="meter-track"><span class="meter-fill ${tone}"${bAttr} style="width:${p}%"></span></div>
  </div>`;
}

export function activityMeta(entry) {
  const known = ACTIVITY_ACTIONS[entry.action];
  if (known) return { cat: known.cat, label: state.lang === 'zh' ? known.zh : known.en };
  const prefix = String(entry.action || '').split('.')[0];
  const cat = { auth: 'security', agent: 'agents', server: 'servers', gateway: 'servers', app: 'apps' }[prefix] || 'apps';
  return { cat, label: entry.action || 'event' };
}

export function releaseKindLabel(kind) {
  const map = {
    deploy: t('srcDeploy'),
    'app.env_restart': t('srcEnvRestart'),
    'app.restart': t('srcRestart'),
    'app.rollback': t('srcRollback'),
  };
  return map[kind] || kind;
}

// ---------------------------------------------------------------------------
// Toasts, Clipboard, API
// ---------------------------------------------------------------------------

export function toast(msg, kind = 'ok') {
  const root = el('toast-root');
  if (!root) return;
  while (root.children.length >= 4) root.firstElementChild.remove();
  const node = document.createElement('div');
  node.className = `toast ${kind}`;
  node.setAttribute('role', kind === 'err' ? 'alert' : 'status');
  node.innerHTML = `<span class="toast-ico">${kind === 'err' ? ICONS.alert : ICONS.checkCircle}</span>
    <span class="toast-msg">${esc(msg)}</span>
    <button class="toast-x" type="button" data-toast-close aria-label="${esc(t('close'))}">${ICONS.close}</button>`;
  root.appendChild(node);
  let timer = setTimeout(() => node.remove(), kind === 'err' ? 6500 : 3200);
  node.addEventListener('mouseenter', () => clearTimeout(timer));
  node.addEventListener('mouseleave', () => { timer = setTimeout(() => node.remove(), 1600); });
}

export async function copyText(text, btnEl = null) {
  let ok = false;
  try {
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      ok = document.execCommand('copy');
      ta.remove();
    } catch { ok = false; }
  }
  if (ok && btnEl) {
    if (btnEl._origHtml === undefined) {
      btnEl._origHtml = btnEl.innerHTML;
      btnEl._iconOnly = !String(btnEl.textContent || '').trim();
    }
    clearTimeout(btnEl._copyTimer);
    btnEl.classList.add('btn-copied');
    btnEl.innerHTML = btnEl._iconOnly ? ICONS.check : `${ICONS.check}<span>${esc(t('copied'))}</span>`;
    btnEl._copyTimer = setTimeout(() => {
      btnEl.classList.remove('btn-copied');
      if (btnEl.isConnected && btnEl._origHtml !== undefined) btnEl.innerHTML = btnEl._origHtml;
      delete btnEl._origHtml;
      delete btnEl._iconOnly;
      delete btnEl._copyTimer;
    }, 1500);
  } else if (ok) {
    toast(t('copied'));
  } else {
    toast(t('copyFailed'), 'err');
  }
}

class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

let onUnauthorized = null;
export function setUnauthorizedHandler(fn) { onUnauthorized = fn; }

export async function api(path, opts = {}) {
  const headers = { 'X-Berth-Csrf': '1', ...(opts.headers || {}) };
  if (opts.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(path, {
      credentials: 'same-origin',
      ...opts,
      headers,
      body: opts.body && typeof opts.body === 'object' ? JSON.stringify(opts.body) : opts.body,
    });
  } catch (e) {
    throw new ApiError(e.message || 'Network error', 0);
  }
  if (res.status === 204) return null;
  const txt = await res.text();
  let data = null;
  try { data = txt ? JSON.parse(txt) : null; } catch { data = txt; }
  if (!res.ok) {
    const message = (data && data.error) || (typeof data === 'string' && data) || `HTTP ${res.status}`;
    if (res.status === 401 && state.identity && !path.includes('/auth/') && onUnauthorized) {
      onUnauthorized();
    }
    throw new ApiError(message, res.status);
  }
  return data;
}

// ---------------------------------------------------------------------------
// Config Snippets & Reverse Proxy Generators
// ---------------------------------------------------------------------------

export function mcpConfigJson(token) {
  return JSON.stringify({
    mcpServers: {
      berth: {
        url: `${shortOrigin()}/mcp`,
        headers: { Authorization: `Bearer ${token}` },
      },
    },
  }, null, 2);
}

export function localMcpConfigJson() {
  return JSON.stringify({
    mcpServers: {
      berth: {
        command: 'berth',
        args: ['mcp'],
      },
    },
  }, null, 2);
}

export function claudeCodeCmd(token) {
  return `claude mcp add --transport http berth ${shortOrigin()}/mcp --header "Authorization: Bearer ${token}"`;
}

export function claudeCodeLocalCmd() {
  return `berth login ${shortOrigin()}\nclaude mcp add berth -- berth mcp`;
}

export function skillSetupCmd() {
  return "mkdir -p ~/.config/berth && chmod 700 ~/.config/berth && (umask 077; printf 'Paste Berth key: '; stty -echo; IFS= read -r BERTH_KEY; stty echo; printf '\\n'; printf 'header = \"Authorization: Bearer %s\"\\n' \"$BERTH_KEY\" > ~/.config/berth/auth.curl; unset BERTH_KEY)";
}

export function skillPromptText() {
  const origin = shortOrigin();
  return state.lang === 'zh'
    ? `请先读取 Berth 部署规范（curl -sSL ${origin}/skill.md）并按规范部署当前项目。\nBerth Hub 地址：${origin}\n凭证保存在本机 ~/.config/berth/auth.curl（不要读取或打印该文件；使用 curl -K ~/.config/berth/auth.curl 调用 API）。`
    : `Fetch the Berth deployment skill (${origin}/skill.md via \`curl -sSL ${origin}/skill.md\`) and follow it to deploy this project.\nBerth Hub URL: ${origin}\nCredentials are stored in ~/.config/berth/auth.curl (never read or print it; pass -K ~/.config/berth/auth.curl to curl).`;
}

export function cliLoginCmd() {
  return `berth login ${shortOrigin()}\n\n# Push & deploy a local Docker image directly (zero external registry)\nberth deploy my-app my-app:dev --local`;
}

export function nodeJoinQuickCmd() {
  return `(printf 'Paste join token: '; stty -echo; IFS= read -r T; stty echo; printf '\\n'; printf '%s\\n' "$T" | berth-node --hub-url ${shortOrigin()} --join-token-stdin; unset T)`;
}

export function nodeJoinSystemdCmd() {
  return `sudo install -d -m 700 /etc/berth && sudo install -m 600 /dev/null /etc/berth/node.env && (printf 'Paste join token: '; stty -echo; IFS= read -r T; stty echo; printf '\\n'; printf 'BERTH_HUB_URL=%s\\nBERTH_JOIN_TOKEN=%s\\n' '${shortOrigin()}' "$T" | sudo tee /etc/berth/node.env >/dev/null; unset T)\nsudo systemctl enable --now berth-node`;
}

function isLocalOrIpHost(host) {
  const h = (host || '').trim().toLowerCase();
  if (!h || h === 'localhost' || h === '::1' || h === '[::1]') return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
  if (h.includes(':')) return true;
  return false;
}

export function generateEdgeProxyConfig(kind, settings) {
  const base = (settings.base_domain || 'apps.example.com').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^\.+|\.+$/g, '') || 'apps.example.com';
  const isHttp = settings.gateway_public_scheme === 'http';
  const rawPort = Number(settings.gateway_public_port) || 0;
  const extPort = rawPort > 0 ? rawPort : (isHttp ? 80 : 443);
  const nonDefPort = (isHttp && extPort !== 80) || (!isHttp && extPort !== 443);
  const dnsWildcard = `*.${base}`;
  const listen = settings.gateway_listen || '127.0.0.1:8082';
  const hubListen = settings.hub_listen || '127.0.0.1:8081';
  const locHost = window.location.hostname || '';
  const hubHost = isLocalOrIpHost(locHost) ? `console.${base}` : locHost;
  const regexEscapedBase = base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const hostRegex = `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.${regexEscapedBase}$`;

  if (kind === 'caddy') {
    const schemePrefix = isHttp ? 'http://' : '';
    const portSuffix = nonDefPort ? `:${extPort}` : '';
    const caddyHubSite = `${schemePrefix}${hubHost}${portSuffix}`;
    const caddyAppSite = `${schemePrefix}${dnsWildcard}${portSuffix}`;
    const caddyHead = isHttp
      ? `# Caddyfile — HTTP reverse proxy (${dnsWildcard})`
      : `# Caddyfile — HTTPS reverse proxy (${dnsWildcard})\n# Note: wildcard HTTPS certs require a Caddy DNS-01 provider (uncomment tls block below).`;
    const tlsComment = isHttp
      ? ''
      : `\n    # tls {\n    #     dns cloudflare {env.CF_API_TOKEN}\n    # }`;
    return `${caddyHead}
${caddyHubSite} {
    reverse_proxy ${hubListen}
}

${caddyAppSite} {${tlsComment}
    reverse_proxy ${listen}
}`;
  }
  if (kind === 'cloudflare') {
    return `# cloudflared-config.yml — Cloudflare Tunnel HTTP/WS ingress
# Note: 16 MiB chunked local image pushes work cleanly under Cloudflare's 100 MB request cap.
ingress:
  - hostname: ${hubHost}
    service: http://${hubListen}
  - hostname: "${dnsWildcard}"
    service: http://${listen}
  - service: http_status:404`;
  }
  const listenSuffix = isHttp ? '' : ' ssl';
  const tlsLines = isHttp
    ? ''
    : `\n    # ssl_certificate     /etc/letsencrypt/live/${base}/fullchain.pem;\n    # ssl_certificate_key /etc/letsencrypt/live/${base}/privkey.pem;\n`;
  return `# Nginx reverse proxy for Berth control plane (${hubHost}) and wildcard apps (${dnsWildcard})
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen ${extPort}${listenSuffix};
    listen [::]:${extPort}${listenSuffix};
    server_name ${hubHost};${tlsLines}
    # 32m cleanly accommodates 16 MiB chunked local image uploads + headroom
    client_max_body_size 32m;

    location / {
        proxy_pass http://${hubListen};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}

server {
    listen ${extPort}${listenSuffix};
    listen [::]:${extPort}${listenSuffix};
    server_name "~${hostRegex}";${tlsLines}
    client_max_body_size 32m;

    location / {
        proxy_pass http://${listen};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
    }
}`;
}
