import { TEXT, ACTIVITY_ACTIONS } from './i18n.js';

export function storageGet(key, fallback = null) {
  try {
    const val = localStorage.getItem(key);
    return val === null ? fallback : val;
  } catch {
    return fallback;
  }
}

export function storageSet(key, val) {
  try {
    localStorage.setItem(key, String(val));
    return true;
  } catch {
    return false;
  }
}

const defaultLang = (navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en';

export const state = {
  lang: storageGet('berth_lang', '') || defaultLang,
  theme: storageGet('berth_theme', 'dark') === 'light' ? 'light' : 'dark',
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
  skillOs: /Windows/i.test(navigator.userAgent || '') ? 'win' : 'unix',
  apps: [],
  networkFilterApp: 'all',
  nodes: [],
  agents: [],
  recentAudit: [],
  activityItems: [],
  activityTotal: 0,
  activityHasMore: false,
  activityNextBeforeId: null,
  activityLoading: false,
  activityLoaded: false,
  activityFilter: 'all',
  activityQuery: '',
  serverVolumes: {
    nodeId: null,
    items: [],
    loading: false,
    error: '',
  },
  settings: {
    domain_pattern: '',
    wildcard_domain: '',
    gateway_public_scheme: 'https',
    gateway_public_port: 0,
    hub_public_url: '',
    hub_listen: '127.0.0.1:8081',
    gateway_listen: '127.0.0.1:8082',
    gateway_timeout_secs: 120,
  },
  releases: [],
  envEntries: [],
  appDetailsLoaded: false,
  dataLoaded: false,
  coreError: '',
  routeToken: 0,
  volumeReqToken: 0,
  activityReqToken: 0,
  logLines: [],
  logFilter: '',
  logStream: null,
  logApp: null,
  logStatus: 'idle',
  logFollow: true,
  eventStream: null,
  liveConnected: false,
  liveDisconnected: false,
  liveDeploy: null,
  modal: null,
  modalStack: [],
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
    for (const [k, v] of Object.entries(vars)) out = out.replaceAll(`{${k}}`, () => String(v));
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

export function hasConfiguredHubUrl() {
  return Boolean(String(state.settings?.hub_public_url || '').trim());
}

export function effectiveHubOrigin() {
  const configured = String(state.settings?.hub_public_url || '').trim().replace(/\/+$/, '');
  return configured || window.location.origin;
}

export function isLoopbackOrigin(origin = effectiveHubOrigin()) {
  try {
    const u = new URL(origin);
    const h = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    return h === 'localhost' || h === '::1' || h === '127.0.0.1' || h.startsWith('127.');
  } catch {
    return false;
  }
}

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
// Canonical dotted-quad only: Rust's `IpAddr::from_str` rejects leading-zero octets.
const IPV4_RE = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;

function parsePortDigits(rawPort) {
  if (!rawPort || !/^[0-9]+$/.test(rawPort)) return null;
  const port = Number(rawPort);
  return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : null;
}

function isCanonicalIpv4(host) {
  return IPV4_RE.test(host) && host.split('.').every((part) => Number(part) <= 255);
}

function isWhatwgNumericLabel(label) {
  return /^(?:[0-9]+|0x[0-9a-f]*)$/i.test(label);
}

/** Mirrors Rust `berth_common::validate_hostname`; returns '' when the host is invalid. */
function canonicalHostname(host) {
  const normalized = String(host || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!normalized || normalized.length > 253 || !normalized.includes('.')) return '';
  const labels = normalized.split('.');
  if (!labels.every((label) => DNS_LABEL_RE.test(label))) return '';
  if (isWhatwgNumericLabel(labels[labels.length - 1])) return '';
  return normalized;
}

/**
 * Mirrors Rust `berth_common::validate_hub_public_url`:
 * returns the canonical `http(s)://<host>[:port]` origin, `''` for empty input, or `null`
 * when invalid. Default ports are dropped and a trailing root dot is normalized away.
 */
export function validateHubPublicUrlClient(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  const s = trimmed.replace(/\/+$/, '');
  if (!s) return null;
  if (s.length > 264 || /[^\x21-\x7e]/.test(s) || /[?#@'"`$;|&\\]/.test(s)) return null;

  const schemeMatch = s.match(/^(https?):\/\//i);
  if (!schemeMatch) return null;
  const scheme = schemeMatch[1].toLowerCase();
  const authority = s.slice(schemeMatch[0].length);
  if (!authority || authority.includes('/')) return null;

  let host = '';
  let port = 0;
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    if (close === -1) return null;
    const rawV6 = authority.slice(1, close);
    const rest = authority.slice(close + 1);
    if (rest) {
      if (!rest.startsWith(':')) return null;
      port = parsePortDigits(rest.slice(1));
      if (port === null) return null;
    }
    try {
      host = `[${new URL(`http://[${rawV6}]/`).hostname.slice(1, -1)}]`;
    } catch {
      return null;
    }
  } else {
    let hostRaw = authority;
    const colon = authority.lastIndexOf(':');
    if (colon !== -1) {
      // More than one colon outside brackets is an unbracketed IPv6 literal: rejected server-side.
      if (authority.slice(0, colon).includes(':')) return null;
      hostRaw = authority.slice(0, colon);
      port = parsePortDigits(authority.slice(colon + 1));
      if (port === null) return null;
    }
    const lower = hostRaw.toLowerCase();
    if (lower === 'localhost') {
      host = 'localhost';
    } else if (isCanonicalIpv4(lower)) {
      host = lower;
    } else {
      host = canonicalHostname(lower);
      if (!host) return null;
    }
  }

  const defaultPort = scheme === 'http' ? 80 : 443;
  return port && port !== defaultPort ? `${scheme}://${host}:${port}` : `${scheme}://${host}`;
}

function fmtMb(v) {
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

export function fmtBytes(bytes) {
  if (bytes === null || bytes === undefined || !Number.isFinite(Number(bytes))) return '—';
  const b = Number(bytes);
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
  return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export const DEFAULT_TRUSTED_LIST = [
  'docker.io',
  'ghcr.io',
  'quay.io',
  'gcr.io',
  'mcr.microsoft.com',
  'public.ecr.aws',
];

const DEFAULT_TRUSTED_REGISTRIES = new Set(DEFAULT_TRUSTED_LIST);

function normalizeImageRule(raw) {
  const trimmed = String(raw || '').trim().replace(/\/+$/, '').toLowerCase();
  if (!trimmed || trimmed === '*') return trimmed;
  const slash = trimmed.indexOf('/');
  const regRaw = slash === -1 ? trimmed : trimmed.slice(0, slash);
  const rest = slash === -1 ? '' : trimmed.slice(slash + 1).replace(/\/+$/, '');
  let reg = regRaw;
  if (regRaw.startsWith('[')) {
    const close = regRaw.indexOf(']');
    if (close !== -1) {
      const v6Raw = regRaw.slice(1, close).replace(/\.+$/, '');
      const rem = regRaw.slice(close + 1);
      try {
        reg = `${new URL(`http://[${v6Raw}]/`).hostname}${rem}`;
      } catch {
        reg = regRaw;
      }
    }
  } else {
    const colon = regRaw.indexOf(':');
    if (colon !== -1) {
      reg = `${regRaw.slice(0, colon).replace(/\.+$/, '')}${regRaw.slice(colon)}`;
    } else {
      reg = regRaw.replace(/\.+$/, '');
      if (reg === 'index.docker.io' || reg === 'registry-1.docker.io') {
        reg = 'docker.io';
      }
    }
  }
  return rest ? `${reg}/${rest}` : reg;
}

export function classifyImagePolicy(allowedImages) {
  if (!Array.isArray(allowedImages)) return 'disabled';
  const rules = allowedImages.map(normalizeImageRule).filter(Boolean);
  if (rules.length === 0) return 'disabled';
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
  const os = (node?.os || '').trim();
  const arch = (node?.arch || '').trim();
  if (!os && !arch) return '';
  return `${os || 'linux'}/${arch || 'unknown'}`;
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
  if (!Array.isArray(allowedImages) || allowedImages.length === 0) return t('imagePolicyDisabled');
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

function msUntil(iso) {
  if (!iso) return Infinity;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return Infinity;
  return d.getTime() - Date.now();
}

export function isAgentExpired(ag) {
  return msUntil(ag?.expires_at) <= 0;
}

export function isAgentExpiringSoon(ag) {
  const ms = msUntil(ag?.expires_at);
  return ms > 0 && ms <= 48 * 3_600_000;
}

export function fmtExpiry(iso) {
  if (!iso) return t('noExpiry');
  const ms = msUntil(iso);
  if (ms <= 0) return t('expired');
  if (ms < 3_600_000) return t('expiresInMins', { n: Math.max(1, Math.ceil(ms / 60_000)) });
  if (ms <= 24 * 3_600_000) return t('expiresInHours', { n: Math.max(1, Math.ceil(ms / 3_600_000)) });
  return t('expiresInDays', { n: Math.ceil(ms / 86_400_000) });
}

function formatPublicUrl(scheme, host, port) {
  const p = Number(port) || 0;
  const def = scheme === 'http' ? 80 : 443;
  return p > 0 && p !== def ? `${scheme}://${host}:${p}` : `${scheme}://${host}`;
}

/**
 * Mirrors Rust `berth_common::parse_domain_pattern`:
 * Accepts `{app}.apps.example.com`, `app-{app}.example.com`, `{app}-app.example.com`,
 * or bare shorthand `apps.example.com` (normalized to `{app}.apps.example.com`).
 */
function parseDomainPattern(raw) {
  let s = String(raw || '').trim().toLowerCase();
  if (!s) return null;
  s = s.replace(/^https?:\/\//, '').replace(/\/+$/, '').replace(/^\.+|\.+$/g, '');
  if (!s || /\s/.test(s) || s.includes('/') || s.includes('*') || s.includes(':')) return null;
  if (!s.includes('{app}')) {
    if (s.includes('{') || s.includes('}')) return null;
    s = `{app}.${s}`;
  }
  const dot = s.indexOf('.');
  if (dot <= 0) return null;
  const label = s.slice(0, dot);
  const parent = s.slice(dot + 1);
  if (!parent || parent.includes('{') || parent.includes('}')) return null;
  if (parent !== 'localhost' && canonicalHostname(parent) !== parent) return null;
  const parts = label.split('{app}');
  if (parts.length !== 2) return null;
  const [prefix, suffix] = parts;
  if (prefix.includes('{') || prefix.includes('}') || suffix.includes('{') || suffix.includes('}')) return null;
  if (prefix && !/^[a-z0-9][a-z0-9-]*$/.test(prefix)) return null;
  if (suffix && !/^[a-z0-9-]*[a-z0-9]$/.test(suffix)) return null;
  if (prefix.length + suffix.length > 23) return null;
  // Mirrors Rust `parse_domain_pattern`: validate the widest sample (40-char app slug).
  if (prefix.length + 40 + suffix.length + 1 + parent.length > 253) return null;
  const pattern = `${prefix}{app}${suffix}.${parent}`;
  return {
    pattern,
    prefix,
    suffix,
    parent,
    wildcard: `*.${parent}`,
    format: (appSlug) => `${prefix}${appSlug}${suffix}.${parent}`,
  };
}

export function inferRootDomainForPresets(rawPattern) {
  const parsed = parseAppUrlTemplate(rawPattern) || parseDomainPattern(rawPattern);
  if (parsed) {
    const labels = parsed.parent.split('.');
    if (labels.length >= 3 && labels[0] === 'apps') return labels.slice(1).join('.');
    return parsed.parent;
  }
  return 'example.com';
}

export function readAppUrlSchemePortHint(raw) {
  const s = String(raw || '').trim();
  const m = s.match(/^(https?):\/\//i);
  const scheme = m ? m[1].toLowerCase() : 'https';
  const portMatch = s.match(/:(\d+)\/*$/);
  let port = 0;
  if (portMatch) {
    const n = Number(portMatch[1]);
    if (Number.isInteger(n) && n >= 1 && n <= 65535) {
      const def = scheme === 'http' ? 80 : 443;
      port = n === def ? 0 : n;
    }
  }
  return { scheme, port };
}

/**
 * Mirrors Rust `berth_common::format_app_url_template`: renders the canonical single-input
 * app URL template from a settings object (`domain_pattern`, `gateway_public_scheme`,
 * `gateway_public_port`) or an explicit `{ scheme, domain_pattern|pattern, port }` object.
 */
export function formatAppUrlTemplate(settings) {
  const pattern = String(settings?.domain_pattern || settings?.pattern || '').trim();
  if (!pattern) return '';
  // Already a full template/URL typed by the user: keep it verbatim.
  if (/^https?:\/\//i.test(pattern)) return pattern;
  const scheme = settings?.scheme === 'http' || settings?.gateway_public_scheme === 'http'
    ? 'http'
    : 'https';
  const rawPort = Number(settings?.port ?? settings?.gateway_public_port) || 0;
  const def = scheme === 'http' ? 80 : 443;
  const port = rawPort === def ? 0 : rawPort;
  return port > 0 ? `${scheme}://${pattern}:${port}` : `${scheme}://${pattern}`;
}

/**
 * Mirrors Rust `berth_common::parse_app_url_template`:
 * Parses one input like `https://{app}.apps.example.com`, `http://app-{app}.example.com:8080`,
 * or `{app}.apps.example.com` into `{ scheme, pattern, port, ... }`.
 * Omitted scheme defaults to `https`; explicit default ports normalize to `0`.
 */
export function parseAppUrlTemplate(raw) {
  const input = String(raw ?? '');
  if (!input || /[\s?#@'"`$;|&\\<>]/.test(input) || /[^\x21-\x7e]/.test(input)) return null;
  const lower = input.toLowerCase();
  let scheme = 'https';
  let rest = input;
  if (lower.startsWith('https://')) {
    rest = input.slice(8);
  } else if (lower.startsWith('http://')) {
    scheme = 'http';
    rest = input.slice(7);
  } else if (lower.includes('://')) {
    return null;
  }
  rest = rest.replace(/\/+$/, '');
  if (!rest || rest.includes('/')) return null;

  let port = 0;
  const colon = rest.lastIndexOf(':');
  if (colon !== -1) {
    const portStr = rest.slice(colon + 1);
    if (!/^\d+$/.test(portStr)) return null;
    const n = Number(portStr);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return null;
    const def = scheme === 'http' ? 80 : 443;
    port = n === def ? 0 : n;
    rest = rest.slice(0, colon);
  }

  const parsed = parseDomainPattern(rest);
  if (!parsed) return null;
  return {
    scheme,
    pattern: parsed.pattern,
    port,
    prefix: parsed.prefix,
    suffix: parsed.suffix,
    parent: parsed.parent,
    wildcard: parsed.wildcard,
    canonicalUrl: formatAppUrlTemplate({ scheme, pattern: parsed.pattern, port }),
    format: (appSlug) => parsed.format(appSlug),
    formatUrl: (appSlug) => formatPublicUrl(scheme, parsed.format(appSlug), port),
  };
}

export function isNoneNodeSentinel(name) {
  return String(name || '').trim().toLowerCase() === '(none)';
}

export function pruneStaleFilters() {
  if (state.appFilterServer !== 'all' && !state.nodes.some((n) => n.id === state.appFilterServer)) {
    state.appFilterServer = 'all';
  }
  if (state.networkFilterApp !== 'all' && !state.apps.some((a) => a.name === state.networkFilterApp)) {
    state.networkFilterApp = 'all';
  }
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

export function routeEffectiveStatus(app) {
  if (!app) return 'stopped';
  const ds = displayStatusOf(app);
  if (ds === 'host_offline') return 'offline';
  if (ds === 'oom' || ds === 'error') return 'issue';
  if (ds !== 'running') return 'stopped';
  const node = state.nodes.find((n) => n.id === app.node_id);
  if (node && !node.online) return 'offline';
  if (node && node.tunnel_connected === false) return 'tunnel_down';
  return 'running';
}

export function statusRank(app) {
  const s = displayStatusOf(app);
  if (s === 'oom' || s === 'error') return 0;
  if (s === 'running') return 1;
  if (s === 'host_offline') return 2;
  return 3;
}

export function appAccessAddress(app) {
  const routes = Array.isArray(app?.routes) ? app.routes : [];
  if (routes.length === 0) return '';
  const first = routes[0];
  return first.public_url || first.domain || '';
}

export function isHttpAddress(addr) {
  return /^https?:\/\//.test(addr || '');
}

export function nodeDisplayState(node) {
  if (node?.online) return 'online';
  if (!node?.enrolled && !node?.last_seen_at) return 'pending';
  return 'offline';
}

export function nodeStatusRank(node) {
  if (node?.online && node.tunnel_connected === false) return 0;
  if (!node?.online && (node?.enrolled || node?.last_seen_at)) return 0;
  if (!node?.online && !node?.enrolled && !node?.last_seen_at) return 1;
  if (node?.accepting_deploys === false) return 2;
  return 3;
}

export function nodeMemPct(node) {
  if (!node?.online || !node?.total_memory_mb) return 0;
  const used = Number(node.used_memory_mb) || 0;
  const total = Number(node.total_memory_mb) || 0;
  return total ? Math.max(0, Math.min(100, Math.round((used / total) * 100))) : 0;
}

export function nodeCpuPct(node) {
  if (!node?.online || !node?.cpu_cores) return 0;
  const used = Number(node.used_cpu_percent) || 0;
  const cores = Number(node.cpu_cores) || 0;
  return cores ? Math.max(0, Math.min(100, Math.round((used / (cores * 100)) * 100))) : 0;
}

export function fmtNodeRam(node) {
  if (!node?.total_memory_mb) return '—';
  if (!node?.online) return `— / ${fmtMem(node.total_memory_mb)}`;
  return `${fmtMem(node.used_memory_mb)} / ${fmtMem(node.total_memory_mb)}`;
}

export function fmtNodeRamRow(node) {
  return `RAM ${fmtNodeRam(node)}`;
}

export function fmtNodeCpu(node) {
  if (!node?.cpu_cores) return '—';
  if (!node?.online) return `— / ${node.cpu_cores}c`;
  return `${fmtMb(node.used_cpu_percent)}% / ${node.cpu_cores}c`;
}

export function fmtNodeCpuRow(node) {
  return `CPU ${fmtNodeCpu(node)}`;
}

export function appMemPct(app) {
  if (displayStatusOf(app) === 'host_offline') return 0;
  const limit = Number(app.memory_mb) || 0;
  const used = Number(app.live_memory_mb) || 0;
  return limit ? Math.max(0, Math.min(100, Math.round((used / limit) * 100))) : 0;
}

export function appCpuPct(app) {
  if (displayStatusOf(app) === 'host_offline') return 0;
  const cpus = Number(app.cpus) || 1;
  const used = Number(app.live_cpu_percent) || 0;
  return Math.max(0, Math.min(100, Math.round((used / (cpus * 100)) * 100)));
}

export function fmtAppRam(app) {
  if (displayStatusOf(app) === 'host_offline') return `— / ${fmtMb(app.memory_mb)} MB`;
  return `${fmtMb(app.live_memory_mb)} / ${fmtMb(app.memory_mb)} MB`;
}

export function fmtAppRamRow(app) {
  return `RAM ${fmtAppRam(app)}`;
}

export function fmtAppCpu(app) {
  if (displayStatusOf(app) === 'host_offline') return `— / ${fmtMb(app.cpus)}c`;
  return `${fmtMb(app.live_cpu_percent)}% / ${fmtMb(app.cpus)}c`;
}

export function fmtAppCpuRow(app) {
  return `CPU ${fmtAppCpu(app)}`;
}

export function usageTone(pct) {
  const n = Number(pct) || 0;
  return n > 85 ? 'danger' : n > 65 ? 'warn' : '';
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
    'app.start': t('srcStart'),
    'app.env_restart': t('srcEnvRestart'),
    'app.restart': t('srcRestart'),
    'app.rollback': t('srcRollback'),
  };
  return map[kind] || kind;
}

// API Client

class ApiError extends Error {
  constructor(message, status, opts = {}) {
    super(message);
    this.status = status;
    this.reloadSuggested = Boolean(opts.reloadSuggested);
  }
}

let onUnauthorized = null;
let requests = new AbortController();

export function cancelSessionRequests() {
  requests.abort();
  requests = new AbortController();
}

export function setUnauthorizedHandler(fn) { onUnauthorized = fn; }

function isHtmlBody(contentType, body) {
  return contentType.includes('text/html') || /^\s*<!doctype\s+html\b|^\s*<html\b/i.test(body);
}

function isCloudflareChallenge(res, contentType, body) {
  const mitigated = (res.headers.get('cf-mitigated') || '').toLowerCase();
  if (mitigated === 'challenge') return true;
  return isHtmlBody(contentType, body) && /cf_chl_opt|\/cdn-cgi\/challenge-platform\//i.test(body);
}

function sanitizePlainError(text, status) {
  const compact = String(text || '').replace(/\s+/g, ' ').trim();
  if (!compact) return `HTTP ${status}`;
  return compact.length > 240 ? `${compact.slice(0, 237)}…` : compact;
}

export async function api(path, opts = {}) {
  const headers = { 'X-Berth-Csrf': '1', ...(opts.headers || {}) };
  if (opts.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  const { signal } = requests;
  let res;
  try {
    res = await fetch(path, {
      ...opts,
      signal,
      credentials: 'same-origin',
      redirect: 'error',
      headers,
      body: opts.body && typeof opts.body === 'object' ? JSON.stringify(opts.body) : opts.body,
    });
  } catch {
    throw new ApiError(t('loginConnError'), 0);
  }
  signal.throwIfAborted();
  if (res.status === 204) return null;
  const contentType = (res.headers.get('content-type') || '').toLowerCase();
  const txt = await res.text();
  signal.throwIfAborted();
  if (isCloudflareChallenge(res, contentType, txt)) {
    throw new ApiError(t('errWafChallenge', { status: res.status }), res.status, { reloadSuggested: true });
  }
  if (res.ok && isHtmlBody(contentType, txt)) {
    throw new ApiError(t('errHtmlProxy', { status: res.status }), res.status, { reloadSuggested: true });
  }
  let data;
  try {
    data = txt ? JSON.parse(txt) : null;
  } catch {
    if (res.ok) throw new ApiError(t('loadErrorDesc'), res.status);
    data = txt;
  }
  if (!res.ok) {
    let message;
    let htmlErr = isHtmlBody(contentType, txt);
    if (data && typeof data === 'object' && typeof data.error === 'string' && data.error.trim()) {
      message = data.error.trim();
    } else if (htmlErr) {
      message = t('errHtmlProxy', { status: res.status });
    } else if (typeof data === 'string' && data.trim()) {
      message = sanitizePlainError(data, res.status);
    } else {
      message = `HTTP ${res.status}`;
    }
    const isAuthCredentialSubmit = path === '/api/v1/auth/login' || path === '/api/v1/auth/password' || path === '/api/v1/setup';
    if (res.status === 401 && state.identity && !isAuthCredentialSubmit && onUnauthorized) {
      onUnauthorized();
    }
    throw new ApiError(message, res.status, { reloadSuggested: htmlErr });
  }
  return data;
}

// Config Snippets & Reverse Proxy Generators

export function validHarnessName(name) {
  return typeof name === 'string' && DNS_LABEL_RE.test(name) && !/^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])$/.test(name);
}

export function skillSetupCmd(os, name, keyId) {
  const origin = validateHubPublicUrlClient(state.settings.hub_public_url);
  if (!['win', 'unix'].includes(os) || !origin || !validHarnessName(name) || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(keyId)) return '';
  const cli = os === 'win'
    ? '& "$env:USERPROFILE\\.config\\berth\\bin\\berth.exe"'
    : '"$HOME/.config/berth/bin/berth"';
  return `${cli} --harness ${name} connect --url '${origin}' --key-id ${keyId}`;
}

export function skillPromptText(name) {
  const origin = validateHubPublicUrlClient(state.settings.hub_public_url);
  if (!origin || !validHarnessName(name)) return '';
  const ver = `v${state.hubVersion}`;
  return state.lang === 'zh'
    ? `请为当前 Harness 安装 berth-deploy Skill（npx -y skills add L4nterns/berth -g，或从 ${origin}/api/v1/skill/SKILL.md 获取技能及引用文档），按技能说明检查并安装共享的 berth CLI（${ver}）。当前 Harness 名为 ${name}，每次操作均使用 berth --harness ${name}。请勿读取密钥，我会在终端中完成接入。`
    : `Install berth-deploy for this Harness via npx -y skills add L4nterns/berth -g or fetch ${origin}/api/v1/skill/SKILL.md and its references. Follow the skill to check and install the shared berth CLI (${ver}). Use berth --harness ${name} for every operation in this Harness. I will connect in my terminal. Never read my key.`;
}

export function localDialAddr(raw, fallback) {
  const s = String(raw || '').trim() || fallback;
  if (s.startsWith('0.0.0.0:')) return `127.0.0.1:${s.slice('0.0.0.0:'.length)}`;
  const v6Any = s.match(/^\[0*(?::0*)*\]:(\d+)$/);
  if (v6Any) return `[::1]:${v6Any[1]}`;
  return s;
}

export function nodeJoinSystemdCmd(node = null) {
  const hubListen = localDialAddr(state.settings?.hub_listen, '127.0.0.1:8081');
  const hubUrl = validateHubPublicUrlClient(node?.colocated ? `http://${hubListen}` : effectiveHubOrigin());
  const version = `v${state.hubVersion}`;
  if (!hubUrl || !/^v\d+\.\d+\.\d+$/.test(version)) return '';
  const parts = [`node --version ${version} --hub-url '${hubUrl}'`];
  if (node?.require_gvisor) parts.push('--require-gvisor');
  if (node && Array.isArray(node.allowed_images)) {
    const cur = node.allowed_images.map((s) => String(s || '').trim()).filter(Boolean);
    const isDefault = cur.length === DEFAULT_TRUSTED_LIST.length
      && cur.every((v, i) => v.toLowerCase() === DEFAULT_TRUSTED_LIST[i]);
    if (cur.length === 0) {
      parts.push('--allowed-images none');
    } else if (!isDefault) {
      if (cur.some((rule) => !/^[a-zA-Z0-9._:/\[\]*-]+$/.test(rule))) return '';
      parts.push(`--allowed-images '${cur.join(',')}'`);
    }
  }
  if (node && Number.isFinite(Number(node.max_image_size_mb)) && Number(node.max_image_size_mb) !== 2048) {
    parts.push(`--max-image-size-mb ${Number(node.max_image_size_mb)}`);
  }
  // Leave stdin attached to the terminal for sudo and the hidden key prompt.
  return `(
  set -e
  installer=$(mktemp)
  trap 'rm -f -- "$installer"' EXIT
  curl -fsSL https://github.com/L4nterns/berth/releases/download/${version}/install.sh -o "$installer"
  set -- sh "$installer" ${parts.join(' ')}
  if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
)`;
}

function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function parseHubOriginInfo(raw) {
  const norm = validateHubPublicUrlClient(raw);
  if (!norm) return null;
  try {
    const u = new URL(norm);
    const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    const isHttp = u.protocol === 'http:';
    const extPort = u.port ? Number(u.port) : (isHttp ? 80 : 443);
    const nonDefPort = (isHttp && extPort !== 80) || (!isHttp && extPort !== 443);
    const isDomain = Boolean(canonicalHostname(host) && !host.endsWith('.localhost'));
    return { origin: norm, host, isHttp, extPort, nonDefPort, isDomain };
  } catch {
    return null;
  }
}

export function generateHubProxyConfig(kind, settings) {
  const info = parseHubOriginInfo(settings.hub_public_url || '');
  if (!info) return '';
  const hubListen = localDialAddr(settings.hub_listen, '127.0.0.1:8081');

  if (kind === 'caddy') {
    const schemePrefix = info.isHttp ? 'http://' : '';
    const portSuffix = info.nonDefPort ? `:${info.extPort}` : '';
    const caddyHubSite = `${schemePrefix}${info.host}${portSuffix}`;
    return `${t('proxyCaddyHubHead', { hub: info.host })}

${caddyHubSite} {
    reverse_proxy ${hubListen}
}`;
  }

  if (kind === 'cloudflare') {
    return `${t('proxyCfHubHead', { hub: info.host })}
${t('proxyCfNote')}

ingress:
  - hostname: ${info.host}
    service: http://${hubListen}
  - service: http_status:404`;
  }

  const listenSuffix = info.isHttp ? '' : ' ssl';
  const tlsLines = info.isHttp
    ? ''
    : `\n    # ssl_certificate     /etc/letsencrypt/live/${info.host}/fullchain.pem;\n    # ssl_certificate_key /etc/letsencrypt/live/${info.host}/privkey.pem;\n`;
  return `${t('proxyNginxHubHead', { hub: info.host })}

map $http_upgrade $berth_hub_connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen ${info.extPort}${listenSuffix};
    listen [::]:${info.extPort}${listenSuffix};
    server_name ${info.host};${tlsLines}
    ${t('proxyNginxBodyHint')}
    client_max_body_size 32m;

    location / {
        proxy_pass http://${hubListen};
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $berth_hub_connection_upgrade;
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}`;
}

export function generateAppsProxyConfig(kind, settings) {
  const parsed = parseAppUrlTemplate(formatAppUrlTemplate(settings));
  if (!parsed) return '';
  const isHttp = parsed.scheme === 'http';
  const extPort = parsed.port > 0 ? parsed.port : (isHttp ? 80 : 443);
  const nonDefPort = (isHttp && extPort !== 80) || (!isHttp && extPort !== 443);
  const dnsWildcard = parsed.wildcard;
  const listen = localDialAddr(settings.gateway_listen, '127.0.0.1:8082');
  const readTimeout = Math.max(600, Number(settings.gateway_timeout_secs) || 120);
  const escapedParent = escapeRegex(parsed.parent);
  const hasAffix = Boolean(parsed.prefix || parsed.suffix);
  const maxMiddle = Math.max(0, 61 - parsed.prefix.length - parsed.suffix.length);
  const labelRegex = `${escapeRegex(parsed.prefix)}[a-z0-9](?:[a-z0-9-]{0,${maxMiddle}}[a-z0-9])?${escapeRegex(parsed.suffix)}`;
  const hostRegex = `^${labelRegex}\\.${escapedParent}$`;

  if (kind === 'caddy') {
    const schemePrefix = isHttp ? 'http://' : '';
    const portSuffix = nonDefPort ? `:${extPort}` : '';
    const caddyAppSite = `${schemePrefix}${dnsWildcard}${portSuffix}`;
    const caddyHead = isHttp
      ? t('proxyCaddyAppsHttpHead', { pattern: parsed.pattern, wildcard: dnsWildcard })
      : `${t('proxyCaddyAppsHttpsHead', { pattern: parsed.pattern, wildcard: dnsWildcard })}\n${t('proxyCaddyHttpsNote')}`;
    const tlsComment = isHttp
      ? ''
      : `\n    # tls {\n    #     dns cloudflare {env.CF_API_TOKEN}\n    # }\n`;
    const appBody = hasAffix
      ? `\n    @berth header_regexp Host (?i)^${labelRegex}\\.${escapedParent}(?::\\d+)?$\n    handle @berth {\n        reverse_proxy ${listen}\n    }\n    handle {\n        respond 404\n    }`
      : `\n    reverse_proxy ${listen}`;
    return `${caddyHead}

${caddyAppSite} {${tlsComment}${appBody}
}`;
  }

  if (kind === 'cloudflare') {
    return `${t('proxyCfAppsHead', { pattern: parsed.pattern, wildcard: dnsWildcard })}

ingress:
  - hostname: "${dnsWildcard}"
    service: http://${listen}
  - service: http_status:404`;
  }

  const listenSuffix = isHttp ? '' : ' ssl';
  const tlsLines = isHttp
    ? ''
    : `\n    # ssl_certificate     /etc/letsencrypt/live/${parsed.parent}/fullchain.pem;\n    # ssl_certificate_key /etc/letsencrypt/live/${parsed.parent}/privkey.pem;\n`;
  return `${t('proxyNginxAppsHead', { pattern: parsed.pattern, wildcard: dnsWildcard })}

map $http_upgrade $berth_apps_connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen ${extPort}${listenSuffix};
    listen [::]:${extPort}${listenSuffix};
    server_name "~${hostRegex}";${tlsLines}
    client_max_body_size 32m;

    location / {
        proxy_pass http://${listen};
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $berth_apps_connection_upgrade;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout ${readTimeout}s;
        proxy_send_timeout ${readTimeout}s;
    }
}`;
}
