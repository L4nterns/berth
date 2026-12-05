import { ICONS } from './icons.js';
import {
  state, el, t, esc, api, toast, copyText, setUnauthorizedHandler,
  fmtMb, fmtMem, isIpOnlyGateway, isAdmin, agentOwnerScope,
  clampDraftToCeiling, displayStatusOf, appMemPct, appCpuPct, memTone,
  shortOrigin, portBindErrorCount,
} from './core.js';
import {
  renderAuth, renderShell, renderOverview, renderApps, renderAppsGridHtml, renderServers,
  renderAgents, renderUsers, renderNetwork, renderNetworkPreviewBox, renderNetworkAdvancedSummary,
  renderEdgeProxyCardHtml, renderActivity, renderActivityListHtml,
} from './views.js';
import {
  buildModalSpec, renderModalFrame, renderCmdkFrame, renderCmdkListHtml, renderLiveDeploy,
  renderAgentGuardrailSummary,
} from './modals.js';

// ---------------------------------------------------------------------------
// Theme, Language & Mobile Drawer State
// ---------------------------------------------------------------------------

function applyTheme() {
  document.documentElement.dataset.theme = state.theme;
  localStorage.setItem('berth_theme', state.theme);
  const meta = el('meta-theme-color');
  if (meta) meta.setAttribute('content', state.theme === 'light' ? '#f6f8fb' : '#080a0f');
  document.querySelectorAll('[data-theme-icon]').forEach((node) => {
    node.innerHTML = state.theme === 'dark' ? ICONS.sun : ICONS.moon;
  });
}

function toggleTheme() {
  state.theme = state.theme === 'dark' ? 'light' : 'dark';
  applyTheme();
}

function toggleLang() {
  state.lang = state.lang === 'zh' ? 'en' : 'zh';
  localStorage.setItem('berth_lang', state.lang);
  document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
  renderAll();
}

function setMobileNav(open) {
  state.mobileNavOpen = Boolean(open);
  el('sidebar-el')?.classList.toggle('open', state.mobileNavOpen);
  el('mobile-backdrop')?.classList.toggle('open', state.mobileNavOpen);
  document.body.classList.toggle('nav-open', state.mobileNavOpen);
}

// ---------------------------------------------------------------------------
// Rendering & Flicker-Free DOM State Preservation
// ---------------------------------------------------------------------------

function updateNavChrome() {
  const runningApps = state.apps.filter((a) => displayStatusOf(a) === 'running').length;
  const onlineNodes = state.nodes.filter((n) => n.online).length;
  const activeAgents = state.agents.filter((a) => !a.revoked).length;
  const activeUsers = state.users.filter((u) => !u.disabled).length;

  const setTxt = (id, v) => { const n = el(id); if (n) n.textContent = String(v); };
  setTxt('nav-cnt-apps', `${runningApps}/${state.apps.length}`);
  setTxt('nav-cnt-servers', `${onlineNodes}/${state.nodes.length}`);
  setTxt('nav-cnt-agents', activeAgents);
  setTxt('nav-cnt-users', activeUsers);

  const netDot = el('nav-dot-network');
  if (netDot) {
    const netConfigured = Boolean(state.settings.base_domain || state.settings.gateway_public_host);
    const netPortErrs = portBindErrorCount();
    netDot.innerHTML = !state.dataLoaded
      ? ''
      : netPortErrs > 0
        ? '<span class="dot dot-danger"></span>'
        : !netConfigured
          ? '<span class="dot dot-warn"></span>'
          : '';
  }

  const mobTitle = el('mobile-title-el');
  if (mobTitle) {
    const titles = {
      overview: t('navOverview'), apps: state.selectedApp?.name || t('navApps'),
      servers: state.selectedNode?.name || t('navServers'), agents: t('navAgents'),
      users: t('navUsers'), network: t('navNetwork'), activity: t('navActivity'),
    };
    mobTitle.textContent = titles[state.view] || 'Berth';
  }

  document.querySelectorAll('[data-nav]').forEach((btn) => {
    const active = btn.dataset.nav === state.view;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-current', active ? 'page' : 'false');
  });

  const livePill = el('live-status-pill');
  if (livePill) {
    livePill.innerHTML = `<span class="${state.liveConnected ? 'pulse-dot' : 'pulse-dot-warn'}"></span><span>${esc(state.liveConnected ? t('liveConnected') : t('liveReconnecting'))}</span>`;
  }
}

function snapshotPaneState(pane) {
  const snap = { forms: {}, focusId: '', selection: null, logScroll: null, netAdvOpen: null };
  for (const formId of ['network-form', 'env-form']) {
    const f = pane.querySelector(`#${formId}`);
    if (!f) continue;
    const vals = {};
    for (const field of f.elements) {
      if (!field.name || field.type === 'submit' || field.type === 'button') continue;
      vals[field.name] = field.type === 'checkbox' ? field.checked : field.value;
    }
    snap.forms[formId] = vals;
  }
  const netAdv = pane.querySelector('#net-advanced-details');
  if (netAdv) snap.netAdvOpen = netAdv.open;
  const active = document.activeElement;
  if (active && pane.contains(active) && active.id) {
    snap.focusId = active.id;
    try {
      if (typeof active.selectionStart === 'number') {
        snap.selection = [active.selectionStart, active.selectionEnd];
      }
    } catch {}
  }
  const logBox = el('live-log-box');
  if (logBox) snap.logScroll = logBox.scrollTop;
  return snap;
}

function restorePaneState(pane, snap) {
  for (const [formId, vals] of Object.entries(snap.forms)) {
    const f = pane.querySelector(`#${formId}`);
    if (!f) continue;
    let touchedNet = false;
    for (const [name, val] of Object.entries(vals)) {
      const field = f.elements[name];
      if (!field) continue;
      if (field.type === 'checkbox') {
        field.checked = Boolean(val);
      } else if (field.value !== val) {
        field.value = val;
        if (formId === 'network-form') touchedNet = true;
      }
    }
    if (formId === 'network-form' && vals.gateway_public_scheme) {
      if (vals.gateway_public_scheme !== (state.settings.gateway_public_scheme || 'https')) {
        touchedNet = true;
      }
      syncNetSchemeUi(vals.gateway_public_scheme);
    }
    if (touchedNet) updateNetworkPreview();
  }
  if (snap.netAdvOpen !== null) {
    const netAdv = pane.querySelector('#net-advanced-details');
    if (netAdv) netAdv.open = snap.netAdvOpen;
  }
  if (snap.focusId) {
    const next = el(snap.focusId);
    if (next) {
      next.focus({ preventScroll: true });
      if (snap.selection) {
        try { next.setSelectionRange(snap.selection[0], snap.selection[1]); } catch {}
      }
    }
  }
  const logBox = el('live-log-box');
  if (logBox) {
    logBox.scrollTop = state.logFollow ? logBox.scrollHeight : (snap.logScroll ?? 0);
  }
}

function renderMain({ preserveInputs = false } = {}) {
  const pane = el('main-pane');
  if (!pane) return;
  if (!state.dataLoaded) {
    pane.innerHTML = `<div class="page-body"><div class="empty"><div class="empty-title t2">${esc(t('loadingData'))}</div></div></div>`;
    updateNavChrome();
    return;
  }
  const snap = preserveInputs ? snapshotPaneState(pane) : null;
  let html = '';
  if (state.view === 'overview') html = renderOverview();
  else if (state.view === 'apps') html = renderApps();
  else if (state.view === 'servers') html = renderServers();
  else if (state.view === 'agents') html = renderAgents();
  else if (state.view === 'users' && isAdmin()) html = renderUsers();
  else if (state.view === 'network' && isAdmin()) html = renderNetwork();
  else if (state.view === 'activity' && isAdmin()) html = renderActivity();
  else html = renderOverview();
  pane.innerHTML = html;
  updateNavChrome();
  if (snap) {
    restorePaneState(pane, snap);
  } else if (state.view === 'apps' && state.selectedApp && state.appTab === 'logs') {
    const box = el('live-log-box');
    if (box && state.logFollow) box.scrollTop = box.scrollHeight;
  }
}

let modalReturnFocus = null;
let cmdkReturnFocus = null;

function focusFirstInDialog(container) {
  if (!container) return;
  const auto = container.querySelector('[autofocus]');
  if (auto) { auto.focus(); return; }
  const primary = container.querySelector('.modal-foot .btn-primary, .modal-foot .btn-danger, .modal-foot .btn, [data-modal-close]');
  primary?.focus();
}

function trapDialogTab(e, container) {
  if (!container) return;
  const focusables = [...container.querySelectorAll(
    'a[href], button:not(:disabled), input:not(:disabled):not([type="hidden"]), select:not(:disabled), textarea:not(:disabled), summary, [tabindex]:not([tabindex="-1"])',
  )].filter((n) => n.offsetParent !== null || n.getClientRects().length > 0);
  if (!focusables.length) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  if (e.shiftKey && (document.activeElement === first || !container.contains(document.activeElement))) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && (document.activeElement === last || !container.contains(document.activeElement))) {
    e.preventDefault();
    first.focus();
  }
}

function paintModal() {
  const root = el('modal-root');
  if (!root) return;
  const spec = buildModalSpec();
  if (!spec) {
    root.innerHTML = '';
    document.body.classList.remove('modal-open');
    return;
  }
  document.body.classList.add('modal-open');
  const existing = root.querySelector('.modal');
  if (existing && existing.dataset.modalType === spec.type) {
    existing.className = `modal ${spec.size || ''}`.trim();
    const titleEl = el('modal-title-el');
    const bodyEl = el('modal-body-el');
    const footEl = el('modal-foot-el');
    const prevScroll = bodyEl ? bodyEl.scrollTop : 0;
    if (titleEl) titleEl.textContent = spec.title;
    if (bodyEl) {
      bodyEl.innerHTML = spec.body;
      bodyEl.scrollTop = prevScroll;
    }
    if (footEl) {
      footEl.className = 'modal-foot';
      footEl.innerHTML = spec.foot || '';
      footEl.hidden = !spec.foot;
    }
    return;
  }
  const entering = !existing;
  root.innerHTML = renderModalFrame(spec, entering);
  const mEl = root.querySelector('.modal');
  if (entering && mEl) {
    mEl.addEventListener('animationend', () => mEl.classList.remove('is-entering'), { once: true });
  }
  focusFirstInDialog(mEl);
}

function paintCmdk() {
  const root = el('cmdk-root');
  if (!root) return;
  if (!state.cmdkOpen) {
    root.innerHTML = '';
    return;
  }
  const existingList = el('cmdk-list-el');
  if (existingList) {
    existingList.innerHTML = renderCmdkListHtml();
    existingList.querySelector('.cmdk-item.active')?.scrollIntoView({ block: 'nearest' });
    return;
  }
  root.innerHTML = renderCmdkFrame(true);
  const box = root.querySelector('.cmdk-box');
  box?.addEventListener('animationend', () => box.classList.remove('is-entering'), { once: true });
  const inp = el('cmdk-input');
  if (inp) {
    inp.focus();
    inp.setSelectionRange(inp.value.length, inp.value.length);
  }
}

function paintLiveDeploy() {
  const root = el('live-deploy-root');
  if (!root) return;
  root.innerHTML = renderLiveDeploy();
  const logBox = root.querySelector('.log-box');
  if (logBox) logBox.scrollTop = logBox.scrollHeight;
}

function renderAll() {
  const appRoot = el('app');
  if (!appRoot) return;
  if (!state.identity) {
    setMobileNav(false);
    appRoot.innerHTML = renderAuth();
  } else {
    appRoot.innerHTML = renderShell();
    document.body.classList.toggle('nav-open', state.mobileNavOpen);
    renderMain({ preserveInputs: true });
  }
  paintModal();
  paintCmdk();
  paintLiveDeploy();
}

// ---------------------------------------------------------------------------
// Data Loading & Live SSE
// ---------------------------------------------------------------------------

async function loadCoreData({ silent = false, preserveInputs = false } = {}) {
  if (state.refreshing) {
    state.pendingRefresh = {
      silent: Boolean(state.pendingRefresh ? state.pendingRefresh.silent && silent : silent),
      preserveInputs: Boolean(state.pendingRefresh?.preserveInputs || preserveInputs),
    };
    return;
  }
  state.refreshing = true;
  try {
    const admin = isAdmin();
    const reqs = [
      api('/api/v1/me'),
      api('/api/v1/apps'),
      api('/api/v1/nodes'),
      api('/api/v1/agents'),
    ];
    if (admin) {
      reqs.push(
        api('/api/v1/users'),
        api('/api/v1/gateway'),
        api('/api/v1/activity?limit=160'),
        api('/api/v1/routes'),
      );
    }
    const results = await Promise.allSettled(reqs);
    const anyFailed = results.some((r) => r.status === 'rejected');
    if (results[0].status === 'fulfilled' && results[0].value) state.identity = results[0].value;
    if (results[1].status === 'fulfilled') state.apps = Array.isArray(results[1].value) ? results[1].value : [];
    if (results[2].status === 'fulfilled') state.nodes = Array.isArray(results[2].value) ? results[2].value : [];
    if (results[3].status === 'fulfilled') state.agents = Array.isArray(results[3].value) ? results[3].value : [];
    if (admin) {
      if (results[4]?.status === 'fulfilled') state.users = Array.isArray(results[4].value) ? results[4].value : [];
      if (results[5]?.status === 'fulfilled') state.settings = { ...state.settings, ...results[5].value };
      if (results[6]?.status === 'fulfilled') state.audit = Array.isArray(results[6].value) ? results[6].value : [];
      if (results[7]?.status === 'fulfilled') state.routes = Array.isArray(results[7].value) ? results[7].value : [];
    } else {
      state.users = [];
      state.audit = [];
      if (state.identity?.gateway) {
        state.settings = { ...state.settings, ...state.identity.gateway };
      }
      state.routes = state.apps.flatMap((a) => (Array.isArray(a.routes) ? a.routes : []));
    }
    state.dataLoaded = true;
    state.coreError = anyFailed ? t('loadErrorDesc') : '';

    if (state.selectedApp) {
      state.selectedApp = state.apps.find((a) => a.name === state.selectedApp.name) || null;
    }
    if (state.selectedNode) {
      state.selectedNode = state.nodes.find((n) => n.id === state.selectedNode.id) || null;
    }

    if (!silent) {
      renderMain({ preserveInputs });
    } else {
      updateNavChrome();
      patchLiveMetricsFromState();
    }
    if (state.modal?.type === 'node_join') paintModal();
  } finally {
    state.refreshing = false;
    if (state.pendingRefresh) {
      const next = state.pendingRefresh;
      state.pendingRefresh = null;
      loadCoreData(next);
    }
  }
}

async function loadAppDetails(appName, { preserveInputs = false } = {}) {
  const token = ++state.routeToken;
  const [relRes, envRes] = await Promise.allSettled([
    api(`/api/v1/apps/${encodeURIComponent(appName)}/releases`),
    api(`/api/v1/apps/${encodeURIComponent(appName)}/env`),
  ]);
  if (token !== state.routeToken || state.selectedApp?.name !== appName) return;
  if (relRes.status === 'fulfilled') state.releases = Array.isArray(relRes.value) ? relRes.value : [];
  if (envRes.status === 'fulfilled') {
    state.envEntries = Array.isArray(envRes.value?.entries) ? envRes.value.entries : [];
  }
  state.appDetailsLoaded = true;
  renderMain({ preserveInputs });
}

let imeComposing = false;
document.addEventListener('compositionstart', () => { imeComposing = true; });
document.addEventListener('compositionend', () => { imeComposing = false; });

let refreshTimer = null;
function scheduleRefresh({ silent = false } = {}) {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => {
    const active = document.activeElement;
    const editingForm = imeComposing || (active && ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName)
      && active.closest('#network-form, #env-form, .search-field'));
    loadCoreData({ silent: silent || Boolean(editingForm), preserveInputs: true });
  }, 220);
}

function patchLiveMetricsFromState() {
  for (const n of state.nodes) {
    const pct = n.total_memory_mb ? Math.min(100, Math.round((n.used_memory_mb / n.total_memory_mb) * 100)) : 0;
    document.querySelectorAll(`[data-live-node="${CSS.escape(n.id)}"]`).forEach((card) => {
      const lbl = card.querySelector('[data-live="node-ram"]');
      const bar = card.querySelector('[data-live-bar="node-ram"]');
      if (lbl) lbl.textContent = `${fmtMem(n.used_memory_mb)} / ${fmtMem(n.total_memory_mb)}`;
      if (bar) {
        bar.style.width = `${pct}%`;
        bar.className = `meter-fill ${memTone(pct)}`;
      }
    });
  }
  for (const a of state.apps) {
    const mp = appMemPct(a);
    const cp = appCpuPct(a);
    document.querySelectorAll(`[data-live-app="${CSS.escape(a.name)}"]`).forEach((card) => {
      const r = card.querySelector('[data-live="ram"]');
      const rb = card.querySelector('[data-live-bar="ram"]');
      const c = card.querySelector('[data-live="cpu"]');
      const cb = card.querySelector('[data-live-bar="cpu"]');
      const rr = card.querySelector('[data-live="ram-row"]');
      const cr = card.querySelector('[data-live="cpu-row"]');
      if (r) r.textContent = `${fmtMb(a.live_memory_mb)} / ${fmtMb(a.memory_mb)} MB`;
      if (rb) { rb.style.width = `${mp}%`; rb.className = `meter-fill ${memTone(mp)}`; }
      if (c) c.textContent = `${fmtMb(a.live_cpu_percent)}% / ${fmtMb(a.cpus)}c`;
      if (cb) { cb.style.width = `${cp}%`; cb.className = `meter-fill ${cp > 85 ? 'danger' : cp > 65 ? 'warn' : ''}`; }
      if (rr) rr.textContent = `${fmtMb(a.live_memory_mb)} / ${fmtMb(a.memory_mb)} MB`;
      if (cr) cr.textContent = `CPU ${fmtMb(a.live_cpu_percent)}%`;
    });
  }
}

let liveDeployHideTimer = null;
function handleLiveDeployEvent(ev) {
  const appName = ev.app_name || '';
  clearTimeout(liveDeployHideTimer);
  const cur = (state.liveDeploy && state.liveDeploy.app === appName && state.liveDeploy.release_id === ev.release_id)
    ? state.liveDeploy
    : {
      app: appName,
      release_id: ev.release_id,
      stage: ev.stage || 'pulling',
      lastActiveStage: 'pulling',
      failedStage: null,
      logs: [],
      done: false,
      failed: false,
    };
  if (ev.stage && ev.stage !== 'failed' && ev.stage !== 'done') {
    cur.lastActiveStage = ev.stage;
  }
  cur.stage = ev.stage || cur.stage;
  cur.message = ev.line || '';
  if (ev.line) {
    cur.logs.push(ev.line);
    if (cur.logs.length > 80) cur.logs.shift();
  }
  if (ev.stage === 'done') {
    cur.done = true;
    cur.failed = false;
    liveDeployHideTimer = setTimeout(() => { state.liveDeploy = null; paintLiveDeploy(); }, 7000);
    scheduleRefresh();
  } else if (ev.stage === 'failed') {
    cur.failed = true;
    cur.failedStage = cur.lastActiveStage || 'pulling';
    scheduleRefresh();
  }
  state.liveDeploy = cur;
  paintLiveDeploy();
}

function connectEvents() {
  disconnectEvents();
  const es = new EventSource('/api/v1/events');
  state.eventStream = es;
  es.onopen = () => {
    const wasDisconnected = state.liveDisconnected;
    state.liveConnected = true;
    state.liveDisconnected = false;
    updateNavChrome();
    if (wasDisconnected) {
      scheduleRefresh();
      if (state.selectedApp) loadAppDetails(state.selectedApp.name, { preserveInputs: true });
    }
  };
  es.onerror = () => {
    state.liveConnected = false;
    state.liveDisconnected = true;
    updateNavChrome();
  };
  es.onmessage = (e) => {
    let ev;
    try { ev = JSON.parse(e.data); } catch { return; }
    if (ev.kind === 'metrics_updated') {
      scheduleRefresh({ silent: true });
    } else if (ev.kind === 'sync_required') {
      scheduleRefresh();
      if (state.selectedApp) loadAppDetails(state.selectedApp.name, { preserveInputs: true });
    } else if (ev.kind === 'deploy_progress') {
      handleLiveDeployEvent(ev);
    } else if (ev.kind === 'node_updated' || ev.kind === 'app_updated' || ev.kind === 'gateway_updated') {
      scheduleRefresh();
      if (ev.kind === 'app_updated') {
        if (state.liveDeploy && state.liveDeploy.app === ev.app_name && ev.status === 'running') {
          state.liveDeploy.done = true;
          state.liveDeploy.stage = 'done';
          paintLiveDeploy();
          clearTimeout(liveDeployHideTimer);
          liveDeployHideTimer = setTimeout(() => { state.liveDeploy = null; paintLiveDeploy(); }, 5000);
        }
        if (state.selectedApp && ev.app_name === state.selectedApp.name) {
          loadAppDetails(ev.app_name, { preserveInputs: true });
          if (state.appTab === 'logs' && ev.status === 'running' && state.logStatus === 'closed') {
            openLogStream(ev.app_name);
          }
        }
      }
    }
  };
}

function disconnectEvents() {
  if (state.eventStream) {
    state.eventStream.close();
    state.eventStream = null;
  }
  state.liveConnected = false;
  state.liveDisconnected = false;
}

// ---------------------------------------------------------------------------
// App Live Log Stream
// ---------------------------------------------------------------------------

function closeLogStream() {
  if (state.logStream) {
    state.logStream.close();
    state.logStream = null;
  }
  state.logApp = null;
  state.logStatus = 'idle';
}

function refreshLogBoxDom() {
  const box = el('live-log-box');
  if (!box) return;
  const q = state.logFilter.trim().toLowerCase();
  const lines = q ? state.logLines.filter((l) => l.toLowerCase().includes(q)) : state.logLines;
  box.textContent = lines.length ? lines.join('\n') : t('logEmpty');
  const cnt = el('log-count');
  if (cnt) cnt.textContent = t('logLinesFmt', { n: state.logLines.length });
  const btnClr = el('btn-log-clear');
  const btnDl = el('btn-log-download');
  if (btnClr) btnClr.disabled = state.logLines.length === 0;
  if (btnDl) btnDl.disabled = state.logLines.length === 0;
  const btnF = el('btn-log-follow');
  if (btnF) {
    const lbl = state.logFollow ? t('logFollowing') : (state.logUnseen > 0 ? t('logNewLines', { n: state.logUnseen }) : t('logPaused'));
    btnF.innerHTML = `${state.logFollow ? ICONS.pause : ICONS.play}<span>${esc(lbl)}</span>`;
  }
  if (state.logFollow) box.scrollTop = box.scrollHeight;
}

function setLogStatusDom(status) {
  state.logStatus = status;
  const badge = el('log-status');
  if (badge) {
    const cls = status === 'live' ? 'ok' : status === 'connecting' ? 'warn' : status === 'closed' ? 'danger' : 'muted';
    const lbl = status === 'live' ? t('logLive') : status === 'connecting' ? t('logConnecting') : status === 'closed' ? t('logClosed') : t('stopped');
    badge.className = `status-label ${cls}`;
    badge.innerHTML = `<span class="${status === 'live' ? 'pulse-dot' : 'dot'}"></span>${esc(lbl)}`;
  }
  const recon = el('btn-log-reconnect');
  if (recon) recon.disabled = status === 'live' || status === 'connecting';
}

function openLogStream(appName) {
  if (state.logStream && state.logApp === appName) return;
  closeLogStream();
  state.logApp = appName;
  state.logLines = [];
  state.logUnseen = 0;
  state.logFollow = true;
  setLogStatusDom('connecting');
  const es = new EventSource(`/api/v1/apps/${encodeURIComponent(appName)}/logs?tail=250&follow=true`);
  state.logStream = es;
  es.onopen = () => setLogStatusDom('live');
  es.onmessage = (e) => {
    state.logLines.push(e.data);
    if (state.logLines.length > 2500) state.logLines.splice(0, 500);
    if (!state.logFollow) state.logUnseen += 1;
    refreshLogBoxDom();
  };
  es.addEventListener('error', (e) => {
    if (e.data) {
      state.logLines.push(`[error] ${e.data}`);
      refreshLogBoxDom();
    }
  });
  es.onerror = () => {
    es.close();
    if (state.logStream === es) {
      state.logStream = null;
      setLogStatusDom('closed');
    }
  };
}

// ---------------------------------------------------------------------------
// Hash Routing
// ---------------------------------------------------------------------------

function navigate(hash) {
  setMobileNav(false);
  if (window.location.hash === hash) {
    syncRoute();
  } else {
    window.location.hash = hash;
  }
}

function safeDecodeSegment(seg) {
  try { return decodeURIComponent(seg); } catch { return seg; }
}

function syncRoute() {
  if (!state.identity) return;
  const raw = (window.location.hash || '#/overview').replace(/^#\/?/, '');
  const parts = raw.split('/').filter(Boolean).map(safeDecodeSegment);
  const root = parts[0] || 'overview';

  closeLogStream();
  state.selectedApp = null;
  state.selectedNode = null;
  state.appDetailsLoaded = false;

  if (root === 'apps') {
    state.view = 'apps';
    if (parts[1]) {
      const app = state.apps.find((a) => a.name === parts[1]);
      if (app) {
        state.selectedApp = app;
        state.appTab = ['overview', 'logs', 'env', 'releases'].includes(parts[2]) ? parts[2] : 'overview';
        state.appDetailsLoaded = false;
        state.releases = [];
        state.envEntries = [];
        loadAppDetails(app.name);
        if (state.appTab === 'logs') setTimeout(() => openLogStream(app.name), 0);
      } else {
        toast(t('appNotFound'), 'err');
      }
    }
  } else if (root === 'servers') {
    state.view = 'servers';
    if (parts[1]) {
      const node = state.nodes.find((n) => n.id === parts[1] || n.name === parts[1]);
      if (node) state.selectedNode = node;
      else toast(t('nodeNotFound'), 'err');
    }
  } else if (['overview', 'agents'].includes(root)) {
    state.view = root;
  } else if (isAdmin() && ['users', 'network', 'activity'].includes(root)) {
    state.view = root;
  } else {
    state.view = 'overview';
  }
  renderMain();
}

// ---------------------------------------------------------------------------
// Modal Builders & Actions
// ---------------------------------------------------------------------------

function openModal(modal) {
  if (!state.modal && document.activeElement instanceof HTMLElement) {
    modalReturnFocus = document.activeElement;
  }
  state.modal = modal;
  paintModal();
}

function closeModal() {
  state.modal = null;
  paintModal();
  if (modalReturnFocus && modalReturnFocus.isConnected) {
    modalReturnFocus.focus({ preventScroll: true });
  }
  modalReturnFocus = null;
}

function parseNumField(field) {
  if (!field) return null;
  const raw = String(field.value ?? '').trim();
  if (raw === '') return NaN;
  return Number(raw);
}

function openAgentModal(ag = null) {
  const g = ag?.guardrails || {};
  const isRead = ag?.access === 'read';
  const ipOnly = isIpOnlyGateway();
  const { ceiling, nodeCeiling, selectableApps } = agentOwnerScope(ag);
  const liveNodeNames = new Set(state.nodes.map((n) => n.name));
  const liveNodeCeiling = nodeCeiling.filter((name) => name !== '(none)' && liveNodeNames.has(name));
  const allowedNodeSet = new Set(nodeCeiling.length > 0 ? liveNodeCeiling : [...liveNodeNames]);
  const selectableAppNames = new Set(selectableApps.map((a) => a.name));
  const baseDraft = {
    preset: 'safe',
    name: ag?.name || '',
    expiry: ag ? 'keep' : 'never',
    access: isRead ? 'read' : 'full',
    serverMode: ag?.allowed_nodes?.length ? 'selected' : 'all',
    allowedNodes: (ag?.allowed_nodes || []).filter((name) => name !== '(none)' && allowedNodeSet.has(name)),
    sharedApps: (ag?.shared_apps || []).filter((name) => selectableAppNames.has(name)),
    maxApps: ag ? (g.max_apps ?? 0) : 3,
    maxMemoryMb: ag ? (g.max_memory_mb ?? 256) : 256,
    maxTotalMemoryMb: ag ? (g.max_total_memory_mb ?? 1024) : 1024,
    maxCpus: ag ? (g.max_cpus ?? 0.5) : 0.5,
    maxPids: ag ? (g.max_pids ?? 256) : 256,
    allowPublicPorts: ag ? Boolean(g.allow_public_ports) : ipOnly,
    allowEgress: ag ? Boolean(g.allow_egress) : false,
    allowPersistentData: ag ? Boolean(g.allow_persistent_data) : false,
    requireReadonlyRootfs: ag ? Boolean(g.require_readonly_rootfs) : true,
    advancedOpen: Boolean(ag),
  };
  openModal({
    type: 'agent',
    agent: ag,
    draft: ceiling ? clampDraftToCeiling(baseDraft, ceiling) : baseDraft,
  });
}

function syncAgentDraftFromForm() {
  if (state.modal?.type !== 'agent') return;
  const f = el('agent-form');
  if (!f) return;
  const d = state.modal.draft;
  if (f.elements.name) d.name = f.elements.name.value;
  if (f.elements.expiry) d.expiry = f.elements.expiry.value;
  const advEl = el('agent-advanced-details');
  if (advEl) d.advancedOpen = advEl.open;
  if (f.elements.max_apps) d.maxApps = parseNumField(f.elements.max_apps);
  if (f.elements.max_memory_mb) d.maxMemoryMb = parseNumField(f.elements.max_memory_mb);
  if (f.elements.max_total_memory_mb) d.maxTotalMemoryMb = parseNumField(f.elements.max_total_memory_mb);
  if (f.elements.max_cpus) d.maxCpus = parseNumField(f.elements.max_cpus);
  if (f.elements.max_pids) d.maxPids = parseNumField(f.elements.max_pids);
  if (f.elements.allow_public_ports) d.allowPublicPorts = f.elements.allow_public_ports.checked;
  if (f.elements.allow_egress) d.allowEgress = f.elements.allow_egress.checked;
  if (f.elements.allow_persistent_data) d.allowPersistentData = f.elements.allow_persistent_data.checked;
  if (f.elements.require_readonly_rootfs) d.requireReadonlyRootfs = f.elements.require_readonly_rootfs.checked;
  const { selectableApps } = agentOwnerScope(state.modal.agent);
  const selectableAppNames = new Set(selectableApps.map((a) => a.name));
  if (d.serverMode === 'selected') {
    d.allowedNodes = [...f.querySelectorAll('input[name="allowed_nodes"]:checked')].map((x) => x.value);
  }
  const appChks = f.querySelectorAll('input[name="shared_apps"]');
  if (appChks.length) {
    d.sharedApps = [...f.querySelectorAll('input[name="shared_apps"]:checked')]
      .map((x) => x.value)
      .filter((name) => selectableAppNames.has(name));
  } else {
    d.sharedApps = (d.sharedApps || []).filter((name) => selectableAppNames.has(name));
  }
}

function refreshAgentGuardrailSummaryDom() {
  if (state.modal?.type !== 'agent') return;
  syncAgentDraftFromForm();
  const sum = el('agent-guardrail-summary');
  if (sum) sum.innerHTML = renderAgentGuardrailSummary(state.modal.draft);
}

function applyAgentPreset(preset) {
  if (state.modal?.type !== 'agent') return;
  syncAgentDraftFromForm();
  const d = state.modal.draft;
  const ipOnly = isIpOnlyGateway();
  const { ceiling } = agentOwnerScope(state.modal.agent);
  d.preset = preset;
  if (preset === 'standard') {
    d.access = 'full'; d.maxApps = 5; d.maxMemoryMb = 512; d.maxTotalMemoryMb = 2048; d.maxCpus = 1.0; d.maxPids = 256;
    d.allowPublicPorts = ipOnly; d.allowEgress = true; d.allowPersistentData = true; d.requireReadonlyRootfs = false;
  } else if (preset === 'safe') {
    d.access = 'full'; d.maxApps = 3; d.maxMemoryMb = 256; d.maxTotalMemoryMb = 1024; d.maxCpus = 0.5; d.maxPids = 256;
    d.allowPublicPorts = ipOnly; d.allowEgress = false; d.allowPersistentData = false; d.requireReadonlyRootfs = true;
  } else if (preset === 'read') {
    d.access = 'read'; d.maxApps = 0; d.maxMemoryMb = 256; d.maxTotalMemoryMb = 1024; d.maxCpus = 0.5; d.maxPids = 256;
    d.allowPublicPorts = false; d.allowEgress = false; d.allowPersistentData = false; d.requireReadonlyRootfs = true;
  }
  if (ceiling) {
    state.modal.draft = clampDraftToCeiling(d, ceiling);
  }
  paintModal();
}

function openUserModal(u = null) {
  const g = u?.guardrails || {};
  const ipOnly = isIpOnlyGateway();
  openModal({
    type: 'user',
    user: u,
    draft: {
      preset: 'safe',
      username: u?.username || '',
      role: u?.role || 'user',
      disabled: Boolean(u?.disabled),
      serverMode: u?.allowed_nodes?.length ? 'selected' : 'all',
      allowedNodes: (u?.allowed_nodes || []).filter((n) => String(n).toLowerCase() !== '(none)'),
      maxApps: u ? (g.max_apps ?? 0) : 3,
      maxMemoryMb: u ? (g.max_memory_mb ?? 256) : 256,
      maxTotalMemoryMb: u ? (g.max_total_memory_mb ?? 1024) : 1024,
      maxCpus: u ? (g.max_cpus ?? 0.5) : 0.5,
      maxPids: u ? (g.max_pids ?? 256) : 256,
      allowPublicPorts: u ? Boolean(g.allow_public_ports) : ipOnly,
      allowEgress: u ? Boolean(g.allow_egress) : false,
      allowPersistentData: u ? Boolean(g.allow_persistent_data) : false,
      requireReadonlyRootfs: u ? Boolean(g.require_readonly_rootfs) : true,
    },
  });
}

function syncUserDraftFromForm() {
  if (state.modal?.type !== 'user') return;
  const f = el('user-form');
  if (!f) return;
  const d = state.modal.draft;
  if (f.elements.username) d.username = f.elements.username.value;
  if (f.elements.disabled) d.disabled = f.elements.disabled.checked;
  if (f.elements.max_apps) d.maxApps = parseNumField(f.elements.max_apps);
  if (f.elements.max_memory_mb) d.maxMemoryMb = parseNumField(f.elements.max_memory_mb);
  if (f.elements.max_total_memory_mb) d.maxTotalMemoryMb = parseNumField(f.elements.max_total_memory_mb);
  if (f.elements.max_cpus) d.maxCpus = parseNumField(f.elements.max_cpus);
  if (f.elements.max_pids) d.maxPids = parseNumField(f.elements.max_pids);
  if (f.elements.allow_public_ports) d.allowPublicPorts = f.elements.allow_public_ports.checked;
  if (f.elements.allow_egress) d.allowEgress = f.elements.allow_egress.checked;
  if (f.elements.allow_persistent_data) d.allowPersistentData = f.elements.allow_persistent_data.checked;
  if (f.elements.require_readonly_rootfs) d.requireReadonlyRootfs = f.elements.require_readonly_rootfs.checked;
  if (d.serverMode === 'selected') {
    d.allowedNodes = [...f.querySelectorAll('input[name="allowed_nodes"]:checked')].map((x) => x.value);
  }
}

function refreshUserGuardrailSummaryDom() {
  if (state.modal?.type !== 'user') return;
  syncUserDraftFromForm();
  const sum = el('user-guardrail-summary');
  if (sum) sum.innerHTML = renderAgentGuardrailSummary(state.modal.draft);
  const noneHint = el('user-preserve-none-hint');
  if (noneHint) noneHint.hidden = state.modal.draft.allowedNodes.length > 0;
}

function applyUserPreset(preset) {
  if (state.modal?.type !== 'user') return;
  syncUserDraftFromForm();
  const d = state.modal.draft;
  const ipOnly = isIpOnlyGateway();
  d.preset = preset;
  if (preset === 'standard') {
    d.maxApps = 5; d.maxMemoryMb = 512; d.maxTotalMemoryMb = 2048; d.maxCpus = 1.0; d.maxPids = 256;
    d.allowPublicPorts = ipOnly; d.allowEgress = true; d.allowPersistentData = true; d.requireReadonlyRootfs = false;
  } else {
    d.maxApps = 3; d.maxMemoryMb = 256; d.maxTotalMemoryMb = 1024; d.maxCpus = 0.5; d.maxPids = 256;
    d.allowPublicPorts = ipOnly; d.allowEgress = false; d.allowPersistentData = false; d.requireReadonlyRootfs = true;
  }
  paintModal();
}

function isValidUsername(raw) {
  const s = String(raw || '').trim().toLowerCase();
  return /^[a-z0-9][a-z0-9._-]{1,31}$/.test(s) && !s.includes('..');
}

// ---------------------------------------------------------------------------
// Command Palette
// ---------------------------------------------------------------------------

function buildCmdkItems(query) {
  const q = query.trim().toLowerCase();
  const admin = isAdmin();
  const items = [
    { group: t('cmdkView'), icon: ICONS.overview, label: t('navOverview'), run: () => navigate('#/overview') },
    { group: t('cmdkView'), icon: ICONS.apps, label: t('navApps'), run: () => navigate('#/apps') },
    { group: t('cmdkView'), icon: ICONS.server, label: t('navServers'), run: () => navigate('#/servers') },
    { group: t('cmdkView'), icon: ICONS.bot, label: t('navAgents'), run: () => navigate('#/agents') },
    ...(admin ? [
      { group: t('cmdkView'), icon: ICONS.users, label: t('navUsers'), run: () => navigate('#/users') },
      { group: t('cmdkView'), icon: ICONS.globe, label: t('navNetwork'), run: () => navigate('#/network') },
      { group: t('cmdkView'), icon: ICONS.activity, label: t('navActivity'), run: () => navigate('#/activity') },
      { group: t('cmdkAction'), icon: ICONS.plus, label: t('addServer'), run: () => openModal({ type: 'node', node: null }) },
      { group: t('cmdkAction'), icon: ICONS.users, label: t('addUser'), run: () => openUserModal(null) },
    ] : []),
    { group: t('cmdkAction'), icon: ICONS.key, label: t('addAgent'), run: () => openAgentModal(null) },
    { group: t('cmdkAction'), icon: ICONS.copy, label: t('cmdCopyMcp'), hint: `${shortOrigin()}/mcp`, run: () => copyText(`${shortOrigin()}/mcp`) },
    ...state.apps.map((a) => ({
      group: t('cmdkApps'), icon: ICONS.apps, label: a.name, hint: a.node_name,
      run: () => navigate(`#/apps/${encodeURIComponent(a.name)}`),
    })),
    ...state.nodes.map((n) => ({
      group: t('cmdkServers'), icon: ICONS.server, label: n.name, hint: n.online ? t('online') : t('offline'),
      run: () => navigate(`#/servers/${encodeURIComponent(n.id)}`),
    })),
    { group: t('cmdkUi'), icon: state.theme === 'dark' ? ICONS.sun : ICONS.moon, label: t('themeToggle'), run: toggleTheme },
    { group: t('cmdkUi'), icon: ICONS.globe, label: t('langToggle'), run: toggleLang },
    { group: t('cmdkUi'), icon: ICONS.lock, label: t('changePassword'), run: () => openModal({ type: 'change_password' }) },
    { group: t('cmdkUi'), icon: ICONS.logout, label: t('cmdLock'), run: doLogout },
  ];
  return q ? items.filter((it) => `${it.label} ${it.hint || ''}`.toLowerCase().includes(q)) : items;
}

function openCmdk() {
  if (!state.cmdkOpen && document.activeElement instanceof HTMLElement) {
    cmdkReturnFocus = document.activeElement;
  }
  state.cmdkOpen = true;
  state.cmdkQuery = '';
  state.cmdkIdx = 0;
  state.cmdkItems = buildCmdkItems('');
  paintCmdk();
}

function closeCmdk({ restoreFocus = true } = {}) {
  state.cmdkOpen = false;
  paintCmdk();
  if (restoreFocus && cmdkReturnFocus && cmdkReturnFocus.isConnected) {
    cmdkReturnFocus.focus({ preventScroll: true });
  }
  cmdkReturnFocus = null;
}

// ---------------------------------------------------------------------------
// Network Live Preview Helper
// ---------------------------------------------------------------------------

function currentNetworkDraft(f = el('network-form')) {
  if (!f) return state.settings;
  return {
    base_domain: f.elements.base_domain?.value || '',
    gateway_public_scheme: f.elements.gateway_public_scheme?.value || 'https',
    gateway_public_port: f.elements.gateway_public_port?.value || 0,
    gateway_public_host: f.elements.gateway_public_host?.value || '',
    port_pool_start: f.elements.port_pool_start?.value || 20000,
    port_pool_end: f.elements.port_pool_end?.value || 29999,
  };
}

function syncNetSchemeUi(scheme) {
  const s = scheme === 'http' ? 'http' : 'https';
  const defaultPort = s === 'http' ? 80 : 443;
  const inp = el('net-scheme-input');
  if (inp) inp.value = s;
  document.querySelectorAll('[data-net-scheme]').forEach((b) => {
    b.classList.toggle('active', b.dataset.netScheme === s);
  });
  const portLbl = el('net-public-port-label');
  if (portLbl) portLbl.textContent = t('lblPublicPort', { port: defaultPort });
  const portInp = el('net-public-port');
  if (portInp) portInp.setAttribute('placeholder', String(defaultPort));
}

function updateNetworkPreview() {
  const f = el('network-form');
  if (!f) return;
  const draft = currentNetworkDraft(f);
  const advSum = el('net-advanced-summary');
  if (advSum) advSum.textContent = renderNetworkAdvancedSummary(draft);
  const wrap = el('network-preview-wrap');
  if (wrap) wrap.innerHTML = renderNetworkPreviewBox(draft);
  const proxyWrap = el('edge-proxy-wrap');
  if (proxyWrap) proxyWrap.innerHTML = renderEdgeProxyCardHtml(draft);
}

// ---------------------------------------------------------------------------
// Auth Actions & Bootstrap
// ---------------------------------------------------------------------------

async function enterAuthenticatedConsole() {
  state.dataLoaded = false;
  renderAll();
  connectEvents();
  await loadCoreData({ silent: true });
  syncRoute();
}

async function doLogout() {
  try { await api('/api/v1/auth/logout', { method: 'POST' }); } catch {}
  disconnectEvents();
  closeLogStream();
  state.identity = null;
  state.apps = [];
  state.nodes = [];
  state.agents = [];
  state.users = [];
  state.audit = [];
  state.routes = [];
  state.dataLoaded = false;
  state.modal = null;
  state.cmdkOpen = false;
  state.liveDeploy = null;
  renderAll();
}

async function bootstrap() {
  applyTheme();
  document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
  setUnauthorizedHandler(() => {
    disconnectEvents();
    closeLogStream();
    state.identity = null;
    state.apps = [];
    state.nodes = [];
    state.agents = [];
    state.users = [];
    state.audit = [];
    state.routes = [];
    state.dataLoaded = false;
    state.modal = null;
    state.cmdkOpen = false;
    state.liveDeploy = null;
    toast(t('sessionExpired'), 'err');
    renderAll();
  });

  try {
    const health = await api('/api/v1/health');
    state.initialized = Boolean(health?.initialized);
    if (health?.version) state.hubVersion = health.version;
    state.bootError = '';
  } catch {
    state.bootError = t('loginConnError');
    state.identity = null;
    renderAll();
    return;
  }

  if (!state.initialized) {
    state.identity = null;
    renderAll();
    return;
  }

  try {
    state.identity = await api('/api/v1/me');
  } catch {
    state.identity = null;
    renderAll();
    return;
  }

  await enterAuthenticatedConsole();
}

// ---------------------------------------------------------------------------
// Global Event Delegation
// ---------------------------------------------------------------------------

document.addEventListener('click', async (e) => {
  const target = e.target;

  // Toast close
  if (target.closest('[data-toast-close]')) {
    target.closest('.toast')?.remove();
    return;
  }
  // Password visibility toggle
  const pwBtn = target.closest('[data-pw-toggle]');
  if (pwBtn) {
    const inp = pwBtn.parentElement?.querySelector('input');
    if (inp) {
      const showing = inp.type === 'password';
      inp.type = showing ? 'text' : 'password';
      const lbl = t(showing ? 'hideSecret' : 'showSecret');
      pwBtn.innerHTML = showing ? ICONS.eyeOff : ICONS.eye;
      pwBtn.setAttribute('title', lbl);
      pwBtn.setAttribute('aria-label', lbl);
      inp.focus({ preventScroll: true });
    }
    return;
  }
  // Copy button
  const copyBtn = target.closest('[data-copy]');
  if (copyBtn) {
    e.stopPropagation();
    copyText(copyBtn.dataset.copy, copyBtn);
    return;
  }
  // Theme & Lang
  if (target.closest('[data-theme-toggle]')) { toggleTheme(); return; }
  if (target.closest('[data-lang-toggle]')) { toggleLang(); return; }
  if (target.closest('[data-change-password]')) { setMobileNav(false); openModal({ type: 'change_password' }); return; }
  if (target.closest('[data-logout]')) { doLogout(); return; }
  if (target.closest('[data-boot-retry]')) { bootstrap(); return; }
  if (target.closest('[data-retry-load]')) { loadCoreData(); return; }

  // Mobile drawer
  if (target.closest('#btn-mobile-nav')) {
    setMobileNav(!state.mobileNavOpen);
    return;
  }
  if (target.closest('#btn-close-drawer') || target.id === 'mobile-backdrop') {
    setMobileNav(false);
    return;
  }

  // Command palette
  if (target.closest('[data-open-cmdk]')) { openCmdk(); return; }
  if (target.hasAttribute('data-cmdk-backdrop')) { closeCmdk(); return; }
  const cmdkItem = target.closest('[data-cmdk-idx]');
  if (cmdkItem) {
    const it = state.cmdkItems[Number(cmdkItem.dataset.cmdkIdx)];
    closeCmdk({ restoreFocus: false });
    it?.run();
    return;
  }

  // Live deploy toast dismiss
  if (target.closest('[data-close-live-deploy]')) {
    state.liveDeploy = null;
    paintLiveDeploy();
    return;
  }

  // Modal close
  if (target.closest('[data-modal-close]') || target.hasAttribute('data-modal-backdrop')) {
    closeModal();
    return;
  }

  // Navigation buttons
  const navBtn = target.closest('[data-nav]');
  if (navBtn) {
    navigate(`#/${navBtn.dataset.nav}`);
    return;
  }

  // Open App / Server from cards/rows (ignore inner buttons/links)
  const openApp = target.closest('[data-open-app]');
  if (openApp && !target.closest('button, a')) {
    navigate(`#/apps/${encodeURIComponent(openApp.dataset.openApp)}`);
    return;
  }
  const openNode = target.closest('[data-open-node]');
  if (openNode && !target.closest('button, a')) {
    navigate(`#/servers/${encodeURIComponent(openNode.dataset.openNode)}`);
    return;
  }
  const openNodeModalBtn = target.closest('[data-open-node-modal]');
  if (openNodeModalBtn) {
    const id = openNodeModalBtn.dataset.openNodeModal;
    closeModal();
    navigate(`#/servers/${encodeURIComponent(id)}`);
    return;
  }

  // App Filters
  const stFilter = target.closest('[data-app-filter-status]');
  if (stFilter) { state.appFilterStatus = stFilter.dataset.appFilterStatus; renderMain(); return; }
  if (target.closest('[data-clear-app-filters]')) {
    state.appFilterStatus = 'all'; state.appFilterServer = 'all'; state.appQuery = '';
    renderMain();
    return;
  }

  // App Workbench Tabs
  const appTab = target.closest('[data-app-tab]');
  if (appTab && state.selectedApp) {
    const next = appTab.dataset.appTab;
    window.location.hash = `#/apps/${encodeURIComponent(state.selectedApp.name)}/${next}`;
    return;
  }

  // App Operations (start/stop/restart/rollback/delete)
  const appOp = target.closest('[data-app-op]');
  if (appOp && state.selectedApp) {
    const op = appOp.dataset.appOp;
    const app = state.selectedApp;
    if (op === 'delete') {
      const hostNode = state.nodes.find((n) => n.id === app.node_id);
      const hostOffline = Boolean(hostNode && !hostNode.online);
      openModal({
        type: 'confirm',
        title: t('confirmDelAppTitle'),
        desc: t('confirmDelAppDesc', { name: app.name }),
        confirmText: t('delete'),
        danger: true,
        purgeOption: Boolean(app.persistent_data),
        purgeDesc: hostOffline ? t('purgeDataOfflineDesc') : t('purgeDataDesc'),
        onConfirm: async () => {
          const purge = Boolean(app.persistent_data && document.querySelector('input[name="purge_data"]')?.checked);
          await api(`/api/v1/apps/${encodeURIComponent(app.name)}`, { method: 'DELETE', body: { purge_data: purge } });
          closeModal();
          toast(t('saved'));
          await loadCoreData();
          navigate('#/apps');
        },
      });
    } else if (op === 'rollback') {
      openModal({
        type: 'confirm',
        title: t('confirmRollbackTitle'),
        desc: t('confirmRollbackDesc', { id: app.previous_release || '' }),
        onConfirm: async () => {
          await api(`/api/v1/apps/${encodeURIComponent(app.name)}/rollback`, { method: 'POST', body: {} });
          closeModal();
          toast(t('saved'));
          await loadCoreData();
          loadAppDetails(app.name);
        },
      });
    } else {
      appOp.disabled = true;
      try {
        await api(`/api/v1/apps/${encodeURIComponent(app.name)}/${op}`, { method: 'POST' });
        toast(t('saved'));
        await loadCoreData();
        loadAppDetails(app.name);
      } catch (err) {
        toast(err.message, 'err');
      } finally {
        appOp.disabled = false;
      }
    }
    return;
  }

  // Log actions
  const logAct = target.closest('[data-log-action]');
  if (logAct && state.selectedApp) {
    const act = logAct.dataset.logAction;
    if (act === 'follow') {
      state.logFollow = !state.logFollow;
      if (state.logFollow) state.logUnseen = 0;
      refreshLogBoxDom();
    } else if (act === 'clear') {
      state.logLines = [];
      state.logUnseen = 0;
      refreshLogBoxDom();
    } else if (act === 'download') {
      const blob = new Blob([state.logLines.join('\n')], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = `${state.selectedApp.name}.log`; a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } else if (act === 'reconnect') {
      closeLogStream();
      openLogStream(state.selectedApp.name);
    }
    return;
  }

  // Env mode & unset
  const envModeBtn = target.closest('[data-env-mode]');
  if (envModeBtn) { state.envMode = envModeBtn.dataset.envMode; renderMain(); return; }
  const unsetBtn = target.closest('[data-unset-key]');
  if (unsetBtn && state.selectedApp) {
    const key = unsetBtn.dataset.unsetKey;
    const appName = state.selectedApp.name;
    openModal({
      type: 'confirm',
      title: t('envDeleteTitle'),
      desc: t('envDeleteDesc', { key }),
      confirmText: t('delete'),
      danger: true,
      onConfirm: async () => {
        const current = state.apps.find((a) => a.name === appName) || state.selectedApp;
        const restart = Boolean(state.envRestart && current && current.status === 'running');
        await api(`/api/v1/apps/${encodeURIComponent(appName)}/env`, { method: 'DELETE', body: { keys: [key], restart } });
        closeModal();
        toast(restart ? t('envSavedRestarted') : t('saved'));
        loadAppDetails(appName, { preserveInputs: true });
      },
    });
    return;
  }

  // Releases: view deploy log & rollback to specific release
  const relLogBtn = target.closest('[data-view-rel-log]');
  if (relLogBtn) {
    const r = state.releases.find((x) => x.id === relLogBtn.dataset.viewRelLog);
    if (r) openModal({ type: 'rel_log', releaseId: r.id, log: r.deploy_log });
    return;
  }
  const rbBtn = target.closest('[data-rollback-id]');
  if (rbBtn && state.selectedApp) {
    const rid = rbBtn.dataset.rollbackId;
    const appName = state.selectedApp.name;
    openModal({
      type: 'confirm',
      title: t('confirmRollbackTitle'),
      desc: t('confirmRollbackDesc', { id: rid }),
      onConfirm: async () => {
        await api(`/api/v1/apps/${encodeURIComponent(appName)}/rollback`, { method: 'POST', body: { release_id: rid } });
        closeModal();
        toast(t('saved'));
        await loadCoreData();
        loadAppDetails(appName);
      },
    });
    return;
  }

  // Server actions
  if (target.closest('[data-add-node]')) { openModal({ type: 'node', node: null }); return; }
  const joinTab = target.closest('[data-join-tab]');
  if (joinTab) {
    state.joinTab = joinTab.dataset.joinTab;
    paintModal();
    return;
  }
  const editNode = target.closest('[data-edit-node]');
  if (editNode) {
    const n = state.nodes.find((x) => x.id === editNode.dataset.editNode);
    if (n) openModal({ type: 'node', node: n });
    return;
  }
  const rotNode = target.closest('[data-rotate-node-token]');
  if (rotNode) {
    const n = state.nodes.find((x) => x.id === rotNode.dataset.rotateNodeToken);
    if (!n) return;
    openModal({
      type: 'confirm',
      title: t('joinRotateTitle'),
      desc: t('joinRotateDesc'),
      danger: true,
      onConfirm: async () => {
        const res = await api(`/api/v1/nodes/${encodeURIComponent(n.id)}/token`, { method: 'POST' });
        openModal({ type: 'node_join', nodeId: n.id, nodeName: n.name, joinToken: res.join_token });
      },
    });
    return;
  }
  const delNode = target.closest('[data-del-node]');
  if (delNode && !delNode.disabled) {
    const n = state.nodes.find((x) => x.id === delNode.dataset.delNode);
    if (!n) return;
    openModal({
      type: 'confirm',
      title: t('confirmDelNodeTitle'),
      desc: t('confirmDelNodeDesc'),
      confirmText: t('delete'),
      danger: true,
      onConfirm: async () => {
        await api(`/api/v1/nodes/${encodeURIComponent(n.id)}`, { method: 'DELETE' });
        closeModal();
        toast(t('saved'));
        await loadCoreData();
        navigate('#/servers');
      },
    });
    return;
  }

  // AI Agent actions & modal controls
  if (target.closest('[data-add-agent]')) { openAgentModal(null); return; }
  const editAgent = target.closest('[data-edit-agent]');
  if (editAgent) {
    const ag = state.agents.find((x) => x.id === editAgent.dataset.editAgent);
    if (ag) openAgentModal(ag);
    return;
  }
  const agPreset = target.closest('[data-agent-preset]');
  if (agPreset) { applyAgentPreset(agPreset.dataset.agentPreset); return; }
  const agAccess = target.closest('[data-agent-access]');
  if (agAccess && state.modal?.type === 'agent') {
    syncAgentDraftFromForm();
    const d = state.modal.draft;
    const next = agAccess.dataset.agentAccess === 'read' ? 'read' : 'full';
    const wasRead = d.access === 'read';
    d.access = next;
    d.preset = '';
    if (wasRead && next === 'full') {
      if (!Number.isFinite(d.maxApps) || d.maxApps === 0) d.maxApps = 3;
      if (!Number.isFinite(d.maxMemoryMb) || d.maxMemoryMb < 256) d.maxMemoryMb = 256;
      if (!Number.isFinite(d.maxTotalMemoryMb) || d.maxTotalMemoryMb < d.maxMemoryMb) d.maxTotalMemoryMb = Math.max(1024, d.maxMemoryMb);
      if (!Number.isFinite(d.maxCpus) || d.maxCpus < 0.5) d.maxCpus = 0.5;
      if (!Number.isFinite(d.maxPids) || d.maxPids < 32) d.maxPids = 256;
      const { ceiling } = agentOwnerScope(state.modal.agent);
      if (ceiling) state.modal.draft = clampDraftToCeiling(d, ceiling);
    }
    paintModal();
    return;
  }
  const agSrvMode = target.closest('[data-agent-srv-mode]');
  if (agSrvMode && state.modal?.type === 'agent') {
    syncAgentDraftFromForm();
    state.modal.draft.serverMode = agSrvMode.dataset.agentSrvMode;
    paintModal();
    return;
  }
  const viewKey = target.closest('[data-view-agent-key]');
  if (viewKey) {
    const ag = state.agents.find((x) => x.id === viewKey.dataset.viewAgentKey);
    if (!ag) return;
    try {
      const res = await api(`/api/v1/agents/${encodeURIComponent(ag.id)}/token`);
      openModal({ type: 'agent_connect', agentId: ag.id, agentName: ag.name, token: res.token });
    } catch (err) {
      if (err?.status === 401 || !state.identity) return;
      openModal({ type: 'agent_connect', agentId: ag.id, agentName: ag.name, token: '' });
    }
    return;
  }
  const connectTab = target.closest('[data-connect-tab]');
  if (connectTab) {
    state.connectTab = connectTab.dataset.connectTab;
    paintModal();
    return;
  }
  const rotAgent = target.closest('[data-rotate-agent]');
  if (rotAgent) {
    const id = rotAgent.dataset.rotateAgent;
    const ag = state.agents.find((x) => x.id === id);
    openModal({
      type: 'confirm',
      title: t('rotateConfirmTitle'),
      desc: t('rotateConfirmDesc'),
      danger: true,
      onConfirm: async () => {
        const res = await api(`/api/v1/agents/${encodeURIComponent(id)}/rotate`, { method: 'POST' });
        await loadCoreData();
        openModal({ type: 'agent_connect', agentId: id, agentName: ag?.name || '', token: res.token });
      },
    });
    return;
  }
  const stopAgentApps = target.closest('[data-stop-agent-apps]');
  if (stopAgentApps) {
    const ag = state.agents.find((x) => x.id === stopAgentApps.dataset.stopAgentApps);
    if (!ag) return;
    openModal({
      type: 'confirm',
      title: t('stopAllAppsTitle'),
      desc: t('stopAllAppsDesc', { name: ag.name }),
      confirmText: t('stopAllAppsBtn'),
      danger: true,
      onConfirm: async () => {
        const res = await api(`/api/v1/agents/${encodeURIComponent(ag.id)}/stop-apps`, { method: 'POST' });
        closeModal();
        const stoppedCount = (res?.stopped || []).length;
        const failed = res?.failed || [];
        if (failed.length > 0) {
          const detail = failed.map((f) => `${f.app_name} (${f.message})`).join('; ');
          toast(t('msgStopAppsFailed', { ok: stoppedCount, fail: failed.length, detail }), 'err');
        } else {
          toast(t('msgStoppedApps', { n: stoppedCount }));
        }
        loadCoreData();
      },
    });
    return;
  }
  const revAgent = target.closest('[data-revoke-agent]');
  if (revAgent) {
    const ag = state.agents.find((x) => x.id === revAgent.dataset.revokeAgent);
    if (!ag) return;
    openModal({
      type: 'confirm',
      title: t('revokeTitle'),
      desc: t('revokeDesc'),
      confirmText: t('revokeBtn'),
      danger: true,
      onConfirm: async () => {
        await api(`/api/v1/agents/${encodeURIComponent(ag.id)}`, { method: 'DELETE' });
        closeModal();
        toast(t('saved'));
        loadCoreData();
      },
    });
    return;
  }

  // User actions (Admin only)
  if (target.closest('[data-add-user]') && isAdmin()) { openUserModal(null); return; }
  const editUser = target.closest('[data-edit-user]');
  if (editUser && isAdmin()) {
    const u = state.users.find((x) => x.id === editUser.dataset.editUser);
    if (u) openUserModal(u);
    return;
  }
  const userRoleBtn = target.closest('[data-user-role]');
  if (userRoleBtn && state.modal?.type === 'user') {
    syncUserDraftFromForm();
    state.modal.draft.role = userRoleBtn.dataset.userRole === 'admin' ? 'admin' : 'user';
    paintModal();
    return;
  }
  const userPresetBtn = target.closest('[data-user-preset]');
  if (userPresetBtn) { applyUserPreset(userPresetBtn.dataset.userPreset); return; }
  const userSrvMode = target.closest('[data-user-srv-mode]');
  if (userSrvMode && state.modal?.type === 'user') {
    syncUserDraftFromForm();
    state.modal.draft.serverMode = userSrvMode.dataset.userSrvMode;
    paintModal();
    return;
  }
  const toggleUserDisabled = target.closest('[data-toggle-user-disabled]');
  if (toggleUserDisabled && !toggleUserDisabled.disabled && isAdmin()) {
    const u = state.users.find((x) => x.id === toggleUserDisabled.dataset.toggleUserDisabled);
    if (!u) return;
    const nextDisabled = !u.disabled;
    openModal({
      type: 'confirm',
      title: nextDisabled ? t('confirmDisableUserTitle') : t('confirmEnableUserTitle'),
      desc: nextDisabled ? t('confirmDisableUserDesc', { name: u.username }) : t('confirmEnableUserDesc', { name: u.username }),
      confirmText: nextDisabled ? t('disableBtn') : t('enableBtn'),
      danger: nextDisabled,
      onConfirm: async () => {
        await api(`/api/v1/users/${encodeURIComponent(u.id)}`, { method: 'PATCH', body: { disabled: nextDisabled } });
        closeModal();
        toast(t('saved'));
        loadCoreData();
      },
    });
    return;
  }
  const deleteUserBtn = target.closest('[data-delete-user]');
  if (deleteUserBtn && !deleteUserBtn.disabled && isAdmin()) {
    const u = state.users.find((x) => x.id === deleteUserBtn.dataset.deleteUser);
    if (!u) return;
    openModal({
      type: 'confirm',
      title: t('confirmDeleteUserTitle'),
      desc: t('confirmDeleteUserDesc', { name: u.username }),
      confirmText: t('delete'),
      danger: true,
      onConfirm: async () => {
        await api(`/api/v1/users/${encodeURIComponent(u.id)}`, { method: 'DELETE' });
        closeModal();
        toast(t('saved'));
        loadCoreData();
      },
    });
    return;
  }

  // Network controls
  const netScheme = target.closest('[data-net-scheme]');
  if (netScheme) {
    syncNetSchemeUi(netScheme.dataset.netScheme);
    updateNetworkPreview();
    return;
  }
  const proxyTab = target.closest('[data-proxy-tab]');
  if (proxyTab) {
    state.proxyTab = proxyTab.dataset.proxyTab;
    const proxyWrap = el('edge-proxy-wrap');
    if (proxyWrap) {
      proxyWrap.innerHTML = renderEdgeProxyCardHtml(currentNetworkDraft());
    } else {
      renderMain({ preserveInputs: true });
    }
    return;
  }

  // Activity filters
  const actFilter = target.closest('[data-activity-filter]');
  if (actFilter) {
    state.activityFilter = actFilter.dataset.activityFilter;
    state.activityLimit = 40;
    renderMain();
    return;
  }
  if (target.closest('[data-clear-activity]')) {
    state.activityFilter = 'all'; state.activityQuery = ''; state.activityLimit = 40;
    renderMain();
    return;
  }
  if (target.closest('[data-load-more]')) {
    state.activityLimit += 40;
    const list = el('activity-list');
    if (list) list.innerHTML = renderActivityListHtml();
    return;
  }

  // Confirm modal OK
  const confirmOk = target.closest('[data-confirm-ok]');
  if (confirmOk && state.modal?.type === 'confirm' && state.modal.onConfirm) {
    confirmOk.disabled = true;
    try {
      await state.modal.onConfirm();
    } catch (err) {
      toast(err.message, 'err');
      confirmOk.disabled = false;
    }
    return;
  }
});

// Input & Change Handlers
document.addEventListener('input', (e) => {
  const tEl = e.target;
  if (tEl.id === 'cmdk-input') {
    state.cmdkQuery = tEl.value;
    state.cmdkIdx = 0;
    state.cmdkItems = buildCmdkItems(state.cmdkQuery);
    paintCmdk();
  } else if (tEl.id === 'app-search-input') {
    state.appQuery = tEl.value;
    const grid = el('apps-grid-wrap');
    if (grid) grid.innerHTML = renderAppsGridHtml();
  } else if (tEl.id === 'log-filter-input') {
    state.logFilter = tEl.value;
    refreshLogBoxDom();
  } else if (tEl.id === 'activity-search') {
    state.activityQuery = tEl.value;
    const list = el('activity-list');
    if (list) list.innerHTML = renderActivityListHtml();
  } else if (tEl.closest('#network-form')) {
    updateNetworkPreview();
  } else if (tEl.closest('#agent-form')) {
    refreshAgentGuardrailSummaryDom();
  } else if (tEl.closest('#user-form')) {
    refreshUserGuardrailSummaryDom();
  }
});

document.addEventListener('change', (e) => {
  const tEl = e.target;
  if (tEl.id === 'app-filter-server') {
    state.appFilterServer = tEl.value;
    renderMain();
  } else if (tEl.id === 'network-filter-app') {
    state.networkFilterApp = tEl.value;
    renderMain({ preserveInputs: true });
  } else if (tEl.id === 'env-restart-chk') {
    state.envRestart = tEl.checked;
  } else if (tEl.closest('#agent-form')) {
    if (tEl.name === 'allow_persistent_data') {
      const note = el('risk-agent-data');
      if (note) note.style.display = tEl.checked ? '' : 'none';
    } else if (tEl.name === 'allow_public_ports') {
      const note = el('risk-agent-ports');
      if (note) note.style.display = tEl.checked ? '' : 'none';
    } else if (tEl.name === 'allow_egress') {
      const note = el('risk-agent-egress');
      if (note) note.style.display = tEl.checked ? '' : 'none';
    } else if (tEl.name === 'require_readonly_rootfs') {
      const note = el('risk-agent-rootfs');
      if (note) note.style.display = tEl.checked ? 'none' : '';
    }
    refreshAgentGuardrailSummaryDom();
  } else if (tEl.closest('#user-form')) {
    refreshUserGuardrailSummaryDom();
  }
});

// Form Submissions
document.addEventListener('submit', async (e) => {
  const form = e.target;
  if (!form || !form.id) return;
  e.preventDefault();

  if (form.id === 'setup-form') {
    const username = (form.elements.username?.value || 'admin').trim().toLowerCase();
    const pw = form.elements.password.value;
    const confirm = form.elements.confirm.value;
    const errEl = el('auth-error');
    if (!isValidUsername(username)) { errEl.textContent = t('errUsernameInvalid'); errEl.hidden = false; return; }
    if (pw.length < 10) { errEl.textContent = t('errPassShort'); errEl.hidden = false; return; }
    if (pw !== confirm) { errEl.textContent = t('errPassMismatch'); errEl.hidden = false; return; }
    const btn = form.querySelector('button[type="submit"]');
    btn.disabled = true; btn.textContent = t('setupBusy');
    try {
      state.identity = await api('/api/v1/setup', { method: 'POST', body: { username, password: pw } });
      localStorage.setItem('berth_last_user', username);
      state.initialized = true;
      await enterAuthenticatedConsole();
    } catch (err) {
      errEl.textContent = err.message; errEl.hidden = false;
      btn.disabled = false; btn.textContent = t('setupBtn');
    }
    return;
  }

  if (form.id === 'login-form') {
    const username = (form.elements.username?.value || 'admin').trim().toLowerCase();
    const pw = form.elements.password.value;
    const errEl = el('auth-error');
    if (!isValidUsername(username)) { errEl.textContent = t('errUsernameInvalid'); errEl.hidden = false; return; }
    const btn = form.querySelector('button[type="submit"]');
    btn.disabled = true; btn.textContent = t('signInBusy');
    try {
      state.identity = await api('/api/v1/auth/login', { method: 'POST', body: { username, password: pw } });
      localStorage.setItem('berth_last_user', username);
      await enterAuthenticatedConsole();
    } catch (err) {
      errEl.textContent = err.status === 429 ? t('errRateLimited') : err.status === 401 ? t('errBadPassword') : err.message;
      errEl.hidden = false;
      btn.disabled = false; btn.textContent = t('signIn');
    }
    return;
  }

  if (form.id === 'node-form' && state.modal?.type === 'node') {
    const name = form.elements.name.value.trim();
    const region = form.elements.region.value.trim() || 'default';
    const errEl = el('node-err');
    const btn = document.querySelector('button[form="node-form"]');
    if (btn) btn.disabled = true;
    try {
      if (state.modal.node) {
        await api(`/api/v1/nodes/${encodeURIComponent(state.modal.node.id)}`, { method: 'PUT', body: { name, region } });
        closeModal();
        toast(t('saved'));
        loadCoreData();
      } else {
        const res = await api('/api/v1/nodes', { method: 'POST', body: { name, region } });
        await loadCoreData();
        openModal({ type: 'node_join', nodeId: res.node.id, nodeName: res.node.name, joinToken: res.join_token });
      }
    } catch (err) {
      if (errEl) { errEl.textContent = err.message; errEl.hidden = false; }
      if (btn) btn.disabled = false;
    }
    return;
  }

  if (form.id === 'password-form' && state.modal?.type === 'change_password') {
    const current_password = form.elements.current_password.value;
    const new_password = form.elements.new_password.value;
    const confirm_password = form.elements.confirm_password.value;
    const errEl = el('pw-err');
    const showErr = (msg) => { if (errEl) { errEl.textContent = msg; errEl.hidden = false; } };
    if (new_password.length < 10) return showErr(t('errPassShort'));
    if (new_password !== confirm_password) return showErr(t('errPassMismatch'));
    const btn = document.querySelector('button[form="password-form"]');
    if (btn) btn.disabled = true;
    try {
      await api('/api/v1/auth/password', { method: 'POST', body: { current_password, new_password } });
      closeModal();
      toast(t('passwordChanged'));
      loadCoreData({ silent: true });
    } catch (err) {
      showErr(err.status === 401 ? t('errBadCurrentPassword') : err.status === 429 ? t('errRateLimited') : err.message);
      if (btn) btn.disabled = false;
    }
    return;
  }

  if (form.id === 'agent-form' && state.modal?.type === 'agent') {
    syncAgentDraftFromForm();
    const d = state.modal.draft;
    const errEl = el('agent-err');
    const showErr = (msg) => { if (errEl) { errEl.textContent = msg; errEl.hidden = false; } };

    const { ownerUser, isOtherNonAdminOwner, ceiling, nodeCeiling, selectableApps } = agentOwnerScope(state.modal.agent);
    const liveNodeNames = new Set(state.nodes.map((n) => n.name));
    const liveNodeCeiling = nodeCeiling.filter((name) => name !== '(none)' && liveNodeNames.has(name));
    if (!d.name.trim()) return showErr(t('errNeedName'));
    if (nodeCeiling.length > 0 && liveNodeCeiling.length === 0) {
      return showErr(isOtherNonAdminOwner
        ? t('ownerNoAllowedServersHint', { owner: ownerUser.username })
        : t('noAllowedServersHint'));
    }
    const allowedNodeSet = new Set(nodeCeiling.length > 0 ? liveNodeCeiling : [...liveNodeNames]);
    const resolvedNodes = d.serverMode === 'selected'
      ? d.allowedNodes.filter((name) => name !== '(none)' && allowedNodeSet.has(name))
      : (nodeCeiling.length > 0 ? liveNodeCeiling : []);
    if (d.serverMode === 'selected' && resolvedNodes.length === 0) {
      return showErr(t('errNeedServer'));
    }
    const isRead = d.access === 'read';
    if (!isRead) {
      if (
        !Number.isInteger(d.maxApps) || d.maxApps < 0 || d.maxApps > 500
        || !Number.isInteger(d.maxMemoryMb) || d.maxMemoryMb < 32 || d.maxMemoryMb > 65536
        || !Number.isInteger(d.maxTotalMemoryMb) || d.maxTotalMemoryMb < 32 || d.maxTotalMemoryMb > 131072
        || !Number.isFinite(d.maxCpus) || d.maxCpus < 0.1 || d.maxCpus > 64
        || !Number.isInteger(d.maxPids) || d.maxPids < 32 || d.maxPids > 8192
      ) return showErr(t('errInvalidCaps'));
      if (d.maxTotalMemoryMb < d.maxMemoryMb) return showErr(t('errMaxMemPool'));
    }

    const access = isRead ? 'read' : 'full';
    const selectableAppNames = new Set(selectableApps.map((a) => a.name));
    const resolvedSharedApps = (d.sharedApps || []).filter((name) => selectableAppNames.has(name));
    const readBase = clampDraftToCeiling({
      maxApps: 0,
      maxMemoryMb: 256,
      maxTotalMemoryMb: 1024,
      maxCpus: 0.5,
      maxPids: 256,
      allowPublicPorts: false,
      allowEgress: false,
      allowPersistentData: false,
      requireReadonlyRootfs: true,
    }, ceiling);
    const guardrails = isRead
      ? {
        max_apps: 0,
        max_memory_mb: readBase.maxMemoryMb,
        max_total_memory_mb: readBase.maxTotalMemoryMb,
        max_cpus: readBase.maxCpus,
        max_pids: readBase.maxPids,
        allow_public_ports: false,
        allow_egress: false,
        allow_persistent_data: false,
        require_readonly_rootfs: true,
      }
      : {
        max_apps: d.maxApps,
        max_memory_mb: d.maxMemoryMb,
        max_total_memory_mb: d.maxTotalMemoryMb,
        max_cpus: d.maxCpus,
        max_pids: d.maxPids,
        allow_public_ports: Boolean(d.allowPublicPorts),
        allow_egress: Boolean(d.allowEgress),
        allow_persistent_data: Boolean(d.allowPersistentData),
        require_readonly_rootfs: Boolean(d.requireReadonlyRootfs),
      };

    const btn = document.querySelector('button[form="agent-form"]');
    if (btn) btn.disabled = true;
    try {
      if (state.modal.agent) {
        const body = {
          name: d.name.trim(),
          access,
          allowed_nodes: resolvedNodes,
          shared_apps: resolvedSharedApps,
          guardrails,
        };
        if (d.expiry === 'never') body.clear_expiry = true;
        else if (d.expiry !== 'keep') body.expires_in_days = Number(d.expiry);
        await api(`/api/v1/agents/${encodeURIComponent(state.modal.agent.id)}`, { method: 'PUT', body });
        closeModal();
        toast(t('saved'));
        loadCoreData();
      } else {
        const body = {
          name: d.name.trim(),
          access,
          allowed_nodes: resolvedNodes,
          shared_apps: resolvedSharedApps,
          guardrails,
          expires_in_days: d.expiry === 'never' ? null : Number(d.expiry),
        };
        const res = await api('/api/v1/agents', { method: 'POST', body });
        await loadCoreData();
        openModal({ type: 'agent_connect', agentId: res.agent.id, agentName: res.agent.name, token: res.plaintext });
      }
    } catch (err) {
      showErr(err.message);
      if (btn) btn.disabled = false;
    }
    return;
  }

  if (form.id === 'user-form' && state.modal?.type === 'user' && isAdmin()) {
    syncUserDraftFromForm();
    const d = state.modal.draft;
    const isEdit = Boolean(state.modal.user);
    const isUserRole = d.role !== 'admin';
    const errEl = el('user-err');
    const showErr = (msg) => { if (errEl) { errEl.textContent = msg; errEl.hidden = false; } };
    const pw = form.elements.password?.value || '';

    if (!isEdit) {
      const uname = d.username.trim().toLowerCase();
      if (!isValidUsername(uname)) return showErr(t('errUsernameInvalid'));
      if (pw.length < 10) return showErr(t('errPassShort'));
    } else if (pw.length > 0 && pw.length < 10) {
      return showErr(t('errPassShort'));
    }

    const existingAllowedNodes = Array.isArray(state.modal.user?.allowed_nodes)
      ? state.modal.user.allowed_nodes
      : [];
    const preserveNone = isEdit
      && existingAllowedNodes.length > 0
      && existingAllowedNodes.every((n) => String(n).toLowerCase() === '(none)')
      && d.serverMode === 'selected'
      && d.allowedNodes.length === 0;

    if (isUserRole) {
      if (d.serverMode === 'selected' && d.allowedNodes.length === 0 && !preserveNone) return showErr(t('errNeedServer'));
      if (
        !Number.isInteger(d.maxApps) || d.maxApps < 0 || d.maxApps > 500
        || !Number.isInteger(d.maxMemoryMb) || d.maxMemoryMb < 32 || d.maxMemoryMb > 65536
        || !Number.isInteger(d.maxTotalMemoryMb) || d.maxTotalMemoryMb < 32 || d.maxTotalMemoryMb > 131072
        || !Number.isFinite(d.maxCpus) || d.maxCpus < 0.1 || d.maxCpus > 64
        || !Number.isInteger(d.maxPids) || d.maxPids < 32 || d.maxPids > 8192
      ) return showErr(t('errInvalidCaps'));
      if (d.maxTotalMemoryMb < d.maxMemoryMb) return showErr(t('errMaxMemPool'));
    }

    const guardrails = {
      max_apps: d.maxApps,
      max_memory_mb: d.maxMemoryMb,
      max_total_memory_mb: d.maxTotalMemoryMb,
      max_cpus: d.maxCpus,
      max_pids: d.maxPids,
      allow_public_ports: Boolean(d.allowPublicPorts),
      allow_egress: Boolean(d.allowEgress),
      allow_persistent_data: Boolean(d.allowPersistentData),
      require_readonly_rootfs: Boolean(d.requireReadonlyRootfs),
    };
    const allowedNodes = d.serverMode === 'selected' ? d.allowedNodes : [];

    const btn = document.querySelector('button[form="user-form"]');
    if (btn) btn.disabled = true;
    try {
      if (isEdit) {
        const body = { disabled: Boolean(d.disabled) };
        if (pw.length > 0) body.password = pw;
        if (isUserRole) {
          body.guardrails = guardrails;
          if (!preserveNone) body.allowed_nodes = allowedNodes;
        }
        await api(`/api/v1/users/${encodeURIComponent(state.modal.user.id)}`, { method: 'PATCH', body });
      } else {
        const body = {
          username: d.username.trim().toLowerCase(),
          password: pw,
          role: d.role,
          ...(isUserRole ? { guardrails, allowed_nodes: allowedNodes } : {}),
        };
        await api('/api/v1/users', { method: 'POST', body });
      }
      closeModal();
      toast(t('saved'));
      loadCoreData();
    } catch (err) {
      showErr(err.message);
      if (btn) btn.disabled = false;
    }
    return;
  }

  if (form.id === 'env-form' && state.selectedApp) {
    const app = state.selectedApp;
    const vars = {};
    if (state.envMode === 'single') {
      const k = form.elements.key.value.trim();
      const v = form.elements.value.value;
      if (!k) return;
      vars[k] = v;
    } else {
      const raw = form.elements.bulk.value || '';
      for (const line of raw.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const eq = trimmed.indexOf('=');
        if (eq <= 0) continue;
        const k = trimmed.slice(0, eq).trim().replace(/^export\s+/, '');
        let v = trimmed.slice(eq + 1).trim();
        if (v.length >= 2 && ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'")))) {
          v = v.slice(1, -1);
        }
        if (k) vars[k] = v;
      }
      if (Object.keys(vars).length === 0) {
        toast(t('errEnvBulkEmpty'), 'err');
        return;
      }
    }

    const doRestart = Boolean(state.envRestart && app.status === 'running');
    const btn = form.querySelector('button[type="submit"]');
    if (btn) btn.disabled = true;
    try {
      await api(`/api/v1/apps/${encodeURIComponent(app.name)}/env`, { method: 'PUT', body: { set: vars, restart: doRestart } });
      toast(doRestart ? t('envSavedRestarted') : t('envSaved'));
      form.reset();
      loadAppDetails(app.name);
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      if (btn) btn.disabled = false;
    }
    return;
  }

  if (form.id === 'network-form') {
    const baseDomain = (form.elements.base_domain.value || '').trim();
    const scheme = form.elements.gateway_public_scheme.value || 'https';
    const rawPort = (form.elements.gateway_public_port.value || '').trim();
    const port = rawPort === '' ? 0 : Number(rawPort);
    const publicHost = (form.elements.gateway_public_host.value || '').trim();
    const poolStart = Number(form.elements.port_pool_start?.value);
    const poolEnd = Number(form.elements.port_pool_end?.value);

    if (!baseDomain && !publicHost) {
      toast(t('errNetNeedOne'), 'err');
      return;
    }
    if (rawPort !== '' && (!Number.isInteger(port) || port < 1 || port > 65535)) {
      toast(t('errInvalidPublicPort'), 'err');
      return;
    }
    if (!Number.isInteger(poolStart) || !Number.isInteger(poolEnd) || poolStart < 1024 || poolEnd > 65535 || poolStart > poolEnd) {
      toast(t('errInvalidPortPool'), 'err');
      return;
    }
    const btn = form.querySelector('button[type="submit"]');
    if (btn) btn.disabled = true;
    try {
      const updated = await api('/api/v1/gateway', {
        method: 'PUT',
        body: {
          base_domain: baseDomain,
          gateway_public_scheme: scheme,
          gateway_public_port: port,
          gateway_public_host: publicHost,
          port_pool_start: poolStart,
          port_pool_end: poolEnd,
        },
      });
      state.settings = { ...state.settings, ...updated };
      toast(t('netSaved'));
      await loadCoreData();
    } catch (err) {
      toast(err.message, 'err');
    } finally {
      if (btn) btn.disabled = false;
    }
  }
});

// Keyboard shortcuts & Modal Focus Trap
document.addEventListener('keydown', (e) => {
  if (e.isComposing || e.keyCode === 229) return;
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k' && state.identity) {
    e.preventDefault();
    state.cmdkOpen ? closeCmdk() : openCmdk();
    return;
  }
  if (e.key === 'Escape') {
    if (state.cmdkOpen) { closeCmdk(); return; }
    if (state.modal) { closeModal(); return; }
    if (state.mobileNavOpen) { setMobileNav(false); return; }
  }
  if (e.key === 'Tab') {
    if (state.cmdkOpen) {
      trapDialogTab(e, el('cmdk-root')?.querySelector('.cmdk-box'));
      return;
    }
    if (state.modal) {
      trapDialogTab(e, el('modal-root')?.querySelector('.modal'));
      return;
    }
  }
  if (state.cmdkOpen) {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      state.cmdkIdx = (state.cmdkIdx + 1) % Math.max(state.cmdkItems.length, 1);
      paintCmdk();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      state.cmdkIdx = (state.cmdkIdx - 1 + Math.max(state.cmdkItems.length, 1)) % Math.max(state.cmdkItems.length, 1);
      paintCmdk();
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const it = state.cmdkItems[state.cmdkIdx];
      closeCmdk({ restoreFocus: false });
      it?.run();
    }
    return;
  }
  // Keyboard activation for clickable cards/rows
  if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('[role="link"][data-open-app], [role="link"][data-open-node]')) {
    e.preventDefault();
    e.target.click();
  }
});

window.addEventListener('hashchange', syncRoute);

bootstrap();
