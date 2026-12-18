import { ICONS } from './icons.js';
import {
  state, el, t, esc, api, setUnauthorizedHandler, cancelSessionRequests,
  storageSet, usageTone, pruneStaleFilters, isNoneNodeSentinel,
  isAgentExpired, DEFAULT_TRUSTED_LIST, displayStatusOf, nodeDisplayState,
  nodeMemPct, nodeCpuPct, fmtNodeRam, fmtNodeRamRow, fmtNodeCpu, fmtNodeCpuRow,
  appMemPct, appCpuPct, fmtAppRam, fmtAppRamRow, fmtAppCpu, fmtAppCpuRow,
  effectiveHubOrigin, hasConfiguredHubUrl, validateHubPublicUrlClient,
  formatAppUrlTemplate, parseAppUrlTemplate, isLoopbackOrigin,
} from './core.js';
import {
  toast, copyText, renderSkeletonCards,
} from './ui.js';
import {
  renderAuth, renderShell, renderOverview, renderApps, renderAppsGridHtml, renderServers,
  renderServerVolumesCardHtml, renderAgents, renderNetwork, renderDomainPresetsHtml,
  renderNetworkPreviewBox, renderEdgeProxyCardHtml,
  renderActivity, renderActivityListHtml,
} from './views.js';
import {
  buildModalSpec, renderModalFrame, renderCmdkFrame, renderCmdkListHtml, renderLiveDeploy,
  renderAgentGuardrailSummary, renderNodeAdvancedSummary, renderConnectSteps,
} from './modals.js';

// Theme, Language & Mobile Drawer State

const mobileMq = window.matchMedia('(max-width: 860px)');

function applyTheme() {
  document.documentElement.dataset.theme = state.theme;
  storageSet('berth_theme', state.theme);
  const meta = el('meta-theme-color');
  if (meta) meta.setAttribute('content', state.theme === 'light' ? '#f4f6fa' : '#0b0e14');
  document.querySelectorAll('[data-theme-icon]').forEach((node) => {
    node.innerHTML = state.theme === 'dark' ? ICONS.sun : ICONS.moon;
  });
}

function toggleTheme() {
  state.theme = state.theme === 'dark' ? 'light' : 'dark';
  applyTheme();
}

function captureSetupDraft() {
  const f = el('setup-form');
  if (!f) return;
  state.setupDraft = {
    username: f.elements.username?.value || '',
    hubUrl: f.elements.hub_public_url?.value || '',
  };
}

function updateSetupHubLoopbackHint() {
  const inp = el('setup-hub-url');
  const hint = el('setup-hub-loopback-hint');
  if (!inp || !hint) return;
  const value = inp.value.trim();
  hint.hidden = !value || !isLoopbackOrigin(value);
}

function toggleLang() {
  syncNodeDraftFromForm();
  syncAgentDraftFromForm();
  captureSetupDraft();
  const prevDefaultRegion = t('defaultRegion');
  state.lang = state.lang === 'zh' ? 'en' : 'zh';
  storageSet('berth_lang', state.lang);
  document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
  if (state.modal?.type === 'node' && !state.modal.node && state.modal.draft
    && state.modal.draft.region === prevDefaultRegion) {
    state.modal.draft.region = t('defaultRegion');
  }
  renderAll();
}

function syncMobileDrawerA11y() {
  const sidebar = el('sidebar-el');
  const btn = el('btn-mobile-nav');
  if (sidebar) {
    sidebar.inert = mobileMq.matches && !state.mobileNavOpen;
  }
  if (btn) {
    btn.setAttribute('aria-expanded', state.mobileNavOpen ? 'true' : 'false');
  }
}

function setMobileNav(open, { restoreFocus = false } = {}) {
  const wasOpen = state.mobileNavOpen;
  state.mobileNavOpen = Boolean(open);
  const sidebar = el('sidebar-el');
  sidebar?.classList.toggle('open', state.mobileNavOpen);
  el('mobile-backdrop')?.classList.toggle('open', state.mobileNavOpen);
  document.body.classList.toggle('nav-open', state.mobileNavOpen);
  syncMobileDrawerA11y();
  if (state.mobileNavOpen && !wasOpen && sidebar) {
    const firstFocusable = sidebar.querySelector(
      'button:not(:disabled), a[href], input:not(:disabled), [tabindex]:not([tabindex="-1"])',
    );
    firstFocusable?.focus({ preventScroll: true });
  } else if (!state.mobileNavOpen && wasOpen && restoreFocus) {
    const menuBtn = el('btn-mobile-nav');
    if (menuBtn && menuBtn.offsetParent !== null) {
      menuBtn.focus({ preventScroll: true });
    }
  }
}

mobileMq.addEventListener('change', () => {
  if (!mobileMq.matches && state.mobileNavOpen) {
    setMobileNav(false);
  } else {
    syncMobileDrawerA11y();
  }
});

// Rendering & Flicker-Free DOM State Preservation

function updateNavChrome() {
  const runningApps = state.apps.filter((a) => displayStatusOf(a) === 'running').length;
  const onlineNodes = state.nodes.filter((n) => n.online).length;
  const activeAgents = state.agents.filter((a) => !a.revoked && !isAgentExpired(a)).length;

  const setTxt = (id, v) => { const n = el(id); if (n) n.textContent = String(v); };
  setTxt('nav-cnt-apps', `${runningApps}/${state.apps.length}`);
  setTxt('nav-cnt-servers', `${onlineNodes}/${state.nodes.length}`);
  setTxt('nav-cnt-agents', activeAgents);

  const netDot = el('nav-dot-network');
  if (netDot) {
    const netConfigured = Boolean(state.settings.domain_pattern) && Boolean(state.settings.hub_public_url);
    netDot.innerHTML = !state.dataLoaded || netConfigured
      ? ''
      : '<span class="dot dot-warn"></span>';
  }

  const mobTitle = el('mobile-title-el');
  if (mobTitle) {
    const titles = {
      overview: t('navOverview'), apps: state.selectedApp?.name || t('navApps'),
      servers: state.selectedNode?.name || t('navServers'), agents: t('navAgents'),
      network: t('navNetwork'), activity: t('navActivity'),
    };
    mobTitle.textContent = titles[state.view] || 'Berth';
  }

  document.querySelectorAll('.sidebar-nav [data-nav], .mobile-tabs [data-nav]').forEach((btn) => {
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
  const snap = { forms: {}, focusId: '', selection: null, logScroll: null };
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
    if (formId === 'network-form') {
      if (touchedNet) updateNetworkPreview();
      else {
        const pill = el('net-unsaved-pill');
        if (pill) pill.hidden = !isNetworkDraftDirty(currentNetworkDraft(f));
      }
    }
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

function renderMain({ preserveInputs = false, snap: externalSnap = null } = {}) {
  const pane = el('main-pane');
  if (!pane) return;
  if (!state.dataLoaded) {
    pane.innerHTML = `<div class="page-body">${renderSkeletonCards(3)}</div>`;
    updateNavChrome();
    return;
  }
  const snap = externalSnap || (preserveInputs ? snapshotPaneState(pane) : null);
  let html = '';
  if (state.view === 'overview') html = renderOverview();
  else if (state.view === 'apps') html = renderApps();
  else if (state.view === 'servers') html = renderServers();
  else if (state.view === 'agents') html = renderAgents();
  else if (state.view === 'network') html = renderNetwork();
  else if (state.view === 'activity') html = renderActivity();
  else html = renderOverview();
  pane.innerHTML = html;
  renderedStructSig = computeCoreStructuralSig();
  updateNavChrome();
  if (pendingAppTabFocus) {
    const tabToFocus = pane.querySelector(`[role="tab"][data-app-tab="${CSS.escape(pendingAppTabFocus)}"]`);
    pendingAppTabFocus = '';
    tabToFocus?.focus({ preventScroll: true });
  } else if (snap) {
    restorePaneState(pane, snap);
  } else if (state.view === 'apps' && state.selectedApp && state.appTab === 'logs') {
    const box = el('live-log-box');
    if (box && state.logFollow) box.scrollTop = box.scrollHeight;
  }
}

let modalReturnFocus = null;
let cmdkReturnFocus = null;
let pendingAppTabFocus = '';

function syncBodyModalLock() {
  document.body.classList.toggle('modal-open', Boolean(state.modal || state.cmdkOpen));
}

function focusFirstInDialog(container) {
  if (!container) return;
  const isConfirm = container.dataset.modalType === 'confirm';
  const hasDanger = Boolean(container.querySelector('.modal-foot .btn-danger'));
  if (isConfirm || hasDanger) {
    const cancelBtn = container.querySelector('.modal-foot [data-modal-close]')
      || container.querySelector('[data-modal-close]');
    if (cancelBtn) { cancelBtn.focus(); return; }
  }
  const auto = container.querySelector('[autofocus]');
  if (auto) { auto.focus(); return; }
  const primary = container.querySelector('.modal-foot .btn-primary')
    || container.querySelector('.modal-foot .btn:not(.btn-danger)')
    || container.querySelector('[data-modal-close]');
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

function nodeJoinSig(id) {
  const n = state.nodes.find((x) => x.id === id);
  return n ? `${Boolean(n.enrolled)}|${Boolean(n.online)}|${n.configured_runtime || ''}|${n.cpu_cores || 0}|${n.total_memory_mb || 0}` : '';
}

function paintModal({ focusSelector = '' } = {}) {
  const root = el('modal-root');
  if (!root) return;
  const spec = buildModalSpec();
  if (!spec) {
    root.innerHTML = '';
    syncBodyModalLock();
    return;
  }
  if (spec.type === 'node_join' && state.modal) {
    state.modal.renderedJoinSig = nodeJoinSig(state.modal.nodeId);
  }
  syncBodyModalLock();
  const existing = root.querySelector('.modal');
  if (existing && existing.dataset.modalType === spec.type) {
    existing.className = `modal ${spec.size || ''}`.trim();
    existing.setAttribute('role', spec.type === 'confirm' ? 'alertdialog' : 'dialog');
    if (spec.type === 'confirm') existing.setAttribute('aria-describedby', 'modal-confirm-desc');
    else existing.removeAttribute('aria-describedby');

    const titleEl = el('modal-title-el');
    const bodyEl = el('modal-body-el');
    const footEl = el('modal-foot-el');
    const prevScroll = bodyEl ? bodyEl.scrollTop : 0;

    let restoreSel = focusSelector;
    if (!restoreSel && bodyEl && document.activeElement instanceof Element && bodyEl.contains(document.activeElement)) {
      const active = document.activeElement;
      if (active.hasAttribute('data-skill-os')) restoreSel = `[data-skill-os="${CSS.escape(active.dataset.skillOs)}"]`;
      else if (active.hasAttribute('data-agent-access')) restoreSel = `[data-agent-access="${CSS.escape(active.dataset.agentAccess)}"]`;
      else if (active.hasAttribute('data-agent-srv-mode')) restoreSel = `[data-agent-srv-mode="${CSS.escape(active.dataset.agentSrvMode)}"]`;
      else if (active.hasAttribute('data-node-pull-scope')) restoreSel = `[data-node-pull-scope="${CSS.escape(active.dataset.nodePullScope)}"]`;
    }
    const prevErr = bodyEl?.querySelector('#agent-err');
    const savedAgentErr = (prevErr && !prevErr.hidden && prevErr.textContent) ? prevErr.textContent : '';

    if (titleEl) titleEl.textContent = spec.title;
    if (bodyEl) {
      bodyEl.innerHTML = spec.body;
      bodyEl.scrollTop = prevScroll;
    }
    if (savedAgentErr) {
      const nextErr = el('agent-err');
      if (nextErr) {
        nextErr.textContent = savedAgentErr;
        nextErr.hidden = false;
      }
    }
    if (footEl) {
      footEl.className = 'modal-foot';
      footEl.innerHTML = spec.foot || '';
      footEl.hidden = !spec.foot;
    }
    if (restoreSel) {
      const focusEl = existing.querySelector(restoreSel);
      if (focusEl instanceof HTMLElement) focusEl.focus({ preventScroll: true });
    }
    return;
  }
  const entering = !existing;
  root.innerHTML = renderModalFrame(spec, entering);
  const mEl = root.querySelector('.modal');
  if (entering && mEl) {
    mEl.addEventListener('animationend', () => mEl.classList.remove('is-entering'), { once: true });
  }
  if (focusSelector && mEl) {
    const focusEl = mEl.querySelector(focusSelector);
    if (focusEl instanceof HTMLElement) {
      focusEl.focus({ preventScroll: true });
      return;
    }
  }
  focusFirstInDialog(mEl);
}

function updateCmdkActiveDom({ scroll = true } = {}) {
  const list = el('cmdk-list');
  const inp = el('cmdk-input');
  if (list) {
    list.querySelectorAll('[data-cmdk-idx]').forEach((btn) => {
      const active = Number(btn.dataset.cmdkIdx) === state.cmdkIdx;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    if (scroll) {
      list.querySelector('.cmdk-item.active')?.scrollIntoView({ block: 'nearest' });
    }
  }
  if (inp) {
    if (state.cmdkItems.length > 0) {
      inp.setAttribute('aria-activedescendant', `cmdk-opt-${state.cmdkIdx}`);
    } else {
      inp.removeAttribute('aria-activedescendant');
    }
  }
}

function paintCmdk() {
  const root = el('cmdk-root');
  if (!root) return;
  if (!state.cmdkOpen) {
    root.innerHTML = '';
    syncBodyModalLock();
    return;
  }
  syncBodyModalLock();
  const existingList = el('cmdk-list');
  if (existingList) {
    existingList.innerHTML = renderCmdkListHtml();
    updateCmdkActiveDom({ scroll: true });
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
  const d = state.liveDeploy;
  if (!d) {
    root.innerHTML = '';
    return;
  }
  const existing = el('live-deploy-el');
  if (existing && existing.dataset.liveDeployApp === d.app && existing.dataset.liveDeployRel === (d.release_id || '')) {
    const tpl = document.createElement('template');
    tpl.innerHTML = renderLiveDeploy().trim();
    const next = tpl.content.firstElementChild;
    if (next) {
      existing.className = next.className;
      const curIcon = existing.querySelector('[data-live-deploy-icon]');
      const nextIcon = next.querySelector('[data-live-deploy-icon]');
      if (curIcon && nextIcon && (curIcon.innerHTML !== nextIcon.innerHTML || curIcon.className !== nextIcon.className)) {
        curIcon.className = nextIcon.className;
        curIcon.innerHTML = nextIcon.innerHTML;
      }
      const curBadge = existing.querySelector('[data-live-deploy-badge]');
      const nextBadge = next.querySelector('[data-live-deploy-badge]');
      if (curBadge && nextBadge && curBadge.textContent !== nextBadge.textContent) {
        curBadge.textContent = nextBadge.textContent;
      }
      const curPipe = existing.querySelector('.pipeline');
      const nextPipe = next.querySelector('.pipeline');
      if (curPipe && nextPipe && curPipe.innerHTML !== nextPipe.innerHTML) {
        curPipe.innerHTML = nextPipe.innerHTML;
      }
    }
    const logBox = existing.querySelector('[data-live-deploy-log]');
    if (logBox) {
      const logs = d.logs || [];
      const curTotal = d.totalLogs ?? logs.length;
      const prevTotal = Number(logBox.dataset.renderedTotal || 0);
      const delta = curTotal - prevTotal;
      const nearBottom = logBox.scrollHeight - logBox.scrollTop - logBox.clientHeight <= 24;
      if (delta > 0 && curTotal <= 80 && delta <= logs.length) {
        const added = logs.slice(logs.length - delta).join('\n');
        if (logBox.dataset.hasLogs === '1') {
          logBox.append(document.createTextNode(`\n${added}`));
        } else {
          logBox.textContent = added;
          logBox.dataset.hasLogs = '1';
        }
      } else if (delta > 0) {
        logBox.textContent = logs.join('\n');
        logBox.dataset.hasLogs = '1';
      } else if (logs.length === 0 && d.message && logBox.textContent !== d.message) {
        logBox.textContent = d.message;
      }
      logBox.dataset.renderedTotal = String(curTotal);
      if (nearBottom) logBox.scrollTop = logBox.scrollHeight;
    }
    return;
  }

  root.innerHTML = renderLiveDeploy();
  const logBox = root.querySelector('[data-live-deploy-log]');
  if (logBox) {
    const logs = d.logs || [];
    logBox.dataset.renderedTotal = String(d.totalLogs ?? logs.length);
    logBox.dataset.hasLogs = logs.length > 0 ? '1' : '0';
    logBox.scrollTop = logBox.scrollHeight;
  }
}

function renderAll() {
  const appRoot = el('app');
  if (!appRoot) return;
  if (!state.identity) {
    setMobileNav(false);
    appRoot.innerHTML = renderAuth();
  } else {
    const prevPane = el('main-pane');
    const snap = prevPane && state.dataLoaded ? snapshotPaneState(prevPane) : null;
    appRoot.innerHTML = renderShell();
    document.body.classList.toggle('nav-open', state.mobileNavOpen);
    syncMobileDrawerA11y();
    renderMain({ preserveInputs: true, snap });
  }
  paintModal();
  paintCmdk();
  paintLiveDeploy();
}

// Data Loading, Activity Cursor Pagination, Orphan Volumes & Live SSE

let sessionGeneration = 0;

async function loadCoreData({ silent = false, preserveInputs = false } = {}) {
  if (!state.identity) return;
  const generation = sessionGeneration;
  if (state.refreshing) {
    state.pendingRefresh = {
      silent: Boolean(state.pendingRefresh ? state.pendingRefresh.silent && silent : silent),
      preserveInputs: Boolean(state.pendingRefresh?.preserveInputs || preserveInputs),
    };
    return;
  }
  state.refreshing = true;
  try {
    const reqs = [
      api('/api/v1/me'),
      api('/api/v1/apps'),
      api('/api/v1/nodes'),
      api('/api/v1/agents'),
      api('/api/v1/gateway'),
      api('/api/v1/activity?limit=10'),
    ];
    const results = await Promise.allSettled(reqs);
    if (generation !== sessionGeneration) return;
    const anyFailed = results.some((r) => r.status === 'rejected');
    if (results[0].status === 'fulfilled' && results[0].value) state.identity = results[0].value;
    if (results[1].status === 'fulfilled') state.apps = Array.isArray(results[1].value) ? results[1].value : [];
    if (results[2].status === 'fulfilled') state.nodes = Array.isArray(results[2].value) ? results[2].value : [];
    if (results[3].status === 'fulfilled') state.agents = Array.isArray(results[3].value) ? results[3].value : [];
    if (results[4].status === 'fulfilled' && results[4].value) state.settings = { ...state.settings, ...results[4].value };
    if (results[5].status === 'fulfilled' && results[5].value) {
      const page = results[5].value;
      state.recentAudit = Array.isArray(page.items) ? page.items : [];
    }
    pruneStaleFilters();
    state.dataLoaded = true;
    state.coreError = anyFailed ? t('loadErrorDesc') : '';

    const wasSelectedNodeOnline = Boolean(state.selectedNode?.online);
    if (state.selectedApp) {
      state.selectedApp = state.apps.find((a) => a.name === state.selectedApp.name) || null;
    }
    if (state.selectedNode) {
      state.selectedNode = state.nodes.find((n) => n.id === state.selectedNode.id) || null;
    }

    const structChanged = renderedStructSig !== '' && renderedStructSig !== computeCoreStructuralSig();
    const shouldRender = !silent || (structChanged && !isEditingInlineForm());

    if (shouldRender) {
      renderMain({ preserveInputs: preserveInputs || silent });
      maybeAutoRefreshActivityView();
      if (state.view === 'servers' && state.selectedNode && !wasSelectedNodeOnline && state.selectedNode.online) {
        loadServerVolumes(state.selectedNode);
      }
    } else {
      updateNavChrome();
      patchLiveMetricsFromState();
      if (state.view === 'servers' && state.selectedNode && !wasSelectedNodeOnline && state.selectedNode.online) {
        loadServerVolumes(state.selectedNode);
      }
    }
    if (state.view === 'apps' && state.selectedApp && state.appTab === 'logs' && state.logStatus === 'offline') {
      const hostNode = state.nodes.find((n) => n.id === state.selectedApp.node_id);
      if (hostNode?.online) openLogStream(state.selectedApp.name);
    }
    if (state.modal?.type === 'node_join') {
      syncNodeJoinPoll();
      if (nodeJoinSig(state.modal.nodeId) !== state.modal.renderedJoinSig) paintModal();
    }
  } finally {
    if (generation === sessionGeneration) {
      state.refreshing = false;
      if (state.pendingRefresh) {
        const next = state.pendingRefresh;
        state.pendingRefresh = null;
        loadCoreData(next);
      }
    }
  }
}

async function loadActivityPage({ append = false } = {}) {
  const token = ++state.activityReqToken;
  state.activityLoading = true;
  if (!append) {
    const list = el('activity-list');
    if (list && !state.activityLoaded) list.innerHTML = renderActivityListHtml();
  }
  const params = new URLSearchParams({ limit: '40' });
  if (state.activityFilter && state.activityFilter !== 'all') {
    params.set('category', state.activityFilter);
  }
  const q = state.activityQuery.trim();
  if (q) params.set('q', q);
  if (append && state.activityNextBeforeId) {
    params.set('before_id', String(state.activityNextBeforeId));
  }
  try {
    const page = await api(`/api/v1/activity?${params.toString()}`);
    if (token !== state.activityReqToken) return;
    const incoming = Array.isArray(page?.items) ? page.items : [];
    state.activityItems = append ? [...state.activityItems, ...incoming] : incoming;
    state.activityTotal = Number(page?.total) || state.activityItems.length;
    state.activityHasMore = Boolean(page?.has_more);
    state.activityNextBeforeId = page?.next_before_id ?? null;
    state.activityLoaded = true;
  } catch (err) {
    if (token !== state.activityReqToken) return;
    toast(err, 'err');
  } finally {
    if (token === state.activityReqToken) {
      state.activityLoading = false;
      const list = el('activity-list');
      if (list) list.innerHTML = renderActivityListHtml();
    }
  }
}

async function loadServerVolumes(node) {
  if (!node) return;
  const token = ++state.volumeReqToken;
  if (!node.online) {
    state.serverVolumes = { nodeId: node.id, items: [], loading: false, error: '' };
    const card = el('server-volumes-card');
    if (card) card.innerHTML = renderServerVolumesCardHtml(node);
    return;
  }
  state.serverVolumes = {
    nodeId: node.id,
    items: state.serverVolumes.nodeId === node.id ? state.serverVolumes.items : [],
    loading: true,
    error: '',
  };
  const card = el('server-volumes-card');
  if (card) card.innerHTML = renderServerVolumesCardHtml(node);
  try {
    const vols = await api(`/api/v1/nodes/${encodeURIComponent(node.id)}/volumes`);
    if (token !== state.volumeReqToken || state.selectedNode?.id !== node.id) return;
    state.serverVolumes = {
      nodeId: node.id,
      items: Array.isArray(vols) ? vols : [],
      loading: false,
      error: '',
    };
  } catch (err) {
    if (token !== state.volumeReqToken || state.selectedNode?.id !== node.id) return;
    state.serverVolumes = {
      nodeId: node.id,
      items: [],
      loading: false,
      error: err.message || t('loadErrorDesc'),
    };
  }
  const latestNode = state.nodes.find((n) => n.id === node.id) || node;
  const cardAfter = el('server-volumes-card');
  if (cardAfter) cardAfter.innerHTML = renderServerVolumesCardHtml(latestNode);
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
let pointerPressed = false;
let renderedStructSig = '';
let deferredStructTimer = null;

function maybeAutoRefreshActivityView() {
  if (state.view !== 'activity' || state.activityLoading) return;
  const latestAuditId = state.recentAudit[0]?.id ?? null;
  const canAutoRefreshActivity = !state.activityLoaded
    || (!state.activityQuery && state.activityItems.length <= 40 && latestAuditId !== null && latestAuditId !== lastAutoSyncedAuditId);
  if (canAutoRefreshActivity) {
    lastAutoSyncedAuditId = latestAuditId;
    loadActivityPage({ append: false });
  }
}

function scheduleDeferredStructSync() {
  clearTimeout(deferredStructTimer);
  deferredStructTimer = setTimeout(() => {
    deferredStructTimer = null;
    if (
      state.identity
      && state.dataLoaded
      && !state.refreshing
      && !pointerPressed
      && !isEditingInlineForm()
      && renderedStructSig !== ''
      && renderedStructSig !== computeCoreStructuralSig()
    ) {
      renderMain({ preserveInputs: true });
      maybeAutoRefreshActivityView();
    }
  }, 0);
}

document.addEventListener('compositionstart', () => { imeComposing = true; });
document.addEventListener('compositionend', () => {
  imeComposing = false;
  scheduleDeferredStructSync();
});
document.addEventListener('pointerdown', () => { pointerPressed = true; }, true);
document.addEventListener('pointerup', () => {
  pointerPressed = false;
  scheduleDeferredStructSync();
}, true);
document.addEventListener('pointercancel', () => { pointerPressed = false; }, true);
document.addEventListener('focusout', () => {
  if (!pointerPressed) scheduleDeferredStructSync();
});

let refreshTimer = null;
let refreshPendingSilent = true;
let nodeJoinPollTimer = null;
let lastAutoSyncedAuditId = null;
let liveDeployHideTimer = null;
let activitySearchTimer = null;
let sseAuthProbeInFlight = false;
let sseReconnectTimer = null;

function isEditingInlineForm() {
  const active = document.activeElement;
  return imeComposing || Boolean(
    active && ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName)
    && active.closest('#network-form, #env-form, .search-field')
  );
}

function computeCoreStructuralSig() {
  const nodes = state.nodes
    .map((n) => `${n.id}|${n.name}|${n.region}|${Boolean(n.enrolled)}|${Boolean(n.online)}|${Boolean(n.tunnel_connected)}|${n.accepting_deploys !== false}|${n.configured_runtime || ''}|${n.docker_version || ''}|${n.cpu_cores || 0}|${n.total_memory_mb || 0}|${n.app_count || 0}`)
    .join('\n');
  const apps = state.apps
    .map((a) => `${a.name}|${a.node_id}|${a.status || ''}|${a.live_state || ''}|${a.active_release || ''}|${(a.routes || []).map((r) => `${r.domain}:${r.container_port}`).join(',')}`)
    .join('\n');
  const agents = state.agents
    .map((ag) => `${ag.id}|${Boolean(ag.revoked)}|${ag.app_count || 0}|${ag.allocated_memory_mb || 0}|${ag.last_used_at || ''}`)
    .join('\n');
  const s = state.settings || {};
  const gw = `${s.domain_pattern || ''}|${s.hub_public_url || ''}|${s.gateway_public_scheme || ''}|${s.gateway_public_port || 0}`;
  const auditHead = state.recentAudit[0]?.id ?? '';
  return `${nodes}\n--\n${apps}\n--\n${agents}\n--\n${gw}\n--\n${auditHead}`;
}

function syncNodeJoinPoll() {
  const waiting = Boolean(
    state.identity
    && state.modal?.type === 'node_join'
    && !state.nodes.find((n) => n.id === state.modal.nodeId)?.online
  );
  if (waiting && !nodeJoinPollTimer) {
    nodeJoinPollTimer = setInterval(() => {
      if (!state.identity || state.modal?.type !== 'node_join') {
        syncNodeJoinPoll();
        return;
      }
      const live = state.nodes.find((n) => n.id === state.modal.nodeId);
      if (live?.online) {
        syncNodeJoinPoll();
        return;
      }
      if (document.visibilityState === 'visible') {
        loadCoreData({ silent: true, preserveInputs: true });
      }
    }, 3000);
  } else if (!waiting && nodeJoinPollTimer) {
    clearInterval(nodeJoinPollTimer);
    nodeJoinPollTimer = null;
  }
}

function scheduleRefresh({ silent = false } = {}) {
  // Never let a silent metrics heartbeat downgrade an already-scheduled full render.
  refreshPendingSilent = refreshTimer ? (refreshPendingSilent && silent) : silent;
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(() => {
    const shouldBeSilent = refreshPendingSilent;
    refreshTimer = null;
    refreshPendingSilent = true;
    loadCoreData({ silent: shouldBeSilent || isEditingInlineForm(), preserveInputs: true });
  }, 220);
}

function patchLiveMetricsFromState() {
  for (const n of state.nodes) {
    const mp = nodeMemPct(n);
    const cp = nodeCpuPct(n);
    const ramText = fmtNodeRam(n);
    const ramRowText = fmtNodeRamRow(n);
    const cpuText = fmtNodeCpu(n);
    const cpuRowText = fmtNodeCpuRow(n);
    document.querySelectorAll(`[data-live-node="${CSS.escape(n.id)}"]`).forEach((card) => {
      const rl = card.querySelector('[data-live="node-ram"]');
      const rb = card.querySelector('[data-live-bar="node-ram"]');
      const cl = card.querySelector('[data-live="node-cpu"]');
      const cb = card.querySelector('[data-live-bar="node-cpu"]');
      const rr = card.querySelector('[data-live="node-ram-row"]');
      const cr = card.querySelector('[data-live="node-cpu-row"]');
      if (rl) rl.textContent = ramText;
      if (rb) { rb.value = mp; rb.className = `meter-bar ${usageTone(mp)}`.trim(); }
      if (cl) cl.textContent = cpuText;
      if (cb) { cb.value = cp; cb.className = `meter-bar ${usageTone(cp)}`.trim(); }
      if (rr) rr.textContent = ramRowText;
      if (cr) cr.textContent = cpuRowText;
    });
  }
  for (const a of state.apps) {
    const mp = appMemPct(a);
    const cp = appCpuPct(a);
    const ramText = fmtAppRam(a);
    const ramRowText = fmtAppRamRow(a);
    const cpuText = fmtAppCpu(a);
    const cpuRowText = fmtAppCpuRow(a);
    document.querySelectorAll(`[data-live-app="${CSS.escape(a.name)}"]`).forEach((card) => {
      const r = card.querySelector('[data-live="ram"]');
      const rb = card.querySelector('[data-live-bar="ram"]');
      const c = card.querySelector('[data-live="cpu"]');
      const cb = card.querySelector('[data-live-bar="cpu"]');
      const rr = card.querySelector('[data-live="ram-row"]');
      const cr = card.querySelector('[data-live="cpu-row"]');
      if (r) r.textContent = ramText;
      if (rb) { rb.value = mp; rb.className = `meter-bar ${usageTone(mp)}`.trim(); }
      if (c) c.textContent = cpuText;
      if (cb) { cb.value = cp; cb.className = `meter-bar ${usageTone(cp)}`.trim(); }
      if (rr) rr.textContent = ramRowText;
      if (cr) cr.textContent = cpuRowText;
    });
  }
}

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
      totalLogs: 0,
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
    cur.totalLogs = (cur.totalLogs || 0) + 1;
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
    if (state.eventStream !== es) return;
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
    if (state.eventStream !== es) return;
    state.liveConnected = false;
    state.liveDisconnected = true;
    updateNavChrome();
    // When the session is revoked (e.g. logout-all or password change), /api/v1/events returns 401
    // and EventSource transitions permanently to CLOSED. Probe /api/v1/me so revoked tabs sign out immediately.
    if (es.readyState === EventSource.CLOSED && !sseAuthProbeInFlight && state.identity) {
      sseAuthProbeInFlight = true;
      api('/api/v1/me').then(() => {
        sseAuthProbeInFlight = false;
        if (!state.identity || state.eventStream !== es) return;
        clearTimeout(sseReconnectTimer);
        sseReconnectTimer = setTimeout(() => {
          sseReconnectTimer = null;
          if (state.identity) connectEvents();
        }, 3000);
      }).catch(() => {
        sseAuthProbeInFlight = false;
        if (state.identity && state.eventStream === es) {
          clearTimeout(sseReconnectTimer);
          sseReconnectTimer = setTimeout(() => {
            sseReconnectTimer = null;
            if (state.identity) connectEvents();
          }, 4000);
        }
      });
    }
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
  clearTimeout(sseReconnectTimer);
  sseReconnectTimer = null;
  sseAuthProbeInFlight = false;
  if (state.eventStream) {
    state.eventStream.close();
    state.eventStream = null;
  }
  state.liveConnected = false;
  state.liveDisconnected = false;
}

// App Live Log Stream

function closeLogStream() {
  if (state.logStream) {
    state.logStream.close();
    state.logStream = null;
  }
  state.logApp = null;
  state.logStatus = 'idle';
}

function updateLogChromeDom() {
  const cnt = el('log-count');
  if (cnt) cnt.textContent = t('logLinesFmt', { n: state.logLines.length });
  const btnClr = el('btn-log-clear');
  const btnDl = el('btn-log-download');
  if (btnClr) btnClr.disabled = state.logLines.length === 0;
  if (btnDl) btnDl.disabled = state.logLines.length === 0;
}

function refreshLogBoxDom() {
  const box = el('live-log-box');
  if (box) {
    const q = state.logFilter.trim().toLowerCase();
    const lines = q ? state.logLines.filter((l) => l.toLowerCase().includes(q)) : state.logLines;
    const emptyMsg = state.logStatus === 'offline' && state.logLines.length === 0 ? t('logServerOffline') : t('logEmpty');
    box.textContent = lines.length ? lines.join('\n') : emptyMsg;
    box.dataset.logEmpty = lines.length ? '0' : '1';
    if (state.logFollow) box.scrollTop = box.scrollHeight;
  }
  updateLogChromeDom();
}

function pushLogLine(line) {
  const q = state.logFilter.trim().toLowerCase();
  const matches = !q || line.toLowerCase().includes(q);
  const hadLinesBefore = q
    ? state.logLines.some((l) => l.toLowerCase().includes(q))
    : state.logLines.length > 0;
  state.logLines.push(line);
  let trimmed = false;
  if (state.logLines.length > 2500) {
    state.logLines.splice(0, 500);
    trimmed = true;
  }

  const box = el('live-log-box');
  if (box) {
    if (trimmed) {
      refreshLogBoxDom();
      return;
    }
    if (matches) {
      if (!hadLinesBefore || box.dataset.logEmpty === '1') {
        box.textContent = line;
        box.dataset.logEmpty = '0';
      } else {
        box.append(document.createTextNode(`\n${line}`));
      }
      if (state.logFollow) box.scrollTop = box.scrollHeight;
    }
  }
  updateLogChromeDom();
}

function setLogStatusDom(status) {
  state.logStatus = status;
  const badge = el('log-status');
  if (badge) {
    const cls = status === 'live' ? 'ok'
      : (status === 'connecting' || status === 'offline') ? 'warn'
        : status === 'closed' ? 'danger' : 'muted';
    const lbl = status === 'live' ? t('logLive')
      : status === 'connecting' ? t('logConnecting')
        : status === 'offline' ? t('hostOffline')
          : status === 'closed' ? t('logClosed') : t('stopped');
    badge.className = `status-label ${cls}`;
    badge.innerHTML = `<span class="${status === 'live' ? 'pulse-dot' : 'dot'}"></span>${esc(lbl)}`;
  }
  const recon = el('btn-log-reconnect');
  if (recon) recon.disabled = status === 'live' || status === 'connecting' || status === 'offline';
}

function openLogStream(appName) {
  if (!state.identity || state.view !== 'apps' || state.selectedApp?.name !== appName || state.appTab !== 'logs') {
    return;
  }
  if (state.logStream && state.logApp === appName) return;
  closeLogStream();
  state.logApp = appName;
  state.logLines = [];
  state.logFollow = true;
  const hostNode = state.nodes.find((n) => n.id === state.selectedApp?.node_id);
  if (hostNode && !hostNode.online) {
    setLogStatusDom('offline');
    refreshLogBoxDom();
    return;
  }
  setLogStatusDom('connecting');
  refreshLogBoxDom();
  const es = new EventSource(`/api/v1/apps/${encodeURIComponent(appName)}/logs?tail=250&follow=true`);
  state.logStream = es;
  es.onopen = () => setLogStatusDom('live');
  es.onmessage = (e) => {
    pushLogLine(e.data);
  };
  es.addEventListener('error', (e) => {
    if (e.data) {
      pushLogLine(`[error] ${e.data}`);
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

// Hash Routing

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

  const prevAppName = state.selectedApp?.name || null;
  let nextSelectedApp = null;
  let nextAppTab = 'overview';
  let nextSelectedNode = null;

  if (root === 'apps') {
    state.view = 'apps';
    if (parts[1]) {
      const app = state.apps.find((a) => a.name === parts[1]);
      if (app) {
        nextSelectedApp = app;
        nextAppTab = ['overview', 'logs', 'env', 'releases'].includes(parts[2]) ? parts[2] : 'overview';
      } else {
        toast(t('appNotFound'), 'err');
      }
    }
  } else if (root === 'servers') {
    state.view = 'servers';
    if (parts[1]) {
      const node = state.nodes.find((n) => n.id === parts[1] || n.name === parts[1]);
      if (node) {
        nextSelectedNode = node;
      } else {
        toast(t('nodeNotFound'), 'err');
      }
    }
  } else if (['overview', 'agents', 'network', 'activity'].includes(root)) {
    state.view = root;
  } else {
    state.view = 'overview';
  }

  const sameApp = Boolean(nextSelectedApp && nextSelectedApp.name === prevAppName);
  if (!sameApp || nextAppTab !== 'logs') {
    closeLogStream();
  }
  state.selectedApp = nextSelectedApp;
  state.appTab = nextAppTab;
  state.selectedNode = nextSelectedNode;

  if (nextSelectedApp) {
    if (!sameApp) {
      state.appDetailsLoaded = false;
      state.releases = [];
      state.envEntries = [];
      loadAppDetails(nextSelectedApp.name);
    } else if (!state.appDetailsLoaded) {
      loadAppDetails(nextSelectedApp.name);
    }
  } else {
    state.appDetailsLoaded = false;
    state.releases = [];
    state.envEntries = [];
  }

  renderMain();
  if (state.view === 'apps' && state.selectedApp && state.appTab === 'logs') {
    openLogStream(state.selectedApp.name);
  } else if (state.view === 'servers' && state.selectedNode) {
    loadServerVolumes(state.selectedNode);
  } else if (state.view === 'activity') {
    state.activityLoaded = false;
    loadActivityPage({ append: false });
  }
}

// Modal Builders & Actions

function openModal(modal, { pushParent = false, returnFocusSelector = '' } = {}) {
  if (!state.modal && document.activeElement instanceof HTMLElement) {
    modalReturnFocus = document.activeElement;
  }
  if (pushParent && state.modal) {
    state.modalStack.push({ modal: state.modal, returnFocusSelector });
  } else if (!pushParent) {
    state.modalStack = [];
  }
  state.modal = modal;
  syncNodeJoinPoll();
  paintModal();
}

function closeModal({ closeAll = false } = {}) {
  const closingNodeJoin = state.modal?.type === 'node_join';
  if (!closeAll && state.modalStack.length > 0) {
    const prev = state.modalStack.pop();
    state.modal = prev.modal;
    syncNodeJoinPoll();
    paintModal({ focusSelector: prev.returnFocusSelector || '' });
    return;
  }
  state.modalStack = [];
  state.modal = null;
  syncNodeJoinPoll();
  paintModal();
  if (modalReturnFocus && modalReturnFocus.isConnected) {
    modalReturnFocus.focus({ preventScroll: true });
  }
  modalReturnFocus = null;
  if (closingNodeJoin && state.identity) {
    loadCoreData({ preserveInputs: true });
  }
}

function parseNumField(field) {
  if (!field) return null;
  const raw = String(field.value ?? '').trim();
  if (raw === '') return NaN;
  return Number(raw);
}

function openAgentModal() {
  openModal({
    type: 'agent',
    draft: {
      name: '',
      expiry: '30',
      access: 'full',
      serverMode: 'all',
      allowedNodes: [],
      sharedApps: [],
      maxApps: 5,
      maxMemoryMb: 512,
      maxTotalMemoryMb: 1536,
      maxCpus: 1.0,
      advancedOpen: false,
    },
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
  if (d.serverMode === 'selected') {
    d.allowedNodes = [...f.querySelectorAll('input[name="allowed_nodes"]:checked')].map((x) => x.value);
  }
  const appChks = f.querySelectorAll('input[name="shared_apps"]');
  if (appChks.length) {
    d.sharedApps = [...f.querySelectorAll('input[name="shared_apps"]:checked')].map((x) => x.value);
  }
}

function openNodeModal(node = null) {
  if (node) {
    openModal({ type: 'node', node });
    return;
  }
  openModal({
    type: 'node',
    node: null,
    draft: {
      name: '',
      region: t('defaultRegion'),
      colocated: false,
      requireGvisor: false,
      remotePull: true,
      pullScope: 'trusted',
      customImages: DEFAULT_TRUSTED_LIST.join(', '),
      maxImageSizeMb: 2048,
      advancedOpen: false,
    },
  });
}

function syncNodeDraftFromForm() {
  if (state.modal?.type !== 'node' || state.modal.node || !state.modal.draft) return;
  const f = el('node-form');
  if (!f) return;
  const d = state.modal.draft;
  if (f.elements.name) d.name = f.elements.name.value;
  if (f.elements.region) d.region = f.elements.region.value;
  if (f.elements.colocated) d.colocated = f.elements.colocated.checked;
  if (f.elements.require_gvisor) d.requireGvisor = f.elements.require_gvisor.checked;
  if (f.elements.remote_pull) d.remotePull = f.elements.remote_pull.checked;
  if (f.elements.custom_images) d.customImages = f.elements.custom_images.value;
  if (f.elements.max_image_size_mb) d.maxImageSizeMb = parseNumField(f.elements.max_image_size_mb);
  const advEl = el('node-advanced-details');
  if (advEl) d.advancedOpen = advEl.open;
}

function refreshNodeAdvSummaryDom() {
  if (state.modal?.type !== 'node' || state.modal.node) return;
  syncNodeDraftFromForm();
  const sum = el('node-adv-summary');
  if (sum) sum.textContent = renderNodeAdvancedSummary(state.modal.draft);
}

function isValidCustomImageRule(rule) {
  if (!rule || rule.length > 253) return false;
  if (rule === '*') return true;
  if (rule.includes('..') || rule.includes('*')) return false;
  if (rule.startsWith('[')) {
    const slash = rule.indexOf('/');
    const regRaw = slash === -1 ? rule : rule.slice(0, slash);
    const repoRest = slash === -1 ? '' : rule.slice(slash + 1);
    const m = regRaw.match(/^\[([0-9A-Fa-f:.]+)\](?::([0-9]+))?$/);
    if (!m) return false;
    try {
      const u = new URL(`http://[${m[1].replace(/\.+$/, '')}]/`);
      if (!u.hostname.startsWith('[') || !u.hostname.endsWith(']')) return false;
    } catch {
      return false;
    }
    if (m[2] !== undefined) {
      const port = Number(m[2]);
      if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
    }
    return slash === -1 || (Boolean(repoRest) && /^[A-Za-z0-9._/-]+$/.test(repoRest));
  }
  return /^[A-Za-z0-9._/:-]+$/.test(rule);
}

function parseCustomImageRules(raw) {
  const parts = String(raw || '').split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
  const out = [];
  for (const r of parts) {
    if (!isValidCustomImageRule(r)) return null;
    if (!out.some((x) => x.toLowerCase() === r.toLowerCase())) out.push(r);
  }
  return out;
}

function refreshAgentGuardrailSummaryDom() {
  if (state.modal?.type !== 'agent') return;
  syncAgentDraftFromForm();
  const sum = el('agent-guardrail-summary');
  if (sum) sum.innerHTML = renderAgentGuardrailSummary(state.modal.draft);
}

function isValidUsername(raw) {
  const s = String(raw || '').trim().toLowerCase();
  return /^[a-z0-9][a-z0-9._-]{1,31}$/.test(s) && !s.includes('..');
}

// Command Palette

function buildCmdkItems(query) {
  const q = query.trim().toLowerCase();
  const items = [
    { group: t('cmdkView'), icon: ICONS.overview, label: t('navOverview'), run: () => navigate('#/overview') },
    { group: t('cmdkView'), icon: ICONS.apps, label: t('navApps'), run: () => navigate('#/apps') },
    { group: t('cmdkView'), icon: ICONS.server, label: t('navServers'), run: () => navigate('#/servers') },
    { group: t('cmdkView'), icon: ICONS.bot, label: t('navAgents'), run: () => navigate('#/agents') },
    { group: t('cmdkView'), icon: ICONS.globe, label: t('navNetwork'), run: () => navigate('#/network') },
    { group: t('cmdkView'), icon: ICONS.activity, label: t('navActivity'), run: () => navigate('#/activity') },
    { group: t('cmdkAction'), icon: ICONS.plus, label: t('addServer'), run: () => { navigate('#/servers'); openNodeModal(null); } },
    { group: t('cmdkAction'), icon: ICONS.key, label: t('addAgent'), run: () => { navigate('#/agents'); openAgentModal(); } },
    ...(hasConfiguredHubUrl()
      ? [{ group: t('cmdkAction'), icon: ICONS.copy, label: t('cmdCopyHub'), hint: effectiveHubOrigin(), run: () => copyText(effectiveHubOrigin()) }]
      : [{ group: t('cmdkAction'), icon: ICONS.globe, label: t('gotoNetworkBtn'), run: () => navigate('#/network') }]),
    ...state.apps.map((a) => ({
      group: t('cmdkApps'),
      icon: ICONS.apps,
      label: a.name,
      hint: a.node_name,
      keywords: [a.public_url, a.routes?.[0]?.domain, a.deployed_by].filter(Boolean).join(' '),
      run: () => navigate(`#/apps/${encodeURIComponent(a.name)}`),
    })),
    ...state.nodes.map((n) => ({
      group: t('cmdkServers'),
      icon: ICONS.server,
      label: n.name,
      hint: [n.region, nodeDisplayState(n) === 'online' ? t('online') : nodeDisplayState(n) === 'pending' ? t('nodePending') : t('offline')].filter(Boolean).join(' · '),
      keywords: [n.region, n.os, n.arch, n.configured_runtime, n.docker_version].filter(Boolean).join(' '),
      run: () => navigate(`#/servers/${encodeURIComponent(n.id)}`),
    })),
    ...state.agents.filter((ag) => !ag.revoked).map((ag) => ({
      group: t('navAgents'),
      icon: ICONS.key,
      label: ag.name,
      hint: ag.prefix ? `${ag.prefix}…` : '',
      keywords: [
        ...(ag.allowed_nodes || []).filter((n) => !isNoneNodeSentinel(n)),
        ...(ag.shared_apps || []),
        ag.access,
      ].filter(Boolean).join(' '),
      run: () => navigate('#/agents'),
    })),
    { group: t('cmdkUi'), icon: state.theme === 'dark' ? ICONS.sun : ICONS.moon, label: t('themeToggle'), run: toggleTheme },
    { group: t('cmdkUi'), icon: ICONS.globe, label: t('langToggle'), run: toggleLang },
    { group: t('cmdkUi'), icon: ICONS.lock, label: t('changePassword'), run: () => openModal({ type: 'change_password' }) },
    { group: t('cmdkUi'), icon: ICONS.shield, label: t('signOutAll'), run: promptLogoutAll },
    { group: t('cmdkUi'), icon: ICONS.logout, label: t('cmdLock'), run: doLogout },
  ];
  return q ? items.filter((it) => `${it.label} ${it.hint || ''} ${it.keywords || ''}`.toLowerCase().includes(q)) : items;
}

function openCmdk() {
  if (state.modal) return;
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

// Network Live Preview Helper

function currentNetworkDraft(f = el('network-form')) {
  if (!f) return state.settings;
  return {
    domain_pattern: f.elements.domain_pattern?.value || '',
    hub_public_url: f.elements.hub_public_url?.value || '',
  };
}

function isNetworkDraftDirty(draft) {
  const s = state.settings || {};
  const savedHubUrl = String(s.hub_public_url || '').trim();
  const draftHubUrl = String(draft.hub_public_url || '').trim();
  const savedTemplate = formatAppUrlTemplate(s);
  const draftTemplate = String(draft.domain_pattern || '').trim();
  const savedParsed = savedTemplate ? parseAppUrlTemplate(savedTemplate) : null;
  const draftParsed = draftTemplate ? parseAppUrlTemplate(draftTemplate) : null;
  const domainChanged = savedParsed && draftParsed
    ? savedParsed.canonicalUrl !== draftParsed.canonicalUrl
    : draftTemplate !== savedTemplate;
  return domainChanged || draftHubUrl !== savedHubUrl;
}

function updateNetworkPreview() {
  const f = el('network-form');
  if (!f) return;
  const draft = currentNetworkDraft(f);
  const pill = el('net-unsaved-pill');
  if (pill) pill.hidden = !isNetworkDraftDirty(draft);
  const presetsWrap = el('net-domain-presets');
  if (presetsWrap) presetsWrap.innerHTML = renderDomainPresetsHtml(draft.domain_pattern);
  const wrap = el('network-preview-wrap');
  if (wrap) wrap.innerHTML = renderNetworkPreviewBox(draft);
  const proxyWrap = el('edge-proxy-wrap');
  if (proxyWrap) proxyWrap.innerHTML = renderEdgeProxyCardHtml(draft);
}

// Auth Actions & Bootstrap

function resetClientSessionState() {
  sessionGeneration++;
  cancelSessionRequests();
  state.refreshing = false;
  state.routeToken++;
  state.volumeReqToken++;
  state.activityReqToken++;
  state.activityLoading = false;
  state.settings = {};
  clearTimeout(refreshTimer);
  refreshTimer = null;
  refreshPendingSilent = true;
  clearTimeout(deferredStructTimer);
  deferredStructTimer = null;
  renderedStructSig = '';
  clearInterval(nodeJoinPollTimer);
  nodeJoinPollTimer = null;
  lastAutoSyncedAuditId = null;
  clearTimeout(activitySearchTimer);
  activitySearchTimer = null;
  clearTimeout(liveDeployHideTimer);
  liveDeployHideTimer = null;
  disconnectEvents();
  closeLogStream();
  state.identity = null;
  state.apps = [];
  state.nodes = [];
  state.agents = [];
  state.recentAudit = [];
  state.activityItems = [];
  state.activityTotal = 0;
  state.activityHasMore = false;
  state.activityNextBeforeId = null;
  state.activityLoaded = false;
  state.selectedApp = null;
  state.selectedNode = null;
  state.releases = [];
  state.envEntries = [];
  state.logLines = [];
  state.pendingRefresh = null;
  state.serverVolumes = { nodeId: null, items: [], loading: false, error: '' };
  state.dataLoaded = false;
  state.modal = null;
  state.modalStack = [];
  state.cmdkOpen = false;
  state.liveDeploy = null;
  syncBodyModalLock();
}

async function enterAuthenticatedConsole() {
  state.dataLoaded = false;
  renderAll();
  connectEvents();
  await loadCoreData({ silent: true });
  syncRoute();
}

async function doLogout() {
  try {
    await api('/api/v1/auth/logout', { method: 'POST' });
  } catch (err) {
    toast(err, 'err');
    return;
  }
  resetClientSessionState();
  renderAll();
}

function promptLogoutAll() {
  setMobileNav(false);
  openModal({
    type: 'confirm',
    title: t('signOutAllTitle'),
    desc: t('signOutAllDesc'),
    confirmText: t('signOutAll'),
    danger: true,
    onConfirm: async () => {
      await api('/api/v1/auth/logout-all', { method: 'POST' });
      resetClientSessionState();
      toast(t('signedOutAll'));
      renderAll();
    },
  });
}

async function bootstrap() {
  applyTheme();
  document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
  setUnauthorizedHandler(() => {
    resetClientSessionState();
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

// Global Event Delegation

let cmdkBackdropMouseDown = false;

function closeCustomSelects(except = null) {
  document.querySelectorAll('[data-select].is-open').forEach((sel) => {
    if (sel === except) return;
    sel.classList.remove('is-open');
    const trig = sel.querySelector('[data-select-trigger]');
    const menu = sel.querySelector('.select-menu');
    if (trig) trig.setAttribute('aria-expanded', 'false');
    if (menu) menu.hidden = true;
  });
}

function toggleCustomSelect(sel, forceOpen = null) {
  const isOpen = sel.classList.contains('is-open');
  const next = forceOpen === null ? !isOpen : Boolean(forceOpen);
  closeCustomSelects(next ? sel : null);
  sel.classList.toggle('is-open', next);
  const trig = sel.querySelector('[data-select-trigger]');
  const menu = sel.querySelector('.select-menu');
  if (trig) trig.setAttribute('aria-expanded', next ? 'true' : 'false');
  if (menu) menu.hidden = !next;
  if (next) {
    const active = sel.querySelector('.select-opt.is-selected') || sel.querySelector('.select-opt');
    active?.focus({ preventScroll: true });
  }
}

document.addEventListener('mousedown', (e) => {
  cmdkBackdropMouseDown = e.target instanceof Element && e.target.hasAttribute('data-cmdk-backdrop');
});

document.addEventListener('mousemove', (e) => {
  if (!state.cmdkOpen) return;
  const item = e.target instanceof Element ? e.target.closest('[data-cmdk-idx]') : null;
  if (!item) return;
  const idx = Number(item.dataset.cmdkIdx);
  if (!Number.isInteger(idx) || idx === state.cmdkIdx || idx < 0 || idx >= state.cmdkItems.length) return;
  state.cmdkIdx = idx;
  updateCmdkActiveDom({ scroll: false });
});

document.addEventListener('scroll', (e) => {
  const box = e.target;
  if (!(box instanceof HTMLElement) || box.id !== 'live-log-box') return;
  state.logFollow = box.scrollHeight - box.scrollTop - box.clientHeight <= 24;
}, { capture: true, passive: true });

document.addEventListener('click', async (e) => {
  const target = e.target;
  if (!(target instanceof Element) || !target.closest('[data-select]')) {
    closeCustomSelects();
  }

  // Skip-to-main link (avoid mutating hash router)
  if (target.closest('.skip-link')) {
    e.preventDefault();
    el('main-pane')?.focus();
    return;
  }
  // Toast actions
  if (target.closest('[data-toast-reload]')) {
    window.location.reload();
    return;
  }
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
      pwBtn.setAttribute('aria-pressed', showing ? 'true' : 'false');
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
  // Theme, Lang & Account
  if (target.closest('[data-theme-toggle]')) { toggleTheme(); return; }
  if (target.closest('[data-lang-toggle]')) { toggleLang(); return; }
  if (target.closest('[data-change-password]')) { setMobileNav(false); openModal({ type: 'change_password' }); return; }
  if (target.closest('[data-logout-all]')) { promptLogoutAll(); return; }
  if (target.closest('[data-logout]')) { doLogout(); return; }
  if (target.closest('[data-boot-retry]')) { bootstrap(); return; }
  if (target.closest('[data-retry-load]')) { loadCoreData(); return; }

  // Mobile drawer
  if (target.closest('#btn-mobile-nav')) {
    setMobileNav(!state.mobileNavOpen, { restoreFocus: state.mobileNavOpen });
    return;
  }
  if (target.closest('#btn-close-drawer') || target.id === 'mobile-backdrop') {
    setMobileNav(false, { restoreFocus: true });
    return;
  }

  // Command palette
  if (target.closest('[data-open-cmdk]')) { openCmdk(); return; }
  if (target.hasAttribute('data-cmdk-backdrop')) {
    const startedOnBackdrop = cmdkBackdropMouseDown;
    cmdkBackdropMouseDown = false;
    if (startedOnBackdrop) closeCmdk();
    return;
  }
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

  // Custom select dropdowns
  const selTrig = target.closest('[data-select-trigger]');
  if (selTrig) {
    const sel = selTrig.closest('[data-select]');
    if (sel) toggleCustomSelect(sel);
    return;
  }
  const selOpt = target.closest('[data-select-opt]');
  if (selOpt) {
    const sel = selOpt.closest('[data-select]');
    if (sel) {
      const val = selOpt.dataset.selectOpt;
      const inp = sel.querySelector('input[type="hidden"]');
      const lbl = sel.querySelector('[data-select-label]');
      const trig = sel.querySelector('[data-select-trigger]');
      sel.querySelectorAll('[data-select-opt]').forEach((o) => {
        const active = o === selOpt;
        o.classList.toggle('is-selected', active);
        o.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      if (lbl) lbl.textContent = selOpt.textContent.trim();
      closeCustomSelects();
      trig?.focus({ preventScroll: true });
      if (inp && inp.value !== val) {
        inp.value = val;
        inp.dispatchEvent(new Event('change', { bubbles: true }));
      }
    }
    return;
  }

  // Modal close (explicit close / cancel buttons only; clicking outside does not dismiss)
  if (target.closest('[data-modal-close]')) {
    closeModal();
    return;
  }

  // Navigation buttons
  const navBtn = target.closest('[data-nav]');
  if (navBtn) {
    if (navBtn.dataset.nav === 'apps' && navBtn.dataset.navFilter) {
      state.appFilterStatus = navBtn.dataset.navFilter;
    }
    navigate(`#/${navBtn.dataset.nav}`);
    return;
  }

  // Open App / Server from cards/rows (ignore inner buttons/links/card-foot)
  const openApp = target.closest('[data-open-app]');
  if (openApp && !target.closest('button, a, .card-foot')) {
    navigate(`#/apps/${encodeURIComponent(openApp.dataset.openApp)}`);
    return;
  }
  const openNode = target.closest('[data-open-node]');
  if (openNode && !target.closest('button, a, .card-foot')) {
    navigate(`#/servers/${encodeURIComponent(openNode.dataset.openNode)}`);
    return;
  }
  const openNodeModalBtn = target.closest('[data-open-node-modal]');
  if (openNodeModalBtn) {
    const id = openNodeModalBtn.dataset.openNodeModal;
    closeModal({ closeAll: true });
    navigate(`#/servers/${encodeURIComponent(id)}`);
    return;
  }
  if (target.closest('[data-goto-network]')) {
    closeModal({ closeAll: true });
    navigate('#/network');
    return;
  }

  // App Filters
  const stFilter = target.closest('[data-app-filter-status]');
  if (stFilter) {
    state.appFilterStatus = stFilter.dataset.appFilterStatus;
    renderMain();
    document.querySelector(`[data-app-filter-status="${CSS.escape(state.appFilterStatus)}"]`)?.focus({ preventScroll: true });
    return;
  }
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

  // App Operations (start/stop/restart/rollback/delete — workbench & list cards)
  const appOp = target.closest('[data-app-op]');
  if (appOp && !appOp.disabled) {
    const app = appOp.dataset.appName
      ? state.apps.find((a) => a.name === appOp.dataset.appName)
      : state.selectedApp;
    if (!app) return;
    const op = appOp.dataset.appOp;
    const isDetailView = state.selectedApp?.name === app.name;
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
          toast(t('appDeletedToast', { name: app.name }));
          await loadCoreData();
          if (isDetailView) navigate('#/apps');
        },
      });
    } else if (op === 'rollback') {
      const targetRel = app.previous_release || '';
      openModal({
        type: 'confirm',
        title: t('confirmRollbackTitle'),
        desc: t('confirmRollbackDesc', { id: targetRel }),
        onConfirm: async () => {
          await api(`/api/v1/apps/${encodeURIComponent(app.name)}/rollback`, { method: 'POST', body: {} });
          closeModal();
          toast(t('appRolledBackToast', { id: targetRel }));
          await loadCoreData();
          if (state.selectedApp?.name === app.name) loadAppDetails(app.name);
        },
      });
    } else {
      appOp.disabled = true;
      try {
        await api(`/api/v1/apps/${encodeURIComponent(app.name)}/${op}`, { method: 'POST' });
        toast(op === 'start'
          ? t('appStartedToast', { name: app.name })
          : op === 'stop'
            ? t('appStoppedToast', { name: app.name })
            : t('appRestartedToast', { name: app.name }));
        await loadCoreData();
        if (state.selectedApp?.name === app.name) loadAppDetails(app.name);
      } catch (err) {
        toast(err, 'err');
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
    if (act === 'clear') {
      state.logLines = [];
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
  if (envModeBtn) {
    state.envMode = envModeBtn.dataset.envMode;
    renderMain();
    document.querySelector(`[data-env-mode="${CSS.escape(state.envMode)}"]`)?.focus({ preventScroll: true });
    return;
  }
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
        const hostNode = current ? state.nodes.find((n) => n.id === current.node_id) : null;
        const hostOffline = Boolean(hostNode && !hostNode.online);
        const restart = Boolean(state.envRestart && current && current.status === 'running' && !hostOffline);
        await api(`/api/v1/apps/${encodeURIComponent(appName)}/env`, { method: 'DELETE', body: { keys: [key], restart } });
        closeModal();
        toast(restart ? t('envDeletedRestarted') : t('envDeleted'));
        if (restart) loadCoreData({ silent: true });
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
        toast(t('appRolledBackToast', { id: rid }));
        await loadCoreData();
        loadAppDetails(appName);
      },
    });
    return;
  }

  // Server actions (including Drain Mode & Orphan Volume Pruning)
  if (target.closest('[data-add-node]')) { openNodeModal(null); return; }
  const nodePullScopeBtn = target.closest('[data-node-pull-scope]');
  if (nodePullScopeBtn && state.modal?.type === 'node' && !state.modal.node && state.modal.draft) {
    syncNodeDraftFromForm();
    state.modal.draft.pullScope = nodePullScopeBtn.dataset.nodePullScope === 'custom' ? 'custom' : 'trusted';
    paintModal({ focusSelector: `[data-node-pull-scope="${CSS.escape(state.modal.draft.pullScope)}"]` });
    return;
  }
  const editNode = target.closest('[data-edit-node]');
  if (editNode) {
    const n = state.nodes.find((x) => x.id === editNode.dataset.editNode);
    if (n) openNodeModal(n);
    return;
  }
  const toggleDrain = target.closest('[data-toggle-node-drain]');
  if (toggleDrain) {
    const n = state.nodes.find((x) => x.id === toggleDrain.dataset.toggleNodeDrain);
    if (!n) return;
    const nextAccepting = n.accepting_deploys === false;
    toggleDrain.disabled = true;
    try {
      await api(`/api/v1/nodes/${encodeURIComponent(n.id)}/drain`, {
        method: 'PUT',
        body: { accepting_deploys: nextAccepting },
      });
      toast(nextAccepting ? t('drainResumedToast') : t('drainPausedToast'));
      await loadCoreData();
    } catch (err) {
      toast(err, 'err');
      toggleDrain.disabled = false;
    }
    return;
  }
  const refreshVols = target.closest('[data-refresh-volumes]');
  if (refreshVols) {
    const n = state.nodes.find((x) => x.id === refreshVols.dataset.refreshVolumes);
    if (n) loadServerVolumes(n);
    return;
  }
  const pruneVol = target.closest('[data-prune-volume]');
  if (pruneVol) {
    const volName = pruneVol.dataset.pruneVolume;
    const nodeId = pruneVol.dataset.nodeId;
    const n = state.nodes.find((x) => x.id === nodeId);
    if (!n) return;
    openModal({
      type: 'confirm',
      title: t('confirmPruneVolTitle'),
      desc: t('confirmPruneVolDesc', { name: volName }),
      confirmText: t('delete'),
      danger: true,
      onConfirm: async () => {
        const res = await api(`/api/v1/nodes/${encodeURIComponent(n.id)}/volumes`, {
          method: 'DELETE',
          body: { volume_names: [volName], all: false },
        });
        closeModal();
        const failed = res?.failed || [];
        if (failed.length > 0) {
          toast(failed.map((f) => (typeof f === 'string' ? f : `${f.name}: ${f.message}`)).join('; '), 'err');
        } else {
          toast(t('volumesPrunedToast', { n: (res?.removed || []).length }));
        }
        loadServerVolumes(n);
      },
    });
    return;
  }
  const pruneAllVols = target.closest('[data-prune-all-volumes]');
  if (pruneAllVols) {
    const n = state.nodes.find((x) => x.id === pruneAllVols.dataset.pruneAllVolumes);
    if (!n) return;
    const cnt = state.serverVolumes.nodeId === n.id ? state.serverVolumes.items.length : 0;
    openModal({
      type: 'confirm',
      title: t('confirmPruneAllVolsTitle'),
      desc: t('confirmPruneAllVolsDesc', { n: cnt, server: n.name }),
      confirmText: t('volumesPruneAll'),
      danger: true,
      onConfirm: async () => {
        const res = await api(`/api/v1/nodes/${encodeURIComponent(n.id)}/volumes`, {
          method: 'DELETE',
          body: { volume_names: [], all: true },
        });
        closeModal();
        const failed = res?.failed || [];
        if (failed.length > 0) {
          toast(t('volumesPrunedPartialToast', { ok: (res?.removed || []).length, fail: failed.length }), 'err');
        } else {
          toast(t('volumesPrunedToast', { n: (res?.removed || []).length }));
        }
        loadServerVolumes(n);
      },
    });
    return;
  }
  const promptRotateNodeToken = (n) => {
    if (n.enrolled) return;
    const fromJoinModal = state.modal?.type === 'node_join';
    openModal({
      type: 'confirm',
      title: t('joinRotateTitle'),
      desc: t('joinRotateDesc', { name: n.name }),
      confirmText: t('rotateKey'),
      danger: true,
      onConfirm: async () => {
        try {
          const res = await api(`/api/v1/nodes/${encodeURIComponent(n.id)}/token`, { method: 'POST' });
          await loadCoreData();
          toast(t('keyRotatedToast'));
          openModal({ type: 'node_join', nodeId: n.id, nodeName: n.name, joinToken: res.join_token });
        } catch (err) {
          if (err?.status === 409) {
            await loadCoreData();
            closeModal();
            toast(t('joinTokenAlreadyUsedToast'), 'info');
            return;
          }
          throw err;
        }
      },
    }, {
      pushParent: fromJoinModal,
      returnFocusSelector: `[data-rotate-node-token="${CSS.escape(n.id)}"]`,
    });
  };
  const viewNodeTok = target.closest('[data-view-node-token]');
  if (viewNodeTok) {
    const n = state.nodes.find((x) => x.id === viewNodeTok.dataset.viewNodeToken);
    if (!n || n.enrolled) return;
    viewNodeTok.disabled = true;
    try {
      const res = await api(`/api/v1/nodes/${encodeURIComponent(n.id)}/token`);
      if (!res?.join_token) throw new Error(t('loadErrorDesc'));
      openModal({ type: 'node_join', nodeId: n.id, nodeName: n.name, joinToken: res.join_token });
    } catch (err) {
      if (err?.status === 401 || !state.identity) return;
      if (err?.status === 409) {
        toast(t('joinTokenAlreadyUsedToast'), 'info');
        loadCoreData();
      } else {
        toast(err, 'err');
        if (err?.status === 404) loadCoreData({ silent: true });
      }
    } finally {
      viewNodeTok.disabled = false;
    }
    return;
  }
  const rotNode = target.closest('[data-rotate-node-token]');
  if (rotNode) {
    const n = state.nodes.find((x) => x.id === rotNode.dataset.rotateNodeToken);
    if (!n || n.enrolled) return;
    promptRotateNodeToken(n);
    return;
  }
  const delNode = target.closest('[data-del-node]');
  if (delNode && !delNode.disabled) {
    const n = state.nodes.find((x) => x.id === delNode.dataset.delNode);
    if (!n) return;
    const isDetailView = state.selectedNode?.id === n.id;
    openModal({
      type: 'confirm',
      title: t('confirmDelNodeTitle'),
      desc: t('confirmDelNodeDesc', { name: n.name }),
      confirmText: t('delete'),
      danger: true,
      onConfirm: async () => {
        await api(`/api/v1/nodes/${encodeURIComponent(n.id)}`, { method: 'DELETE' });
        closeModal();
        toast(t('nodeRemovedToast', { name: n.name }));
        await loadCoreData();
        if (isDetailView) navigate('#/servers');
      },
    });
    return;
  }

  // Harness Key actions & modal controls
  if (target.closest('[data-add-agent]')) { openAgentModal(); return; }
  const agAccess = target.closest('[data-agent-access]');
  if (agAccess && state.modal?.type === 'agent') {
    syncAgentDraftFromForm();
    const d = state.modal.draft;
    const next = agAccess.dataset.agentAccess === 'read' ? 'read' : 'full';
    const wasRead = d.access === 'read';
    d.access = next;
    if (wasRead && next === 'full') {
      if (!Number.isFinite(d.maxApps) || d.maxApps === 0) d.maxApps = 5;
      if (!Number.isFinite(d.maxMemoryMb) || d.maxMemoryMb < 256) d.maxMemoryMb = 512;
      if (!Number.isFinite(d.maxTotalMemoryMb) || d.maxTotalMemoryMb < d.maxMemoryMb) d.maxTotalMemoryMb = Math.max(1536, d.maxMemoryMb);
      if (!Number.isFinite(d.maxCpus) || d.maxCpus < 0.5) d.maxCpus = 1.0;
    }
    paintModal({ focusSelector: `[data-agent-access="${CSS.escape(d.access)}"]` });
    return;
  }
  const agSrvMode = target.closest('[data-agent-srv-mode]');
  if (agSrvMode && state.modal?.type === 'agent') {
    syncAgentDraftFromForm();
    state.modal.draft.serverMode = agSrvMode.dataset.agentSrvMode;
    paintModal({ focusSelector: `[data-agent-srv-mode="${CSS.escape(state.modal.draft.serverMode)}"]` });
    return;
  }
  const agAppsToggle = target.closest('[data-agent-apps-toggle]');
  if (agAppsToggle && state.modal?.type === 'agent') {
    syncAgentDraftFromForm();
    const d = state.modal.draft;
    const selectedSet = new Set(d.allowedNodes || []);
    const eligibleNames = (d.serverMode === 'selected'
      ? state.apps.filter((a) => selectedSet.has(a.node_name))
      : state.apps).map((a) => a.name);
    d.sharedApps = agAppsToggle.dataset.agentAppsToggle === 'all' ? eligibleNames : [];
    paintModal({ focusSelector: '[data-agent-apps-toggle]' });
    return;
  }
  const viewKey = target.closest('[data-view-agent-key]');
  if (viewKey) {
    const ag = state.agents.find((x) => x.id === viewKey.dataset.viewAgentKey);
    if (!ag) return;
    viewKey.disabled = true;
    try {
      const res = await api(`/api/v1/agents/${encodeURIComponent(ag.id)}/token`);
      if (!res?.token) throw new Error(t('loadErrorDesc'));
      openModal({ type: 'agent_connect', agentId: ag.id, agentName: ag.name, token: res.token });
    } catch (err) {
      if (err?.status === 401 || !state.identity) return;
      toast(err, 'err');
      if (err?.status === 404 || err?.status === 409) loadCoreData({ silent: true });
    } finally {
      viewKey.disabled = false;
    }
    return;
  }
  const skillOsBtn = target.closest('[data-skill-os]');
  if (skillOsBtn) {
    state.skillOs = skillOsBtn.dataset.skillOs === 'win' ? 'win' : 'unix';
    paintModal({ focusSelector: `[data-skill-os="${CSS.escape(state.skillOs)}"]` });
    return;
  }
  const rotAgent = target.closest('[data-rotate-agent]');
  if (rotAgent) {
    const id = rotAgent.dataset.rotateAgent;
    const ag = state.agents.find((x) => x.id === id);
    const fromConnectModal = state.modal?.type === 'agent_connect';
    const harness = fromConnectModal ? state.modal.harness : undefined;
    openModal({
      type: 'confirm',
      title: t('rotateConfirmTitle'),
      desc: t('rotateConfirmDesc', { name: ag?.name || '' }),
      confirmText: t('rotateKey'),
      danger: true,
      onConfirm: async () => {
        const res = await api(`/api/v1/agents/${encodeURIComponent(id)}/rotate`, { method: 'POST' });
        await loadCoreData();
        toast(t('keyRotatedToast'));
        openModal({ type: 'agent_connect', agentId: id, agentName: ag?.name || '', token: res.token, harness });
      },
    }, {
      pushParent: fromConnectModal,
      returnFocusSelector: `[data-rotate-agent="${CSS.escape(id)}"]`,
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
      title: t('deleteAgentTitle'),
      desc: t('deleteAgentDesc', { name: ag.name }),
      confirmText: t('delete'),
      danger: true,
      onConfirm: async () => {
        await api(`/api/v1/agents/${encodeURIComponent(ag.id)}`, { method: 'DELETE' });
        closeModal();
        toast(t('agentDeletedToast', { name: ag.name }));
        loadCoreData();
      },
    });
    return;
  }

  // First-run setup: fill the console URL with the current browser origin.
  const setupUseOrigin = target.closest('[data-setup-use-origin]');
  if (setupUseOrigin) {
    const inp = el('setup-hub-url');
    if (inp) {
      inp.value = window.location.origin;
      clearFieldError('auth-error');
      updateSetupHubLoopbackHint();
      inp.focus();
    }
    return;
  }

  // Network controls
  const fillOrigin = target.closest('[data-fill-current-origin]');
  if (fillOrigin) {
    const inp = el('net-hub-public-url');
    if (inp) {
      inp.value = fillOrigin.dataset.fillCurrentOrigin || '';
      clearFieldError('net-hub-err');
      clearFieldError('net-err');
      updateNetworkPreview();
      inp.focus();
    }
    return;
  }
  const domainPreset = target.closest('[data-domain-preset]');
  if (domainPreset) {
    const inp = el('net-domain-pattern');
    if (inp) {
      inp.value = domainPreset.dataset.domainPreset;
      clearFieldError('net-hub-err');
      clearFieldError('net-err');
      updateNetworkPreview();
      inp.focus();
    }
    return;
  }
  const proxyTab = target.closest('[data-proxy-tab]');
  if (proxyTab) {
    state.proxyTab = proxyTab.dataset.proxyTab;
    const proxyWrap = el('edge-proxy-wrap');
    if (proxyWrap) {
      proxyWrap.innerHTML = renderEdgeProxyCardHtml(currentNetworkDraft());
      proxyWrap.querySelector(`[data-proxy-tab="${CSS.escape(state.proxyTab)}"]`)?.focus({ preventScroll: true });
    } else {
      renderMain({ preserveInputs: true });
    }
    return;
  }

  // Activity server-side filters & pagination
  const actFilter = target.closest('[data-activity-filter]');
  if (actFilter) {
    state.activityFilter = actFilter.dataset.activityFilter;
    document.querySelectorAll('[data-activity-filter]').forEach((b) => {
      const active = b.dataset.activityFilter === state.activityFilter;
      b.classList.toggle('active', active);
      b.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    loadActivityPage({ append: false });
    return;
  }
  if (target.closest('[data-clear-activity]')) {
    state.activityFilter = 'all';
    state.activityQuery = '';
    const inp = el('activity-search');
    if (inp) inp.value = '';
    document.querySelectorAll('[data-activity-filter]').forEach((b) => {
      const active = b.dataset.activityFilter === 'all';
      b.classList.toggle('active', active);
      b.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
    loadActivityPage({ append: false });
    return;
  }
  if (target.closest('[data-load-more]')) {
    loadActivityPage({ append: true });
    return;
  }

  // Confirm modal OK
  const confirmOk = target.closest('[data-confirm-ok]');
  if (confirmOk && state.modal?.type === 'confirm' && state.modal.onConfirm) {
    confirmOk.disabled = true;
    try {
      await state.modal.onConfirm();
    } catch (err) {
      toast(err, 'err');
      confirmOk.disabled = false;
    }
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
  } else if (tEl.id === 'local-harness' && state.modal?.type === 'agent_connect') {
    state.modal.harness = tEl.value;
    el('connect-steps').innerHTML = renderConnectSteps(state.modal, tEl.value);
  } else if (tEl.id === 'app-search-input') {
    state.appQuery = tEl.value;
    const grid = el('apps-grid-wrap');
    if (grid) grid.innerHTML = renderAppsGridHtml();
  } else if (tEl.id === 'log-filter-input') {
    state.logFilter = tEl.value;
    refreshLogBoxDom();
  } else if (tEl.id === 'activity-search') {
    state.activityQuery = tEl.value;
    clearTimeout(activitySearchTimer);
    activitySearchTimer = setTimeout(() => {
      loadActivityPage({ append: false });
    }, 220);
  } else if (tEl.id === 'setup-hub-url') {
    clearFieldError('auth-error');
    updateSetupHubLoopbackHint();
  } else if (tEl.closest('#network-form')) {
    clearFieldError('net-hub-err');
    clearFieldError('net-err');
    updateNetworkPreview();
  } else if (tEl.closest('#env-form')) {
    clearFieldError('env-err');
  } else if (tEl.closest('#agent-form')) {
    refreshAgentGuardrailSummaryDom();
  } else if (tEl.closest('#node-form')) {
    clearFieldError('node-err');
    refreshNodeAdvSummaryDom();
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
  } else if (tEl.id === 'node-remote-pull-chk' && state.modal?.type === 'node' && !state.modal.node && state.modal.draft) {
    syncNodeDraftFromForm();
    state.modal.draft.remotePull = tEl.checked;
    paintModal({ focusSelector: '#node-remote-pull-chk' });
  } else if (tEl.closest('#agent-form')) {
    refreshAgentGuardrailSummaryDom();
    if (tEl.name === 'allowed_nodes' && state.modal?.type === 'agent') {
      paintModal({ focusSelector: `input[name="allowed_nodes"][value="${CSS.escape(tEl.value)}"]` });
    } else if (tEl.name === 'shared_apps' && state.modal?.type === 'agent') {
      paintModal({ focusSelector: `input[name="shared_apps"][value="${CSS.escape(tEl.value)}"]` });
    }
  } else if (tEl.closest('#node-form')) {
    refreshNodeAdvSummaryDom();
  }
});

function clearFieldError(id) {
  const errEl = el(id);
  if (errEl) {
    errEl.textContent = '';
    errEl.hidden = true;
  }
}

function showFieldError(id, msg) {
  const errEl = el(id);
  if (errEl) {
    errEl.textContent = msg;
    errEl.hidden = false;
  } else {
    toast(msg, 'err');
  }
}

// Form Submissions
document.addEventListener('submit', async (e) => {
  const form = e.target;
  if (!form || !form.id) return;
  e.preventDefault();

  if (form.id === 'setup-form') {
    clearFieldError('auth-error');
    const username = (form.elements.username?.value || 'admin').trim().toLowerCase();
    const pw = form.elements.password.value;
    const confirm = form.elements.confirm.value;
    const hubRaw = (form.elements.hub_public_url?.value || '').trim();
    if (!isValidUsername(username)) { showFieldError('auth-error', t('errUsernameInvalid')); return; }
    if ([...pw].length > 128) { showFieldError('auth-error', t('errPassLong')); return; }
    if ([...pw].length < 10) { showFieldError('auth-error', t('errPassShort')); return; }
    if (pw !== confirm) { showFieldError('auth-error', t('errPassMismatch')); return; }
    if (!hubRaw) { showFieldError('auth-error', t('errHubUrlRequired')); return; }
    const normalizedHubUrl = validateHubPublicUrlClient(hubRaw);
    if (normalizedHubUrl === null) { showFieldError('auth-error', t('errInvalidHubPublicUrl')); return; }
    const btn = form.querySelector('button[type="submit"]');
    btn.disabled = true; btn.textContent = t('setupBusy');
    try {
      state.identity = await api('/api/v1/setup', {
        method: 'POST',
        body: { username, password: pw, hub_public_url: normalizedHubUrl },
      });
      state.setupDraft = null;
      storageSet('berth_last_user', username);
      state.initialized = true;
      await enterAuthenticatedConsole();
    } catch (err) {
      showFieldError('auth-error', err.message);
      btn.disabled = false; btn.textContent = t('setupBtn');
    }
    return;
  }

  if (form.id === 'login-form') {
    clearFieldError('auth-error');
    const username = (form.elements.username?.value || 'admin').trim().toLowerCase();
    const pw = form.elements.password.value;
    if (!isValidUsername(username)) { showFieldError('auth-error', t('errUsernameInvalid')); return; }
    const btn = form.querySelector('button[type="submit"]');
    btn.disabled = true; btn.textContent = t('signInBusy');
    try {
      state.identity = await api('/api/v1/auth/login', { method: 'POST', body: { username, password: pw } });
      storageSet('berth_last_user', username);
      await enterAuthenticatedConsole();
    } catch (err) {
      showFieldError('auth-error', err.status === 429 ? t('errRateLimited') : err.status === 401 ? t('errBadPassword') : err.message);
      btn.disabled = false; btn.textContent = t('signIn');
    }
    return;
  }

  if (form.id === 'node-form' && state.modal?.type === 'node') {
    clearFieldError('node-err');
    const name = form.elements.name.value.trim();
    const region = form.elements.region.value.trim() || t('defaultRegion');
    let payload = { name, region };
    if (!state.modal.node) {
      syncNodeDraftFromForm();
      const d = state.modal.draft || { colocated: false, requireGvisor: false, remotePull: true, pullScope: 'trusted', maxImageSizeMb: 2048 };
      let allowed_images = [];
      if (d.remotePull !== false) {
        if (d.pullScope === 'custom') {
          const parsed = parseCustomImageRules(d.customImages);
          if (!parsed || parsed.length === 0) {
            showFieldError('node-err', t('errInvalidImageRules'));
            return;
          }
          allowed_images = parsed;
        } else {
          allowed_images = [...DEFAULT_TRUSTED_LIST];
        }
      }
      const maxSize = Number.isFinite(d.maxImageSizeMb) ? d.maxImageSizeMb : 2048;
      if (!Number.isInteger(maxSize) || maxSize < 0 || maxSize > 1048576) {
        showFieldError('node-err', t('errInvalidMaxImgSize'));
        return;
      }
      payload = {
        name,
        region,
        allowed_images,
        max_image_size_mb: maxSize,
        colocated: Boolean(d.colocated),
        require_gvisor: Boolean(d.requireGvisor),
      };
    }
    const btn = document.querySelector('button[form="node-form"]');
    if (btn) btn.disabled = true;
    try {
      if (state.modal.node) {
        await api(`/api/v1/nodes/${encodeURIComponent(state.modal.node.id)}`, { method: 'PUT', body: payload });
        closeModal();
        toast(t('saved'));
        loadCoreData();
      } else {
        const res = await api('/api/v1/nodes', { method: 'POST', body: payload });
        await loadCoreData();
        openModal({ type: 'node_join', nodeId: res.node.id, nodeName: res.node.name, joinToken: res.join_token });
      }
    } catch (err) {
      showFieldError('node-err', err.message);
      if (btn) btn.disabled = false;
    }
    return;
  }

  if (form.id === 'password-form' && state.modal?.type === 'change_password') {
    clearFieldError('pw-err');
    const current_password = form.elements.current_password.value;
    const new_password = form.elements.new_password.value;
    const confirm_password = form.elements.confirm_password.value;
    if ([...new_password].length > 128) { showFieldError('pw-err', t('errPassLong')); return; }
    if ([...new_password].length < 10) { showFieldError('pw-err', t('errPassShort')); return; }
    if (new_password !== confirm_password) { showFieldError('pw-err', t('errPassMismatch')); return; }
    const btn = document.querySelector('button[form="password-form"]');
    if (btn) btn.disabled = true;
    try {
      await api('/api/v1/auth/password', { method: 'POST', body: { current_password, new_password } });
      closeModal();
      toast(t('passwordChanged'));
      loadCoreData({ silent: true });
    } catch (err) {
      showFieldError('pw-err', err.status === 401 ? t('errBadCurrentPassword') : err.status === 429 ? t('errRateLimited') : err.message);
      if (btn) btn.disabled = false;
    }
    return;
  }

  if (form.id === 'agent-form' && state.modal?.type === 'agent') {
    clearFieldError('agent-err');
    syncAgentDraftFromForm();
    const d = state.modal.draft;

    const liveNodeNames = new Set(state.nodes.map((n) => n.name));
    if (!d.name.trim()) { showFieldError('agent-err', t('errNeedName')); return; }
    const resolvedNodes = d.serverMode === 'selected'
      ? d.allowedNodes.filter((name) => !isNoneNodeSentinel(name) && liveNodeNames.has(name))
      : [];
    if (d.serverMode === 'selected' && resolvedNodes.length === 0) {
      showFieldError('agent-err', t('errNeedServer'));
      return;
    }
    const isRead = d.access === 'read';
    if (!isRead) {
      if (
        !Number.isInteger(d.maxApps) || d.maxApps < 0 || d.maxApps > 500
        || !Number.isInteger(d.maxMemoryMb) || d.maxMemoryMb < 32 || d.maxMemoryMb > 65536
        || !Number.isInteger(d.maxTotalMemoryMb) || d.maxTotalMemoryMb < 32 || d.maxTotalMemoryMb > 131072
        || !Number.isFinite(d.maxCpus) || d.maxCpus < 0.1 || d.maxCpus > 64
      ) { showFieldError('agent-err', t('errInvalidCaps')); return; }
      if (d.maxTotalMemoryMb < d.maxMemoryMb) { showFieldError('agent-err', t('errMaxMemPool')); return; }
    }

    const access = isRead ? 'read' : 'full';
    const resolvedNodeSet = new Set(resolvedNodes);
    const selectableAppNames = new Set(
      (d.serverMode === 'selected'
        ? state.apps.filter((a) => resolvedNodeSet.has(a.node_name))
        : state.apps).map((a) => a.name),
    );
    const resolvedSharedApps = (d.sharedApps || []).filter((name) => selectableAppNames.has(name));
    if (!isRead && d.maxApps === 0 && resolvedSharedApps.length === 0) {
      showFieldError('agent-err', t('errZeroMaxAppsNoShared'));
      return;
    }
    const guardrails = isRead
      ? {
        max_apps: 0,
        max_memory_mb: 512,
        max_total_memory_mb: 1536,
        max_cpus: 1.0,
      }
      : {
        max_apps: d.maxApps,
        max_memory_mb: d.maxMemoryMb,
        max_total_memory_mb: d.maxTotalMemoryMb,
        max_cpus: d.maxCpus,
      };

    const btn = document.querySelector('button[form="agent-form"]');
    if (btn) btn.disabled = true;
    try {
      const body = {
        name: d.name.trim(),
        access,
        allowed_nodes: resolvedNodes,
        shared_apps: resolvedSharedApps,
        guardrails,
        expires_in_days: d.expiry === 'unlimited' ? null : Number(d.expiry),
      };
      const res = await api('/api/v1/agents', { method: 'POST', body });
      await loadCoreData();
      openModal({ type: 'agent_connect', agentId: res.agent.id, agentName: res.agent.name, token: res.plaintext });
    } catch (err) {
      showFieldError('agent-err', err.message);
      if (btn) btn.disabled = false;
    }
    return;
  }

  if (form.id === 'env-form' && state.selectedApp) {
    clearFieldError('env-err');
    const app = state.selectedApp;
    const vars = {};
    if (state.envMode === 'single') {
      const k = form.elements.key.value.trim();
      const v = form.elements.value.value;
      if (!k) {
        showFieldError('env-err', t('errEnvKeyRequired'));
        form.elements.key?.focus();
        return;
      }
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
        showFieldError('env-err', t('errEnvBulkEmpty'));
        return;
      }
    }

    const hostNode = state.nodes.find((n) => n.id === app.node_id);
    const hostOffline = Boolean(hostNode && !hostNode.online);
    const doRestart = Boolean(state.envRestart && app.status === 'running' && !hostOffline);
    const btn = form.querySelector('button[type="submit"]');
    if (btn) btn.disabled = true;
    try {
      await api(`/api/v1/apps/${encodeURIComponent(app.name)}/env`, { method: 'PUT', body: { set: vars, restart: doRestart } });
      toast(doRestart ? t('envSavedRestarted') : t('envSaved'));
      if (form.elements.key) form.elements.key.value = '';
      if (form.elements.value) form.elements.value.value = '';
      if (form.elements.bulk) form.elements.bulk.value = '';
      const chk = el('env-restart-chk');
      if (chk) chk.checked = Boolean(state.envRestart);
      if (doRestart) loadCoreData({ silent: true });
      loadAppDetails(app.name);
    } catch (err) {
      showFieldError('env-err', err.message);
    } finally {
      if (btn) btn.disabled = false;
    }
    return;
  }

  if (form.id === 'network-form') {
    clearFieldError('net-err');
    clearFieldError('net-hub-err');
    const scope = e.submitter?.dataset?.netSave === 'apps' ? 'apps' : 'hub';
    const domainPattern = (form.elements.domain_pattern.value || '').trim();
    const hubPublicUrl = (form.elements.hub_public_url?.value || '').trim();

    let normalizedHubUrl = null;
    if (scope === 'hub') {
      if (!hubPublicUrl) {
        showFieldError('net-hub-err', t('errHubUrlRequired'));
        return;
      }
      normalizedHubUrl = validateHubPublicUrlClient(hubPublicUrl);
      if (normalizedHubUrl === null) {
        showFieldError('net-hub-err', t('errInvalidHubPublicUrl'));
        return;
      }
    } else if (domainPattern && !parseAppUrlTemplate(domainPattern)) {
      showFieldError('net-err', t('previewInvalid'));
      return;
    }

    // Each card owns exactly one field: the Hub card saves only `hub_public_url`, and the Apps
    // card saves only the single `domain_pattern` URL template (scheme + optional port included).
    const payload = scope === 'hub'
      ? { hub_public_url: normalizedHubUrl }
      : { domain_pattern: domainPattern };

    const btns = [...form.querySelectorAll('button[type="submit"]')];
    btns.forEach((b) => { b.disabled = true; });
    try {
      const updated = await api('/api/v1/gateway', { method: 'PUT', body: payload });
      state.settings = { ...state.settings, ...updated };
      // Write back only the card that was submitted; the other card may hold an unsaved draft.
      if (scope === 'hub' && form.elements.hub_public_url) {
        form.elements.hub_public_url.value = state.settings.hub_public_url || '';
      } else if (scope === 'apps' && form.elements.domain_pattern) {
        form.elements.domain_pattern.value = formatAppUrlTemplate(state.settings);
      }
      updateNetworkPreview();
      toast(t('netSaved'));
      // Refresh both cards' saved/unset badges from the server response without clobbering
      // the other card's unsaved draft.
      await loadCoreData({ preserveInputs: true });
      updateNetworkPreview();
    } catch (err) {
      showFieldError(scope === 'hub' ? 'net-hub-err' : 'net-err', err.message);
    } finally {
      btns.forEach((b) => { b.disabled = false; });
    }
  }
});

// Keyboard shortcuts & Modal Focus Trap
document.addEventListener('keydown', (e) => {
  if (e.isComposing || e.keyCode === 229) return;
  // Enter inside a network card submits that card's own save action (Hub vs Apps).
  if (e.key === 'Enter' && e.target?.closest) {
    const form = e.target.closest('#network-form');
    const tag = e.target.tagName;
    if (form && (tag === 'INPUT' || tag === 'SELECT')) {
      const cardBtn = e.target.closest('.card')?.querySelector('button[data-net-save]');
      if (cardBtn) {
        e.preventDefault();
        form.requestSubmit(cardBtn);
        return;
      }
    }
  }
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k' && state.identity) {
    e.preventDefault();
    if (state.cmdkOpen) { closeCmdk(); return; }
    if (state.modal) return;
    openCmdk();
    return;
  }
  const openSel = document.querySelector('[data-select].is-open');
  if (openSel) {
    if (e.key === 'Tab') {
      const trig = openSel.querySelector('[data-select-trigger]');
      closeCustomSelects();
      trig?.focus({ preventScroll: true });
    } else if (e.key === 'Escape') {
      e.preventDefault();
      const trig = openSel.querySelector('[data-select-trigger]');
      closeCustomSelects();
      trig?.focus({ preventScroll: true });
      return;
    }
    if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) {
      e.preventDefault();
      const opts = [...openSel.querySelectorAll('[data-select-opt]')];
      if (!opts.length) return;
      const idx = opts.indexOf(document.activeElement);
      let next = 0;
      if (e.key === 'ArrowDown') next = idx < 0 ? 0 : (idx + 1) % opts.length;
      else if (e.key === 'ArrowUp') next = idx <= 0 ? opts.length - 1 : idx - 1;
      else if (e.key === 'Home') next = 0;
      else if (e.key === 'End') next = opts.length - 1;
      opts[next]?.focus();
      return;
    }
  }
  const focusedSelTrig = e.target instanceof Element ? e.target.closest('[data-select-trigger]') : null;
  if (focusedSelTrig && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
    e.preventDefault();
    const sel = focusedSelTrig.closest('[data-select]');
    if (sel) toggleCustomSelect(sel, true);
    return;
  }
  if (e.key === 'Escape') {
    if (state.cmdkOpen) { closeCmdk(); return; }
    if (state.modal) { closeModal(); return; }
    if (state.mobileNavOpen) { setMobileNav(false, { restoreFocus: true }); return; }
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
    if (state.mobileNavOpen && mobileMq.matches) {
      trapDialogTab(e, el('sidebar-el'));
      return;
    }
  }
  if (state.cmdkOpen) {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (state.cmdkItems.length === 0) return;
      state.cmdkIdx = (state.cmdkIdx + 1) % state.cmdkItems.length;
      updateCmdkActiveDom({ scroll: true });
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (state.cmdkItems.length === 0) return;
      state.cmdkIdx = (state.cmdkIdx - 1 + state.cmdkItems.length) % state.cmdkItems.length;
      updateCmdkActiveDom({ scroll: true });
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (state.cmdkItems.length === 0) return;
      const it = state.cmdkItems[state.cmdkIdx];
      if (!it) return;
      closeCmdk({ restoreFocus: false });
      it.run();
    }
    return;
  }
  // App Workbench tablist Left/Right/Home/End keyboard navigation
  const tabEl = e.target instanceof Element ? e.target.closest('[role="tablist"] [role="tab"][data-app-tab]') : null;
  if (tabEl && state.selectedApp && ['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) {
    const tablist = tabEl.closest('[role="tablist"]');
    const tabs = tablist ? [...tablist.querySelectorAll('[role="tab"][data-app-tab]')] : [];
    const curIdx = tabs.indexOf(tabEl);
    if (tabs.length > 0 && curIdx !== -1) {
      e.preventDefault();
      let nextIdx = curIdx;
      if (e.key === 'ArrowRight') nextIdx = (curIdx + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') nextIdx = (curIdx - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = tabs.length - 1;
      const nextTab = tabs[nextIdx]?.dataset.appTab;
      if (nextTab && nextTab !== state.appTab) {
        pendingAppTabFocus = nextTab;
        window.location.hash = `#/apps/${encodeURIComponent(state.selectedApp.name)}/${nextTab}`;
      } else {
        tabs[nextIdx]?.focus();
      }
      return;
    }
  }
  // Keyboard activation for clickable cards/rows
  if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('[role="link"][data-open-app], [role="link"][data-open-node]')) {
    e.preventDefault();
    e.target.click();
  }
});

window.addEventListener('hashchange', syncRoute);
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && state.identity) {
    scheduleRefresh({ silent: true });
  }
});

bootstrap();
