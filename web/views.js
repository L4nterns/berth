import { ICONS } from './icons.js';
import {
  state, t, esc, fmtMb, fmtMem, fmtImagePolicy, classifyImagePolicy, fmtNodePlatform,
  isBerthImage, fmtImageDisplay, fmtTime, fmtRel, fmtExpiry, daysUntil,
  statusOf, displayStatusOf, statusRank, statusBadge, entryModeBadge, routeBadge,
  appAccessAddress, isHttpAddress, appMemPct, appCpuPct, memTone, meterHTML,
  activityMeta, releaseKindLabel, generateEdgeProxyConfig,
  modKey, formatPublicUrl, formatPortUrl, portBindErrorCount,
  isAdmin, showOwnerBadge, userGuardrailCeiling, userAllowedNodesCeiling,
} from './core.js';

export function themeIcon() {
  return `<span data-theme-icon>${state.theme === 'dark' ? ICONS.sun : ICONS.moon}</span>`;
}

export function codeBox(text) {
  return `<div class="code-row"><span class="trunc">${esc(text)}</span><button class="btn btn-sm" type="button" data-copy="${esc(text)}">${ICONS.copy}<span>${esc(t('copy'))}</span></button></div>`;
}

export function preBox(text, wrap = false) {
  return `<div class="code-block"><button class="btn btn-sm code-copy" type="button" data-copy="${esc(text)}">${ICONS.copy}<span>${esc(t('copy'))}</span></button><pre${wrap ? ' style="white-space:pre-wrap"' : ''}>${esc(text)}</pre></div>`;
}

export function renderSwitch(name, checked, title, desc, id = '', disabled = false) {
  return `<label class="switch-row${disabled ? ' is-disabled' : ''}">
    <span><span class="switch-title">${esc(title)}</span>${desc ? `<span class="field-hint">${esc(desc)}</span>` : ''}</span>
    <span class="switch"><input type="checkbox"${id ? ` id="${esc(id)}"` : ''} name="${esc(name)}" ${checked ? 'checked' : ''}${disabled ? ' disabled' : ''} /><span class="switch-track"></span></span>
  </label>`;
}

export function renderPasswordInput({
  id = '', name, placeholder = '', autocomplete = 'off', minlength = 0, maxlength = 0, required = false, autofocus = false,
}) {
  return `<div class="pw-wrap">
    <input${id ? ` id="${esc(id)}"` : ''} name="${esc(name)}" type="password"${placeholder ? ` placeholder="${esc(placeholder)}"` : ''} autocomplete="${esc(autocomplete)}"${minlength ? ` minlength="${minlength}"` : ''}${maxlength ? ` maxlength="${maxlength}"` : ''}${required ? ' required' : ''}${autofocus ? ' autofocus' : ''} />
    <button class="pw-toggle" type="button" data-pw-toggle title="${esc(t('showSecret'))}" aria-label="${esc(t('showSecret'))}">${ICONS.eye}</button>
  </div>`;
}

function renderEmpty(icon, title, desc, actions = '') {
  return `<div class="empty">
    <div class="empty-ico">${icon}</div>
    <div class="empty-title">${esc(title)}</div>
    ${desc ? `<div class="empty-desc">${esc(desc)}</div>` : ''}
    ${actions ? `<div class="empty-actions">${actions}</div>` : ''}
  </div>`;
}

function renderEmptyAppsAction(sm = false) {
  const cls = `btn btn-primary${sm ? ' btn-sm' : ''}`;
  const hasServer = state.nodes.some((n) => n.online);
  const activeAgents = state.agents.filter((a) => !a.revoked);
  if (isAdmin() && !hasServer) {
    return `<button class="${cls}" type="button" data-add-node>${ICONS.plus}${esc(t('addServer'))}</button>`;
  }
  if (activeAgents.length > 0) {
    return `<button class="${cls}" type="button" data-view-agent-key="${esc(activeAgents[0].id)}">${ICONS.key}${esc(t('connectGuideBtn'))}</button>`;
  }
  return `<button class="${cls}" type="button" data-add-agent>${ICONS.key}${esc(t('addAgent'))}</button>`;
}

function renderPageLayout(headHtml, bodyHtml, stickyExtra = '') {
  const errBanner = state.coreError
    ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(state.coreError)}</span></div><button class="btn btn-sm" type="button" data-retry-load>${esc(t('retry'))}</button></div>`
    : '';
  const liveBanner = state.liveDisconnected
    ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(t('liveReconnecting'))}</span></div></div>`
    : '';
  return `<header class="page-sticky"><div class="page-sticky-inner">${headHtml}${stickyExtra}</div></header>
    <div class="page-body">${liveBanner}${errBanner}${bodyHtml}</div>`;
}

function renderPageHead(titleHtml, sub, actions = '', badges = '') {
  return `<div class="page-head">
    <div class="page-head-main">
      <div class="page-title-row">${titleHtml}${badges}</div>
      ${sub ? `<div class="page-sub">${esc(sub)}</div>` : ''}
    </div>
    ${actions ? `<div class="page-actions">${actions}</div>` : ''}
  </div>`;
}

// ---------------------------------------------------------------------------
// Auth & First-Run Setup
// ---------------------------------------------------------------------------

export function renderAuth() {
  const isSetup = !state.initialized;
  const defaultUser = isSetup ? 'admin' : (localStorage.getItem('berth_last_user') || 'admin');
  return `<div class="auth-screen">
    <div class="auth-box">
      <div class="row between nowrap auth-top">
        <div class="brand">
          <div class="brand-logo">B</div>
          <div>
            <div class="brand-name">Berth</div>
            <div class="brand-version mono">v${esc(state.hubVersion)}</div>
          </div>
        </div>
        <div class="row nowrap" style="gap:3px">
          <button class="btn btn-ghost btn-icon" data-theme-toggle type="button" title="${esc(t('themeToggle'))}" aria-label="${esc(t('themeToggle'))}">${themeIcon()}</button>
          <button class="btn btn-ghost btn-sm" data-lang-toggle type="button">${state.lang === 'zh' ? 'EN' : '中文'}</button>
        </div>
      </div>

      <div class="auth-heading">
        <h1 class="auth-title">${esc(isSetup ? t('setupTitle') : t('signInTitle'))}</h1>
        <p class="auth-sub">${esc(isSetup ? t('setupDesc') : t('signInDesc'))}</p>
      </div>

      ${state.bootError ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(state.bootError)}</span></div><button class="btn btn-sm" type="button" data-boot-retry>${esc(t('retry'))}</button></div>` : ''}

      <form id="${isSetup ? 'setup-form' : 'login-form'}">
        <div class="field">
          <label class="field-label" for="auth-username">${esc(isSetup ? t('setupUsername') : t('username'))}</label>
          <input id="auth-username" name="username" class="mono" type="text" value="${esc(defaultUser)}" placeholder="admin" autocomplete="username" minlength="2" maxlength="32" required />
        </div>
        <div class="field">
          <label class="field-label" for="auth-password">${esc(isSetup ? t('setupPassword') : t('password'))}</label>
          ${renderPasswordInput({
            id: 'auth-password',
            name: 'password',
            autocomplete: isSetup ? 'new-password' : 'current-password',
            minlength: isSetup ? 10 : 1,
            maxlength: 128,
            required: true,
            autofocus: true,
          })}
        </div>
        ${isSetup ? `<div class="field">
          <label class="field-label" for="auth-password-confirm">${esc(t('setupConfirm'))}</label>
          ${renderPasswordInput({
            id: 'auth-password-confirm',
            name: 'confirm',
            autocomplete: 'new-password',
            minlength: 10,
            maxlength: 128,
            required: true,
          })}
        </div>` : ''}
        <div class="field-err" id="auth-error" role="alert" hidden style="margin-bottom:10px"></div>
        <button class="btn btn-primary auth-submit" type="submit">${esc(isSetup ? t('setupBtn') : t('signIn'))}</button>
      </form>
    </div>
  </div>`;
}

// ---------------------------------------------------------------------------
// App Shell
// ---------------------------------------------------------------------------

export function renderShell() {
  const admin = isAdmin();
  const runningApps = state.apps.filter((a) => displayStatusOf(a) === 'running').length;
  const onlineNodes = state.nodes.filter((n) => n.online).length;
  const activeAgents = state.agents.filter((a) => !a.revoked).length;
  const activeUsers = state.users.filter((u) => !u.disabled).length;
  const netConfigured = Boolean(state.settings.base_domain || state.settings.gateway_public_host);
  const netPortErrs = portBindErrorCount();

  const navBtn = (view, icon, label, pill = null, pillId = '', dot = '') =>
    `<button class="nav-btn ${state.view === view ? 'active' : ''}" data-nav="${view}" type="button" aria-current="${state.view === view ? 'page' : 'false'}">
      <span class="nav-left">${icon}<span class="trunc">${esc(label)}</span></span>
      <span class="row nowrap" style="gap:5px">${dot}${pill !== null ? `<span class="nav-pill" ${pillId ? `id="${pillId}"` : ''}>${esc(pill)}</span>` : ''}</span>
    </button>`;

  const netDot = `<span id="nav-dot-network">${!state.dataLoaded
    ? ''
    : netPortErrs > 0
      ? '<span class="dot dot-danger"></span>'
      : !netConfigured
        ? '<span class="dot dot-warn"></span>'
        : ''}</span>`;

  const mtab = (view, icon, label) =>
    `<button class="mtab ${state.view === view ? 'active' : ''}" data-nav="${view}" type="button" aria-current="${state.view === view ? 'page' : 'false'}">${icon}<span>${esc(label)}</span></button>`;

  return `<div class="layout">
    <header class="mobile-bar">
      <div class="row nowrap" style="min-width:0">
        <button class="btn btn-ghost btn-icon" id="btn-mobile-nav" type="button" aria-label="${esc(t('menu'))}">${ICONS.menu}</button>
        <div class="brand-logo brand-logo-sm">B</div>
        <span class="mobile-title trunc" id="mobile-title-el">Berth</span>
      </div>
      <div class="row nowrap" style="gap:2px">
        <button class="btn btn-ghost btn-icon" data-open-cmdk type="button" aria-label="${esc(t('searchHint'))}">${ICONS.search}</button>
        <button class="btn btn-ghost btn-icon" data-theme-toggle type="button" aria-label="${esc(t('themeToggle'))}">${themeIcon()}</button>
        <button class="btn btn-ghost btn-sm" data-lang-toggle type="button">${state.lang === 'zh' ? 'EN' : '中文'}</button>
      </div>
    </header>
    <div class="mobile-backdrop ${state.mobileNavOpen ? 'open' : ''}" id="mobile-backdrop"></div>

    <aside class="sidebar ${state.mobileNavOpen ? 'open' : ''}" id="sidebar-el">
      <div class="sidebar-top">
        <div class="brand">
          <div class="brand-logo">B</div>
          <div style="min-width:0">
            <div class="brand-name">Berth</div>
            <div class="brand-version mono">v${esc(state.identity?.version || state.hubVersion)}</div>
          </div>
        </div>
        <div class="row nowrap" style="gap:2px">
          <button class="btn btn-ghost btn-icon" data-theme-toggle type="button" title="${esc(t('themeToggle'))}" aria-label="${esc(t('themeToggle'))}">${themeIcon()}</button>
          <button class="btn btn-ghost btn-sm" data-lang-toggle type="button">${state.lang === 'zh' ? 'EN' : '中文'}</button>
          <button class="btn btn-ghost btn-icon mobile-only" id="btn-close-drawer" type="button" aria-label="${esc(t('close'))}">${ICONS.close}</button>
        </div>
      </div>

      <button class="cmdk-trigger" data-open-cmdk type="button">
        <span class="row nowrap" style="gap:7px;min-width:0">${ICONS.search}<span class="trunc">${esc(t('searchHint'))}</span></span>
        <span class="kbd">${esc(modKey)}</span>
      </button>

      <div class="nav-section">${esc(t('groupWorkspace'))}</div>
      <nav class="sidebar-nav" aria-label="${esc(t('groupWorkspace'))}">
        ${navBtn('overview', ICONS.overview, t('navOverview'))}
        ${navBtn('apps', ICONS.apps, t('navApps'), `${runningApps}/${state.apps.length}`, 'nav-cnt-apps')}
        ${navBtn('servers', ICONS.server, t('navServers'), `${onlineNodes}/${state.nodes.length}`, 'nav-cnt-servers')}
        ${navBtn('agents', ICONS.bot, t('navAgents'), activeAgents, 'nav-cnt-agents')}
      </nav>

      ${admin ? `<div class="nav-section">${esc(t('groupSystem'))}</div>
      <nav class="sidebar-nav" aria-label="${esc(t('groupSystem'))}">
        ${navBtn('users', ICONS.users, t('navUsers'), activeUsers, 'nav-cnt-users')}
        ${navBtn('network', ICONS.globe, t('navNetwork'), null, '', netDot)}
        ${navBtn('activity', ICONS.activity, t('navActivity'))}
      </nav>` : ''}

      <div class="sidebar-foot">
        <div class="sidebar-user">
          <span class="sidebar-user-name trunc">${esc(state.identity?.username || 'admin')}</span>
          <span class="badge ${admin ? 'badge-accent' : ''}">${esc(admin ? t('roleAdmin') : t('roleUser'))}</span>
        </div>
        <div class="live-pill" id="live-status-pill">
          <span class="${state.liveConnected ? 'pulse-dot' : 'pulse-dot-warn'}"></span>
          <span>${esc(state.liveConnected ? t('liveConnected') : t('liveReconnecting'))}</span>
        </div>
        <button class="nav-btn" data-change-password type="button"><span class="nav-left">${ICONS.lock}<span>${esc(t('changePassword'))}</span></span></button>
        <button class="nav-btn" data-logout type="button"><span class="nav-left">${ICONS.logout}<span>${esc(t('signOut'))}</span></span></button>
      </div>
    </aside>

    <main class="content-wrap" id="main-pane"></main>

    <nav class="mobile-tabs" aria-label="${esc(t('groupWorkspace'))}">
      ${mtab('overview', ICONS.overview, t('navOverview'))}
      ${mtab('apps', ICONS.apps, t('navApps'))}
      ${mtab('servers', ICONS.server, t('navServers'))}
      ${mtab('agents', ICONS.bot, t('navAgents'))}
      ${admin ? mtab('network', ICONS.globe, t('navNetwork')) : ''}
    </nav>
  </div>`;
}

// ---------------------------------------------------------------------------
// 1. Overview (Live Visual Topology + Guided Readiness + Activity)
// ---------------------------------------------------------------------------

function renderTopology() {
  const activeAgents = state.agents.filter((a) => !a.revoked);
  const onlineNodes = state.nodes.filter((n) => n.online);
  const runningApps = state.apps.filter((a) => displayStatusOf(a) === 'running');
  const allGvisor = onlineNodes.length > 0 && onlineNodes.every((n) => n.runtime_enforced_sandbox);
  const gw = state.settings || {};
  const hasDomain = Boolean(gw.base_domain);
  const hasIp = Boolean(gw.gateway_public_host);
  const gwReady = hasDomain || hasIp;
  const wildcardHost = hasDomain ? `*.${gw.base_domain}` : '';
  const gwSub = hasDomain
    ? t('topoHubDomain', { host: wildcardHost })
    : hasIp
      ? t('topoHubIp', { host: gw.gateway_public_host })
      : t('topoHubEmpty');

  const nodeCard = (cls, nav, icon, title, sub, badge) => nav
    ? `<button class="topo-node ${cls}" type="button" data-nav="${nav}">
      <div class="topo-node-top"><span class="topo-node-ico">${icon}</span>${badge}</div>
      <div class="topo-node-name">${esc(title)}</div>
      <div class="topo-node-sub">${esc(sub)}</div>
    </button>`
    : `<div class="topo-node ${cls}">
      <div class="topo-node-top"><span class="topo-node-ico">${icon}</span>${badge}</div>
      <div class="topo-node-name">${esc(title)}</div>
      <div class="topo-node-sub">${esc(sub)}</div>
    </div>`;

  const arrow = (label) => `<div class="topo-arrow" aria-hidden="true"><span>${esc(label)}</span><div class="topo-arrow-line"></div></div>`;

  return `<section class="topo-card" aria-label="${esc(t('topoTitle'))}">
    <div class="topo-head">
      <span class="topo-title">${esc(t('topoTitle'))}</span>
      <span class="mono t3" style="font-size:11.5px">${esc(window.location.origin)}/mcp</span>
    </div>
    <div class="topo-flow">
      ${nodeCard(
        activeAgents.length ? 'is-ready' : '',
        'agents', ICONS.bot, t('topoAgents'),
        activeAgents.length ? t('topoAgentsSub', { n: activeAgents.length }) : t('topoAgentsEmpty'),
        `<span class="badge ${activeAgents.length ? 'badge-ok' : ''}">${activeAgents.length}</span>`,
      )}
      ${arrow(t('topoLinkMcp'))}
      ${nodeCard(
        gwReady ? 'is-ready' : 'is-warn',
        isAdmin() ? 'network' : '', ICONS.globe, t('topoHub'),
        gwSub,
        `<span class="badge ${gwReady ? 'badge-ok' : 'badge-warn'}">${esc(gwReady ? t('done') : t('pending'))}</span>`,
      )}
      ${arrow(t('topoLinkTunnel'))}
      ${nodeCard(
        onlineNodes.length ? 'is-ready' : 'is-warn',
        'servers', ICONS.server, t('topoServers'),
        state.nodes.length
          ? t('topoServersSub', { on: onlineNodes.length, total: state.nodes.length, sandbox: allGvisor ? 'gVisor' : 'Docker' })
          : t('topoServersEmpty'),
        `<span class="badge ${onlineNodes.length ? 'badge-ok' : 'badge-warn'}">${onlineNodes.length}/${state.nodes.length}</span>`,
      )}
      ${arrow(t('topoLinkSandbox'))}
      ${nodeCard(
        runningApps.length ? 'is-ready' : '',
        'apps', ICONS.apps, t('topoApps'),
        state.apps.length ? t('topoAppsSub', { run: runningApps.length, total: state.apps.length }) : t('topoAppsEmpty'),
        `<span class="badge ${runningApps.length ? 'badge-ok' : ''}">${runningApps.length}/${state.apps.length}</span>`,
      )}
    </div>
  </section>`;
}

function renderReadinessChecklist() {
  const activeAgents = state.agents.filter((a) => !a.revoked);
  const hasReadyWork = state.apps.length > 0 || activeAgents.length > 0;
  if (!isAdmin()) {
    if (hasReadyWork) return '';
    return `<section class="card setup-card">
      <div class="card-head">
        <div>
          <div class="card-title">${ICONS.rocket}${esc(t('userReadyTitle'))}</div>
          <div class="card-desc">${esc(t('userReadyDesc'))}</div>
        </div>
        <button class="btn btn-primary btn-sm" type="button" data-add-agent>${ICONS.key}${esc(t('addAgent'))}</button>
      </div>
    </section>`;
  }
  const hasServer = state.nodes.some((n) => n.online);
  const hasNetwork = Boolean(state.settings.base_domain || state.settings.gateway_public_host);
  if (hasServer && hasNetwork && hasReadyWork) return '';

  const step = (n, done, title, desc, actions) => `<div class="step-item ${done ? 'done' : ''}">
    <div class="step-num">${done ? ICONS.check : n}</div>
    <div class="step-body">
      <div class="step-title"><span>${esc(title)}</span><span class="badge ${done ? 'badge-ok' : ''}">${esc(done ? t('done') : t('pending'))}</span></div>
      <div class="step-desc">${esc(desc)}</div>
    </div>
    <div class="step-act">${actions}</div>
  </div>`;

  const step3Action = activeAgents.length > 0
    ? `<button class="btn btn-sm" type="button" data-view-agent-key="${esc(activeAgents[0].id)}">${ICONS.key}${esc(t('connectGuideBtn'))}</button>`
    : `<button class="btn btn-sm ${hasServer && hasNetwork ? 'btn-primary' : ''}" type="button" data-add-agent>${ICONS.key}${esc(t('addAgent'))}</button>`;

  return `<section class="card setup-card">
    <div class="card-head">
      <div>
        <div class="card-title">${ICONS.rocket}${esc(t('readyTitle'))}</div>
        <div class="card-desc">${esc(t('readyDesc'))}</div>
      </div>
    </div>
    <div class="step-list">
      ${step(1, hasServer, t('readyStep1Title'), t('readyStep1Desc'),
        `<button class="btn btn-sm ${!hasServer ? 'btn-primary' : ''}" type="button" data-add-node>${ICONS.plus}${esc(t('addServer'))}</button>`)}
      ${step(2, hasNetwork, t('readyStep2Title'), t('readyStep2Desc'),
        `<button class="btn btn-sm ${hasServer && !hasNetwork ? 'btn-primary' : ''}" type="button" data-nav="network">${ICONS.globe}${esc(t('navNetwork'))}</button>`)}
      ${step(3, hasReadyWork, t('readyStep3Title'), t('readyStep3Desc'), step3Action)}
    </div>
  </section>`;
}

function renderAttention() {
  const admin = isAdmin();
  const offline = state.nodes.filter((n) => !n.online).length;
  const tunnelDown = state.nodes.filter((n) => n.online && n.tunnel_connected === false).length;
  const draining = state.nodes.filter((n) => n.online && n.accepting_deploys === false).length;
  const broken = state.apps.filter((a) => ['oom', 'error'].includes(statusOf(a))).length;
  const portErrs = admin ? portBindErrorCount() : 0;
  const activeAgents = state.agents.filter((a) => !a.revoked);
  const expiring = activeAgents.filter((a) => daysUntil(a.expires_at) <= 7).length;
  const quota = activeAgents.filter((a) => {
    const g = a.guardrails || {};
    return (g.max_apps > 0 && a.app_count >= g.max_apps) || (g.max_total_memory_mb > 0 && a.allocated_memory_mb >= g.max_total_memory_mb * 0.85);
  }).length;

  const items = [];
  if (offline > 0) items.push({ text: t('attentionOfflineFmt', { n: offline }), nav: 'servers', icon: ICONS.server });
  if (tunnelDown > 0) items.push({ text: t('attentionTunnelFmt', { n: tunnelDown }), nav: 'servers', icon: ICONS.alert });
  if (draining > 0) items.push({ text: t('attentionDrainingFmt', { n: draining }), nav: 'servers', icon: ICONS.pause });
  if (broken > 0) items.push({ text: t('attentionBrokenFmt', { n: broken }), nav: 'apps', icon: ICONS.alert });
  if (portErrs > 0) items.push({ text: t('attentionPortErrFmt', { n: portErrs }), nav: 'network', icon: ICONS.plug });
  if (expiring > 0) items.push({ text: t('attentionExpiringFmt', { n: expiring }), nav: 'agents', icon: ICONS.clock });
  if (quota > 0) items.push({ text: t('attentionQuotaFmt', { n: quota }), nav: 'agents', icon: ICONS.bot });
  if (!items.length) return '';

  return `<section class="attention">
    <div class="attention-head">${ICONS.alert}<span>${esc(t('attentionTitle'))}</span></div>
    ${items.map((it) => `<button class="attention-item" type="button" data-nav="${it.nav}">
      ${it.icon}<span class="trunc">${esc(it.text)}</span><span class="attention-arrow">${ICONS.chevron}</span>
    </button>`).join('')}
  </section>`;
}

function renderUserQuotaCard() {
  const id = state.identity || {};
  const g = userGuardrailCeiling() || {};
  const appCount = Number(id.app_count ?? state.apps.length) || 0;
  const maxApps = Number(g.max_apps) || 0;
  const appPct = maxApps > 0 ? Math.min(100, Math.round((appCount / maxApps) * 100)) : 0;
  const allocMem = Number(id.allocated_memory_mb) || 0;
  const maxTotalMem = Number(g.max_total_memory_mb) || 0;
  const memPct = maxTotalMem > 0 ? Math.min(100, Math.round((allocMem / maxTotalMem) * 100)) : 0;
  const allowedSrvs = userAllowedNodesCeiling().filter((n) => n !== '(none)');
  const srvSummary = userAllowedNodesCeiling().length === 0
    ? t('serversAllBadge')
    : (allowedSrvs.length > 0 ? allowedSrvs.join(', ') : t('noAllowedServersShort'));

  return `<div class="card">
    <div class="card-head">
      <div>
        <div class="card-title">${ICONS.shield}${esc(t('myQuotaTitle'))}</div>
        <div class="card-desc">${esc(t('myQuotaDesc'))}</div>
      </div>
    </div>
    <div class="meter-stack" style="margin-bottom:14px">
      ${meterHTML(t('quotaApps'), `${appCount} / ${maxApps}`, appPct, memTone(appPct))}
      ${meterHTML(t('quotaMem'), `${fmtMem(allocMem)} / ${fmtMem(maxTotalMem)}`, memPct, memTone(memPct))}
    </div>
    <div class="info-list">
      <div class="info-row"><span class="info-label">${esc(t('lblMaxMemApp'))}</span><span class="info-value mono">${esc(fmtMem(g.max_memory_mb || 0))}</span></div>
      <div class="info-row"><span class="info-label">${esc(t('lblMaxCpus'))}</span><span class="info-value mono">${esc(g.max_cpus ?? 0)} CPU · ${esc(g.max_pids ?? 0)} PIDs</span></div>
      <div class="info-row"><span class="info-label">${esc(t('colServers'))}</span><span class="info-value">${esc(srvSummary)}</span></div>
    </div>
    <div class="row" style="gap:6px;margin-top:12px">
      ${g.require_readonly_rootfs ? `<span class="badge badge-ok">${ICONS.shield}${esc(t('badgeReadonlyEnforced'))}</span>` : `<span class="badge">${esc(t('rootfsWritable'))}</span>`}
      ${g.allow_egress ? `<span class="badge badge-warn">${ICONS.zap}${esc(t('badgeEgressAllowed'))}</span>` : `<span class="badge badge-ok">${ICONS.lock}${esc(t('egressDisabled'))}</span>`}
      ${g.allow_persistent_data ? `<span class="badge badge-warn">${ICONS.layers}${esc(t('badgePersistentData'))}</span>` : `<span class="badge badge-ok">${ICONS.lock}${esc(t('persistentDataOff'))}</span>`}
      ${g.allow_public_ports ? `<span class="badge badge-warn">${ICONS.plug}${esc(t('badgePublicPorts'))}</span>` : `<span class="badge">${esc(t('badgeNoPublicPorts'))}</span>`}
    </div>
  </div>`;
}

export function renderOverview() {
  const admin = isAdmin();
  const sortedApps = [...state.apps].sort((a, b) => statusRank(a) - statusRank(b) || a.name.localeCompare(b.name));
  const recentAudit = state.audit.slice(0, 7);

  return renderPageLayout(
    renderPageHead(
      `<h1 class="page-h1">${esc(t('navOverview'))}</h1>`,
      t('overviewSub'),
      `${admin ? `<button class="btn" type="button" data-add-node>${ICONS.server}${esc(t('addServer'))}</button>` : ''}
       <button class="btn btn-primary" type="button" data-add-agent>${ICONS.key}${esc(t('addAgent'))}</button>`,
    ),
    `${renderTopology()}
    ${renderAttention()}
    ${renderReadinessChecklist()}
    <div class="overview-grid">
      <div class="overview-col">
        <div class="card">
          <div class="card-head">
            <div class="card-title">${ICONS.apps}${esc(t('navApps'))} <span class="card-count">${state.apps.length}</span></div>
            <button class="btn btn-ghost btn-sm" type="button" data-nav="apps">${esc(t('details'))}${ICONS.chevron}</button>
          </div>
          ${sortedApps.length === 0
            ? renderEmpty(ICONS.apps, t('noAppsTitle'), t('noAppsDesc'), renderEmptyAppsAction(true))
            : `<div class="list">${sortedApps.slice(0, 6).map((app) => {
              const addr = appAccessAddress(app);
              return `<div class="list-row" role="link" tabindex="0" data-open-app="${esc(app.name)}" data-live-app="${esc(app.name)}">
                <div class="list-main">
                  <div class="list-title"><span class="trunc">${esc(app.name)}</span>${statusBadge(app)}${entryModeBadge(app)}${showOwnerBadge(app.owner_username) ? `<span class="badge">${esc(app.owner_username)}</span>` : ''}</div>
                  <div class="list-sub"><span>${esc(app.node_name)}</span><span class="dot-sep">·</span><span class="mono trunc">${esc(addr || t('routeInternalOnly'))}</span></div>
                </div>
                <div class="mono t3" style="text-align:right;font-size:11.6px">
                  <div data-live="ram-row">${fmtMb(app.live_memory_mb)} / ${fmtMb(app.memory_mb)} MB</div>
                  <div data-live="cpu-row">CPU ${fmtMb(app.live_cpu_percent)}%</div>
                </div>
              </div>`;
            }).join('')}</div>`}
        </div>

        <div class="card">
          <div class="card-head">
            <div class="card-title">${ICONS.server}${esc(t('navServers'))} <span class="card-count">${state.nodes.filter((n) => n.online).length}/${state.nodes.length}</span></div>
            <button class="btn btn-ghost btn-sm" type="button" data-nav="servers">${esc(t('details'))}${ICONS.chevron}</button>
          </div>
          ${state.nodes.length === 0
            ? renderEmpty(ICONS.server, t('noServersTitle'), t('noServersDesc'), admin ? `<button class="btn btn-primary btn-sm" type="button" data-add-node>${ICONS.plus}${esc(t('addServer'))}</button>` : '')
            : `<div class="list">${state.nodes.slice(0, 5).map((node) => {
              const pct = node.total_memory_mb ? Math.min(100, Math.round((node.used_memory_mb / node.total_memory_mb) * 100)) : 0;
              return `<div class="list-row" role="link" tabindex="0" data-open-node="${esc(node.id)}" data-live-node="${esc(node.id)}">
                <div class="list-main">
                  <div class="list-title">
                    <span class="trunc">${esc(node.name)}</span>
                    <span class="status-label ${node.online ? 'ok' : 'danger'}"><span class="${node.online ? 'pulse-dot' : 'dot'}"></span>${esc(node.online ? t('online') : t('offline'))}</span>
                    ${node.accepting_deploys === false ? `<span class="badge badge-warn">${ICONS.pause}${esc(t('drainingBadge'))}</span>` : ''}
                    ${node.online && node.tunnel_connected === false ? `<span class="badge badge-warn">${ICONS.alert}${esc(t('tunnelDown'))}</span>` : ''}
                  </div>
                  <div class="list-sub"><span>${esc(node.region)}</span><span class="dot-sep">·</span><span>${esc(t('appCountFmt', { n: node.app_count }))}</span>${node.runtime_enforced_sandbox ? `<span class="dot-sep">·</span><span class="text-ok">gVisor</span>` : ''}</div>
                </div>
                <div style="width:128px;flex-shrink:0">
                  <div class="mono t3" style="font-size:11px;text-align:right;margin-bottom:3px" data-live="node-ram">${fmtMem(node.used_memory_mb)} / ${fmtMem(node.total_memory_mb)}</div>
                  <div class="meter-track"><span class="meter-fill ${memTone(pct)}" data-live-bar="node-ram" style="width:${pct}%"></span></div>
                </div>
              </div>`;
            }).join('')}</div>`}
        </div>
      </div>

      <div class="overview-col">
        ${admin ? `<div class="card">
          <div class="card-head">
            <div class="card-title">${ICONS.activity}${esc(t('navActivity'))}</div>
            <button class="btn btn-ghost btn-sm" type="button" data-nav="activity">${esc(t('details'))}${ICONS.chevron}</button>
          </div>
          ${recentAudit.length === 0
            ? renderEmpty(ICONS.activity, t('noActivity'), '')
            : `<div>${recentAudit.map(renderActivityRow).join('')}</div>`}
        </div>` : renderUserQuotaCard()}
      </div>
    </div>`,
  );
}

// ---------------------------------------------------------------------------
// 2. Apps (Primary App-First View) & App Workbench
// ---------------------------------------------------------------------------

export function renderAppCard(app) {
  const memPct = appMemPct(app);
  const cpuPct = appCpuPct(app);
  const address = appAccessAddress(app);
  const label = address || t('routeInternalOnly');
  return `<div class="app-card" role="link" tabindex="0" data-open-app="${esc(app.name)}" data-live-app="${esc(app.name)}">
    <div class="app-card-top">
      <div style="min-width:0;flex:1">
        <div class="row" style="gap:7px"><span class="app-name trunc">${esc(app.name)}</span>${statusBadge(app)}${entryModeBadge(app)}${showOwnerBadge(app.owner_username) ? `<span class="badge">${esc(app.owner_username)}</span>` : ''}</div>
        <div class="app-meta">
          <span>${ICONS.server} ${esc(app.node_name)}</span>
          <span class="dot-sep">·</span>
          <span>${ICONS.bot} ${esc(app.deployed_by)}</span>
          <span class="dot-sep">·</span>
          <span>${esc(fmtRel(app.updated_at))}</span>
        </div>
      </div>
    </div>
    <div class="url-box">
      <span class="url-text ${address ? '' : 'is-muted'}" title="${esc(label)}">${esc(label)}</span>
      <span class="row nowrap" style="gap:2px;flex-shrink:0">
        ${address ? `<button class="btn btn-icon-sm" type="button" data-copy="${esc(address)}" title="${esc(t('copy'))}" aria-label="${esc(t('copy'))}">${ICONS.copy}</button>` : ''}
        ${isHttpAddress(address) ? `<a class="btn btn-icon-sm" href="${esc(address)}" target="_blank" rel="noopener noreferrer" title="${esc(t('open'))}" aria-label="${esc(t('open'))}">${ICONS.ext}</a>` : ''}
      </span>
    </div>
    <div class="meter-stack">
      ${meterHTML('RAM', `${fmtMb(app.live_memory_mb)} / ${fmtMb(app.memory_mb)} MB`, memPct, memTone(memPct), 'ram')}
      ${meterHTML('CPU', `${fmtMb(app.live_cpu_percent)}% / ${fmtMb(app.cpus)}c`, cpuPct, cpuPct > 85 ? 'danger' : cpuPct > 65 ? 'warn' : '', 'cpu')}
    </div>
  </div>`;
}

export function renderAppsGridHtml() {
  if (state.apps.length === 0) {
    return `<div class="card">${renderEmpty(ICONS.apps, t('noAppsTitle'), t('noAppsDesc'), renderEmptyAppsAction(false))}</div>`;
  }
  if (state.appFilterServer !== 'all' && !state.nodes.some((n) => n.id === state.appFilterServer)) {
    state.appFilterServer = 'all';
  }
  const q = state.appQuery.trim().toLowerCase();
  const filtered = state.apps
    .filter((app) => {
      const ds = displayStatusOf(app);
      if (state.appFilterStatus === 'running' && ds !== 'running') return false;
      if (state.appFilterStatus === 'stopped' && ds !== 'stopped') return false;
      if (state.appFilterStatus === 'issues' && !['oom', 'error', 'host_offline'].includes(ds)) return false;
      if (state.appFilterServer !== 'all' && app.node_id !== state.appFilterServer) return false;
      if (!q) return true;
      const routeTerms = (app.routes || []).flatMap((r) => [
        r.public_url,
        r.domain,
        r.public_port ? String(r.public_port) : '',
      ]);
      return [app.name, app.node_name, app.deployed_by, app.owner_username, ...routeTerms].some((v) => String(v || '').toLowerCase().includes(q));
    })
    .sort((a, b) => statusRank(a) - statusRank(b) || a.name.localeCompare(b.name));

  return filtered.length === 0
    ? `<div class="card">${renderEmpty(ICONS.filter, t('noMatchingApps'), '', `<button class="btn btn-sm" type="button" data-clear-app-filters>${esc(t('clearFilters'))}</button>`)}</div>`
    : `<div class="cards-grid">${filtered.map(renderAppCard).join('')}</div>`;
}

export function renderApps() {
  if (state.selectedApp) return renderAppWorkbench(state.selectedApp);

  const toolbar = state.apps.length === 0 ? '' : `<div class="toolbar">
    <label class="search-field">${ICONS.search}<input id="app-search-input" type="search" value="${esc(state.appQuery)}" placeholder="${esc(t('searchAppsPh'))}" aria-label="${esc(t('searchAppsPh'))}" /></label>
    <div class="chip-group">
      ${[['all', t('filterAll')], ['running', t('filterRunning')], ['stopped', t('filterStopped')], ['issues', t('filterIssues')]]
        .map(([v, lbl]) => `<button class="chip ${state.appFilterStatus === v ? 'active' : ''}" type="button" data-app-filter-status="${v}">${esc(lbl)}</button>`).join('')}
    </div>
    ${state.nodes.length > 1 ? `<select id="app-filter-server" aria-label="${esc(t('filterAllServers'))}" style="width:auto;height:32px;font-size:12px">
      <option value="all">${esc(t('filterAllServers'))}</option>
      ${state.nodes.map((n) => `<option value="${esc(n.id)}" ${state.appFilterServer === n.id ? 'selected' : ''}>${esc(n.name)}</option>`).join('')}
    </select>` : ''}
  </div>`;

  return renderPageLayout(
    renderPageHead(
      `<h1 class="page-h1">${esc(t('navApps'))}</h1>`,
      t('appsSub'),
      isAdmin() ? `<button class="btn" type="button" data-nav="network">${ICONS.globe}${esc(t('navNetwork'))}</button>` : '',
      `<span class="card-count">${state.apps.length}</span>`,
    ),
    `<div id="apps-grid-wrap">${renderAppsGridHtml()}</div>`,
    toolbar,
  );
}

function renderRouteStatusPill(r) {
  if (r.app_status !== 'running') {
    return `<span class="status-label muted"><span class="dot"></span>${esc(t('routeAppStopped'))}</span>`;
  }
  if (r.kind === 'domain') {
    return `<span class="status-label ok"><span class="pulse-dot"></span>${esc(t('routeDomainReady'))}</span>`;
  }
  if (r.bound === true) {
    return `<span class="status-label ok"><span class="pulse-dot"></span>${esc(t('portBoundOk'))}</span>`;
  }
  if (r.bound === false) {
    return `<span class="status-label danger"><span class="dot"></span>${esc(t('portBoundErr'))}${r.error ? `: ${esc(r.error)}` : ''}</span>`;
  }
  return `<span class="status-label warn"><span class="dot"></span>${esc(t('trafficPortPending'))}</span>`;
}

function renderRouteRow(r, capWidth = false) {
  const addr = r.public_url || (r.kind === 'port' ? t('routeNoPublicHost', { port: r.public_port }) : r.domain);
  const styleAttr = capWidth ? ' class="mono trunc" style="max-width:340px"' : ' class="mono"';
  return `<div class="route-row">
    <div class="route-row-main">
      ${routeBadge(r)}
      ${isHttpAddress(r.public_url)
        ? `<a${styleAttr} href="${esc(r.public_url)}" target="_blank" rel="noopener noreferrer">${esc(addr)}</a>`
        : `<span${styleAttr}>${esc(addr)}</span>`}
      <span class="route-target-pill">→ :${Number(r.container_port) || 0}</span>
      ${renderRouteStatusPill(r)}
    </div>
    <div class="row nowrap" style="gap:4px">
      ${r.public_url ? `<button class="btn btn-icon-sm" type="button" data-copy="${esc(r.public_url)}" title="${esc(t('copy'))}" aria-label="${esc(t('copy'))}">${ICONS.copy}</button>` : ''}
      ${isHttpAddress(r.public_url) ? `<a class="btn btn-icon-sm" href="${esc(r.public_url)}" target="_blank" rel="noopener noreferrer" title="${esc(t('open'))}" aria-label="${esc(t('open'))}">${ICONS.ext}</a>` : ''}
    </div>
  </div>`;
}

function renderAppRoutesCard(app) {
  const routes = Array.isArray(app.routes) ? app.routes : [];
  return `<div class="card" style="margin-bottom:16px">
    <div class="card-head">
      <div>
        <div class="card-title">${ICONS.globe}${esc(t('routesTitle'))} <span class="card-count">${routes.length}</span></div>
        <div class="card-desc">${esc(t('appRoutesReadonlyDesc'))}</div>
      </div>
    </div>
    ${routes.length === 0
      ? `<div class="route-app-empty">${ICONS.lock}<span>${esc(t('routeAppNoRoutesReadonly'))}</span></div>`
      : `<div class="stack" style="gap:8px">${routes.map((r) => renderRouteRow(r, false)).join('')}</div>`}
  </div>`;
}

function renderAppWorkbench(app) {
  const running = statusOf(app) === 'running';
  const hubActive = app.status === 'running';
  const address = appAccessAddress(app);
  const tabs = [
    ['overview', t('tabOverview'), ''],
    ['logs', t('tabLogs'), ''],
    ['env', t('tabEnv'), state.appDetailsLoaded ? state.envEntries.length : ''],
    ['releases', t('tabReleases'), state.appDetailsLoaded ? state.releases.length : ''],
  ];
  const tabsHtml = `<div class="tabs" role="tablist">
    ${tabs.map(([id, lbl, cnt]) => `<button class="tab ${state.appTab === id ? 'active' : ''}" type="button" role="tab" aria-selected="${state.appTab === id ? 'true' : 'false'}" data-app-tab="${id}">${esc(lbl)}${cnt !== '' ? `<span class="tab-count">${cnt}</span>` : ''}</button>`).join('')}
  </div>`;

  const trail = `<nav class="title-trail"><a class="trail-link" href="#/apps">${esc(t('navApps'))}</a><span class="trail-sep">/</span><h1 class="page-h1">${esc(app.name)}</h1></nav>`;
  const primaryBtn = running
    ? (isHttpAddress(address)
      ? `<a class="btn btn-primary" href="${esc(address)}" target="_blank" rel="noopener noreferrer">${ICONS.ext}${esc(t('openApp'))}</a>`
      : address
        ? `<button class="btn btn-primary" type="button" data-copy="${esc(address)}">${ICONS.copy}${esc(t('copy'))}</button>`
        : '')
    : `<button class="btn btn-primary" type="button" data-app-op="start">${ICONS.play}${esc(t('start'))}</button>`;

  const actions = `
    <button class="btn btn-danger-ghost" type="button" data-app-op="delete">${ICONS.trash}${esc(t('delete'))}</button>
    <span class="action-sep"></span>
    ${app.previous_release ? `<button class="btn" type="button" data-app-op="rollback">${ICONS.back}${esc(t('rollback'))}</button>` : ''}
    ${hubActive ? `<button class="btn" type="button" data-app-op="stop">${ICONS.stop}${esc(t('stop'))}</button>` : ''}
    ${running ? `<button class="btn" type="button" data-app-op="restart">${ICONS.refresh}${esc(t('restart'))}</button>` : ''}
    ${primaryBtn}`;

  let body = '';
  if (state.appTab === 'overview') body = renderAppOverviewTab(app);
  else if (state.appTab === 'logs') body = renderAppLogsTab();
  else if (state.appTab === 'env') body = renderAppEnvTab(app);
  else if (state.appTab === 'releases') body = renderAppReleasesTab(app);

  return renderPageLayout(
    renderPageHead(trail, '', actions, `${statusBadge(app)}${entryModeBadge(app)}`),
    body,
    tabsHtml,
  );
}

function renderAppOverviewTab(app) {
  const node = state.nodes.find((n) => n.id === app.node_id);
  const activeRel = state.releases.find((r) => r.id === app.active_release);
  const memPct = appMemPct(app);
  const cpuPct = appCpuPct(app);

  return `${renderAppRoutesCard(app)}
    <div class="split-2" data-live-app="${esc(app.name)}">
      <div class="card">
        <div class="card-title" style="margin-bottom:10px">${ICONS.layers}${esc(t('appMetaTitle'))}</div>
        <div class="info-list">
          <div class="info-row"><span class="info-label">${esc(t('lblServer'))}</span><span class="info-value">${node ? `<a href="#/servers/${encodeURIComponent(node.id)}" class="mono">${esc(node.name)}</a>` : esc(app.node_name)}</span></div>
          ${showOwnerBadge(app.owner_username) ? `<div class="info-row"><span class="info-label">${esc(t('lblOwner'))}</span><span class="info-value mono">${esc(app.owner_username)}</span></div>` : ''}
          <div class="info-row"><span class="info-label">${esc(t('lblDeployedBy'))}</span><span class="info-value mono">${esc(app.deployed_by)}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblRelease'))}</span><span class="info-value mono">${esc(app.active_release || '—')}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblSource'))}</span><span class="info-value">${activeRel ? `<span class="badge">${esc(releaseKindLabel(activeRel.kind))}</span>${isBerthImage(activeRel.image) ? `<span class="badge badge-info">${esc(t('localPushBadge'))}</span>` : ''}<span class="mono t2 trunc" title="${esc(activeRel.image)}">${esc(fmtImageDisplay(activeRel.image))}</span>` : '—'}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblHealthcheck'))}</span><span class="info-value mono">${esc(app.health_mode.toUpperCase())}${app.health_mode !== 'none' ? ` :${app.port}` : ''}${app.health_mode === 'http' ? ` ${esc(app.health_path)}` : ''}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblCreatedAt'))}</span><span class="info-value mono t3">${esc(fmtTime(app.created_at))}</span></div>
        </div>
      </div>

      <div class="card">
        <div class="card-title" style="margin-bottom:12px">${ICONS.shield}${esc(t('liveResources'))}</div>
        <div class="meter-stack">
          ${meterHTML('RAM', `${fmtMb(app.live_memory_mb)} / ${fmtMb(app.memory_mb)} MB`, memPct, memTone(memPct), 'ram')}
          ${meterHTML('CPU', `${fmtMb(app.live_cpu_percent)}% / ${fmtMb(app.cpus)}c`, cpuPct, cpuPct > 85 ? 'danger' : cpuPct > 65 ? 'warn' : '', 'cpu')}
        </div>
        <div class="form-divider">${esc(t('sandboxCaps'))}</div>
        <div class="row" style="gap:6px">
          ${node?.runtime_enforced_sandbox ? `<span class="badge badge-ok">${ICONS.shield}${esc(t('sandboxGvisor'))}</span>` : `<span class="badge badge-warn">${ICONS.shield}${esc(t('sandboxRunc'))}</span>`}
          <span class="badge badge-ok">${ICONS.lock}${esc(t('appNetIsolated'))}</span>
          ${app.egress_disabled ? `<span class="badge badge-ok">${ICONS.lock}${esc(t('egressDisabled'))}</span>` : `<span class="badge badge-warn">${ICONS.zap}${esc(t('egressAllowed'))}</span>`}
          ${app.readonly_rootfs ? `<span class="badge badge-ok">${ICONS.lock}${esc(t('readonlyRootfs'))}</span>` : `<span class="badge">${esc(t('rootfsWritable'))}</span>`}
          ${app.persistent_data ? `<span class="badge badge-warn">${ICONS.layers}${esc(t('persistentDataOn'))}</span>` : `<span class="badge badge-ok">${ICONS.lock}${esc(t('persistentDataOff'))}</span>`}
          <span class="badge">${esc(t('lblPids'))} ${app.pids_limit}</span>
        </div>
      </div>
    </div>`;
}

function filteredLogText() {
  const q = state.logFilter.trim().toLowerCase();
  const lines = q ? state.logLines.filter((l) => l.toLowerCase().includes(q)) : state.logLines;
  return lines.length ? lines.join('\n') : t('logEmpty');
}

function renderAppLogsTab() {
  const stCls = state.logStatus === 'live' ? 'ok' : state.logStatus === 'connecting' ? 'warn' : state.logStatus === 'closed' ? 'danger' : 'muted';
  const stLbl = state.logStatus === 'live' ? t('logLive') : state.logStatus === 'connecting' ? t('logConnecting') : state.logStatus === 'closed' ? t('logClosed') : t('stopped');
  const followLbl = state.logFollow ? t('logFollowing') : (state.logUnseen > 0 ? t('logNewLines', { n: state.logUnseen }) : t('logPaused'));

  return `<div class="card">
    <div class="card-head">
      <div class="row">
        <span class="card-title">${ICONS.terminal}${esc(t('logsTitle'))}</span>
        <span class="status-label ${stCls}" id="log-status"><span class="${state.logStatus === 'live' ? 'pulse-dot' : 'dot'}"></span>${esc(stLbl)}</span>
        <span class="mono t3" id="log-count">${esc(t('logLinesFmt', { n: state.logLines.length }))}</span>
      </div>
      <div class="row">
        <label class="search-field" style="max-width:220px;height:29px">${ICONS.search}<input id="log-filter-input" type="search" value="${esc(state.logFilter)}" placeholder="${esc(t('logSearchPh'))}" aria-label="${esc(t('logSearchPh'))}" /></label>
        <button class="btn btn-sm" id="btn-log-follow" type="button" data-log-action="follow">${state.logFollow ? ICONS.pause : ICONS.play}<span>${esc(followLbl)}</span></button>
        <button class="btn btn-sm" id="btn-log-download" type="button" data-log-action="download" ${state.logLines.length ? '' : 'disabled'}>${ICONS.download}<span>${esc(t('logDownload'))}</span></button>
        <button class="btn btn-sm" id="btn-log-clear" type="button" data-log-action="clear" ${state.logLines.length ? '' : 'disabled'}>${ICONS.trash}<span>${esc(t('logClear'))}</span></button>
        <button class="btn btn-sm" id="btn-log-reconnect" type="button" data-log-action="reconnect" ${state.logStatus === 'live' || state.logStatus === 'connecting' ? 'disabled' : ''}>${ICONS.refresh}<span>${esc(t('logReconnect'))}</span></button>
      </div>
    </div>
    <div id="live-log-box" class="log-box log-box-lg">${esc(filteredLogText())}</div>
  </div>`;
}

function renderAppEnvTab(app) {
  const isBulk = state.envMode === 'bulk';
  return `<div class="card">
    <div class="card-head">
      <div>
        <div class="card-title">${ICONS.lock}${esc(t('envTitle'))}</div>
        <div class="card-desc">${esc(t('envHint'))}</div>
      </div>
      <div class="seg" style="width:240px">
        <button class="seg-opt ${!isBulk ? 'active' : ''}" type="button" data-env-mode="single">${esc(t('envModeSingle'))}</button>
        <button class="seg-opt ${isBulk ? 'active' : ''}" type="button" data-env-mode="bulk">${esc(t('envModeBulk'))}</button>
      </div>
    </div>

    <form id="env-form" class="stack" style="margin-bottom:18px">
      ${!isBulk ? `<div class="env-form-single">
        <input id="env-key-in" name="key" class="mono" type="text" placeholder="${esc(t('envKeyPh'))}" aria-label="${esc(t('envKeyPh'))}" autocomplete="off" maxlength="128" required />
        ${renderPasswordInput({ id: 'env-val-in', name: 'value', placeholder: t('envValPh'), autocomplete: 'new-password', maxlength: 32768, required: true })}
        <button class="btn btn-primary" type="submit">${esc(t('envSaveBtn'))}</button>
      </div>` : `<div class="stack">
        <textarea id="env-bulk-in" name="bulk" rows="5" placeholder="${esc(t('envBulkPh'))}" aria-label="KEY=VALUE" required></textarea>
        <div class="row between">
          <span class="field-hint">KEY=VALUE</span>
          <button class="btn btn-primary" type="submit">${esc(t('envSaveBtn'))}</button>
        </div>
      </div>`}
      ${app.status === 'running' ? renderSwitch('restart', state.envRestart, t('envRestartToggle'), '', 'env-restart-chk') : ''}
    </form>

    ${!state.appDetailsLoaded
      ? `<div class="t3" style="padding:10px 0">${esc(t('loadingData'))}</div>`
      : state.envEntries.length === 0
        ? `<div class="t3" style="padding:10px 0">${esc(t('envEmpty'))}</div>`
      : `<div>${state.envEntries.map((entry) => `<div class="env-row">
        <div>
          <div class="mono" style="font-weight:600">${esc(entry.key)}</div>
          ${entry.updated_at ? `<div class="field-hint">${esc(t('envUpdatedAt'))} ${esc(fmtTime(entry.updated_at))}</div>` : ''}
        </div>
        <div class="row nowrap">
          <span class="mono t3">••••••••••••</span>
          <button class="btn btn-sm btn-danger-ghost" type="button" data-unset-key="${esc(entry.key)}">${ICONS.trash}${esc(t('delete'))}</button>
        </div>
      </div>`).join('')}</div>`}
  </div>`;
}

function renderAppReleasesTab(app) {
  if (!state.appDetailsLoaded) {
    return `<div class="card"><div class="empty"><div class="empty-title t2">${esc(t('loadingData'))}</div></div></div>`;
  }
  if (!state.releases.length) return `<div class="card">${renderEmpty(ICONS.terminal, t('noReleases'), '')}</div>`;
  return `<div class="card">
    ${state.releases.map((r) => {
      const active = r.id === app.active_release;
      const failed = r.status === 'failed';
      const pruned = !active && !failed && r.image_cached === false;
      const badge = active ? `<span class="badge badge-ok">${esc(t('relActive'))}</span>`
        : failed ? `<span class="badge badge-danger">${esc(t('relFailed'))}</span>` : `<span class="badge">${esc(t('relHistory'))}</span>`;
      const rollbackBtn = !active && !failed
        ? (pruned
          ? `<button class="btn btn-sm" type="button" disabled title="${esc(t('relPrunedHint'))}">${ICONS.back}${esc(t('rollback'))}</button>`
          : `<button class="btn btn-sm" type="button" data-rollback-id="${esc(r.id)}">${ICONS.back}${esc(t('rollback'))}</button>`)
        : '';
      return `<div class="release-row">
        <div>
          <div class="row" style="gap:7px">
            <span class="mono" style="font-weight:650">${esc(r.id)}</span>
            ${badge}
            <span class="badge">${esc(releaseKindLabel(r.kind))}</span>
            ${isBerthImage(r.image) ? `<span class="badge badge-info">${esc(t('localPushBadge'))}</span>` : ''}
            ${pruned ? `<span class="badge badge-warn" title="${esc(t('relPrunedHint'))}">${esc(t('relPruned'))}</span>` : ''}
            ${r.duration_ms ? `<span class="mono t3">${(r.duration_ms / 1000).toFixed(1)}s</span>` : ''}
          </div>
          <div class="field-hint mono" style="margin-top:3px" title="${esc(r.image)}">${esc(fmtImageDisplay(r.image))} · ${esc(fmtTime(r.created_at))}</div>
        </div>
        <div class="row">
          <button class="btn btn-sm" type="button" data-view-rel-log="${esc(r.id)}">${ICONS.terminal}${esc(t('viewDeployLog'))}</button>
          ${rollbackBtn}
        </div>
      </div>`;
    }).join('')}
  </div>`;
}

// ---------------------------------------------------------------------------
// 3. Servers
// ---------------------------------------------------------------------------

export function renderServers() {
  if (state.selectedNode) return renderServerDetail(state.selectedNode);
  const admin = isAdmin();
  return renderPageLayout(
    renderPageHead(
      `<h1 class="page-h1">${esc(t('navServers'))}</h1>`,
      t('serversSub'),
      admin ? `<button class="btn btn-primary" type="button" data-add-node>${ICONS.plus}${esc(t('addServer'))}</button>` : '',
      `<span class="card-count">${state.nodes.filter((n) => n.online).length}/${state.nodes.length}</span>`,
    ),
    state.nodes.length === 0
      ? `<div class="card">${renderEmpty(ICONS.server, t('noServersTitle'), t('noServersDesc'), admin ? `<button class="btn btn-primary" type="button" data-add-node>${ICONS.plus}${esc(t('addServer'))}</button>` : '')}</div>`
      : `<div class="cards-grid">${state.nodes.map((node) => {
        const pct = node.total_memory_mb ? Math.min(100, Math.round((node.used_memory_mb / node.total_memory_mb) * 100)) : 0;
        const sandboxBadge = node.configured_runtime
          ? (node.runtime_enforced_sandbox
            ? `<span class="badge badge-ok">${ICONS.shield}${esc(t('sandboxGvisor'))}</span>`
            : `<span class="badge badge-warn">${ICONS.shield}${esc(t('sandboxRunc'))}</span>`)
          : '';
        const drainBadge = node.accepting_deploys === false
          ? `<span class="badge badge-warn">${ICONS.pause}${esc(t('drainingBadge'))}</span>`
          : '';
        const tunnelBadge = node.online && node.tunnel_connected === false
          ? `<span class="badge badge-warn">${ICONS.alert}${esc(t('tunnelDown'))}</span>`
          : '';
        return `<div class="app-card" role="link" tabindex="0" data-open-node="${esc(node.id)}" data-live-node="${esc(node.id)}">
          <div class="app-card-top">
            <div style="min-width:0;flex:1">
              <div class="row" style="gap:7px">
                <span class="app-name trunc">${esc(node.name)}</span>
                <span class="status-label ${node.online ? 'ok' : 'danger'}"><span class="${node.online ? 'pulse-dot' : 'dot'}"></span>${esc(node.online ? t('online') : t('offline'))}</span>
                ${drainBadge}
                ${sandboxBadge}
                ${tunnelBadge}
              </div>
              <div class="app-meta">
                <span>${esc(node.region)}</span>
                <span class="dot-sep">·</span>
                <span class="mono">${esc(fmtNodePlatform(node))}</span>
                <span class="dot-sep">·</span>
                <span class="mono">Docker ${esc(node.docker_version || '—')}</span>
              </div>
            </div>
          </div>
          <div class="meter-stack">
            ${meterHTML('RAM', `${fmtMem(node.used_memory_mb)} / ${fmtMem(node.total_memory_mb)}`, pct, memTone(pct), 'node-ram')}
          </div>
          <div class="row between t3" style="font-size:12px">
            <span class="mono">${node.cpu_cores} CPU · ${esc(t('appCountFmt', { n: node.app_count }))}</span>
            <span>${esc(node.online ? t('online') : (node.last_seen_at ? fmtRel(node.last_seen_at) : t('awaitingFirstConnect')))}</span>
          </div>
        </div>`;
      }).join('')}</div>`,
  );
}

function renderServerDetail(node) {
  const pct = node.total_memory_mb ? Math.min(100, Math.round((node.used_memory_mb / node.total_memory_mb) * 100)) : 0;
  const serverApps = state.apps.filter((a) => a.node_id === node.id).sort((a, b) => statusRank(a) - statusRank(b));
  const trail = `<nav class="title-trail"><a class="trail-link" href="#/servers">${esc(t('navServers'))}</a><span class="trail-sep">/</span><h1 class="page-h1">${esc(node.name)}</h1></nav>`;
  const hasApps = node.app_count > 0 || serverApps.length > 0;
  const appCnt = Math.max(Number(node.app_count) || 0, serverApps.length);
  const maxImgLabel = node.max_image_size_mb > 0 ? `${node.max_image_size_mb} MiB` : t('unlimited');
  const policyTrust = classifyImagePolicy(node.allowed_images);
  const policyValueHtml = policyTrust === 'local_only'
    ? `<span class="badge badge-ok">${esc(t('imagePolicyLocalOnly'))}</span>`
    : policyTrust === 'curated_trusted'
      ? `<span class="badge badge-ok">${esc(t('imagePolicyTrusted'))}</span><span class="mono t3 trunc" style="font-size:11.5px" title="${esc(fmtImagePolicy(node.allowed_images))}">${esc(fmtImagePolicy(node.allowed_images))}</span>`
      : `<span class="badge badge-warn">${esc(t('imagePolicyCustom'))}</span><span class="mono t2 trunc" style="font-size:11.5px" title="${esc(fmtImagePolicy(node.allowed_images))}">${esc(fmtImagePolicy(node.allowed_images))}</span>`;

  const admin = isAdmin();
  return renderPageLayout(
    renderPageHead(
      trail, '',
      admin
        ? `<button class="btn btn-danger-ghost" type="button" data-del-node="${esc(node.id)}" ${hasApps ? `disabled title="${esc(t('delNodeHasApps', { n: appCnt }))}"` : ''}>${ICONS.trash}${esc(t('delete'))}</button>
       <span class="action-sep"></span>
       <button class="btn" type="button" data-edit-node="${esc(node.id)}">${ICONS.edit}${esc(t('edit'))}</button>
       <button class="btn ${node.online ? '' : 'btn-primary'}" type="button" data-rotate-node-token="${esc(node.id)}">${ICONS.key}${esc(t('joinCommandBtn'))}</button>`
        : '',
      `<span class="status-label ${node.online ? 'ok' : 'danger'}"><span class="${node.online ? 'pulse-dot' : 'dot'}"></span>${esc(node.online ? t('online') : t('offline'))}</span>
       ${node.accepting_deploys === false ? `<span class="badge badge-warn">${ICONS.pause}${esc(t('drainingBadge'))}</span>` : ''}
       ${node.online && node.tunnel_connected === false ? `<span class="badge badge-warn">${ICONS.alert}${esc(t('tunnelDown'))}</span>` : ''}`,
    ),
    `${!node.online ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(t('serverOfflineHint'))}</span></div></div>` : ''}
    ${node.accepting_deploys === false ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.pause}<span>${esc(t('riskNodeDraining'))}</span></div></div>` : ''}
    ${node.online && node.tunnel_connected === false ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(t('riskNodeTunnelDown'))}</span></div></div>` : ''}
    ${node.configured_runtime && !node.runtime_enforced_sandbox ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.shield}<span>${esc(t('riskNodeRunc'))}</span></div></div>` : ''}
    ${policyTrust === 'custom_or_wildcard' ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(t('riskNodeCustomRegistry'))}</span></div></div>` : ''}
    <div class="split-2" data-live-node="${esc(node.id)}" style="margin-bottom:18px">
      <div class="card">
        <div class="card-title" style="margin-bottom:10px">${ICONS.server}${esc(t('lblHostInfo'))}</div>
        <div class="info-list">
          <div class="info-row"><span class="info-label">${esc(t('lblPlatform'))}</span><span class="info-value mono">${esc(fmtNodePlatform(node))}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblRuntime'))}</span><span class="info-value mono">${esc(node.configured_runtime || '—')}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblDocker'))}</span><span class="info-value mono">${esc(node.docker_version || '—')}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblLocalPush'))}</span><span class="info-value"><span class="badge badge-info">${esc(t('localPushSupported'))}</span></span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblImagePolicy'))}</span><span class="info-value">${policyValueHtml}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblMaxImageSize'))}</span><span class="info-value mono">${esc(maxImgLabel)}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblRegionMeta'))}</span><span class="info-value">${esc(node.region)}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblLastSeen'))}</span><span class="info-value mono t3">${esc(fmtTime(node.last_seen_at))}</span></div>
        </div>
      </div>
      <div class="card">
        <div class="card-title" style="margin-bottom:12px">${ICONS.shield}CPU & RAM</div>
        <div class="meter-stack">
          ${meterHTML('RAM', `${fmtMem(node.used_memory_mb)} / ${fmtMem(node.total_memory_mb)}`, pct, memTone(pct), 'node-ram')}
        </div>
        <div class="row" style="margin-top:14px">
          <span class="badge mono">${node.cpu_cores} CPU</span>
          <span class="badge">${esc(t('appCountFmt', { n: serverApps.length }))}</span>
          ${node.runtime_enforced_sandbox ? `<span class="badge badge-ok">${ICONS.shield}${esc(t('sandboxGvisor'))}</span>` : ''}
        </div>
      </div>
    </div>

    <div class="row between" style="margin-bottom:12px">
      <div class="card-title">${esc(t('serverAppsTitle'))} <span class="card-count">${serverApps.length}</span></div>
    </div>
    ${serverApps.length === 0
      ? `<div class="card">${renderEmpty(ICONS.apps, t('noAppsTitle'), t('noAppsDesc'))}</div>`
      : `<div class="cards-grid">${serverApps.map(renderAppCard).join('')}</div>`}`,
  );
}

// ---------------------------------------------------------------------------
// 4. AI Agents (Access Keys + Connect Guide + Emergency Stop)
// ---------------------------------------------------------------------------

export function renderAgents() {
  const active = state.agents.filter((a) => !a.revoked);
  const revoked = state.agents.filter((a) => a.revoked);

  return renderPageLayout(
    renderPageHead(
      `<h1 class="page-h1">${esc(t('navAgents'))}</h1>`,
      t('agentsSub'),
      `<button class="btn btn-primary" type="button" data-add-agent>${ICONS.plus}${esc(t('addAgent'))}</button>`,
      `<span class="card-count">${active.length}</span>`,
    ),
    `${active.length === 0
      ? `<div class="card">${renderEmpty(ICONS.bot, t('noAgentsTitle'), t('noAgentsDesc'), `<button class="btn btn-primary" type="button" data-add-agent>${ICONS.plus}${esc(t('addAgent'))}</button>`)}</div>`
      : active.map((ag) => {
        const g = ag.guardrails || {};
        const isRead = ag.access === 'read';
        const scopeLabel = isRead ? t('levelRead') : t('levelFull');
        const cleanAgentNodes = (ag.allowed_nodes || []).filter((n) => n !== '(none)');
        const srvText = !ag.allowed_nodes?.length
          ? t('serversAllBadge')
          : (cleanAgentNodes.length > 0 ? cleanAgentNodes.join(', ') : t('noAllowedServersShort'));
        const runningByAgent = state.apps.filter((a) => a.agent_key_id === ag.id && a.status === 'running').length;
        return `<div class="agent-card">
          <div class="agent-top">
            <div style="min-width:0;flex:1">
              <div class="row" style="gap:8px">
                <span class="agent-name">${esc(ag.name)}</span>
                <span class="badge ${isRead ? '' : 'badge-accent'}">${esc(scopeLabel)}</span>
                ${showOwnerBadge(ag.owner_username) ? `<span class="badge">${ICONS.users}${esc(ag.owner_username)}</span>` : ''}
                ${!isRead ? (g.require_readonly_rootfs ? `<span class="badge badge-ok">${ICONS.shield}${esc(t('badgeReadonlyEnforced'))}</span>` : `<span class="badge">${esc(t('rootfsWritable'))}</span>`) : ''}
                ${!isRead ? (g.allow_egress ? `<span class="badge badge-warn">${ICONS.zap}${esc(t('badgeEgressAllowed'))}</span>` : `<span class="badge badge-ok">${ICONS.lock}${esc(t('egressDisabled'))}</span>`) : ''}
                ${!isRead && g.allow_persistent_data ? `<span class="badge badge-warn">${ICONS.layers}${esc(t('badgePersistentData'))}</span>` : ''}
                ${!isRead && g.allow_public_ports ? `<span class="badge badge-warn">${ICONS.plug}${esc(t('badgePublicPorts'))}</span>` : ''}
              </div>
              <div class="app-meta">
                <span class="mono">${esc(ag.prefix)}…</span>
                <span class="dot-sep">·</span>
                <span>${ICONS.server} ${esc(srvText)}</span>
              </div>
            </div>
            <div class="row">
              <button class="btn btn-sm btn-primary" type="button" data-view-agent-key="${esc(ag.id)}">${ICONS.key}${esc(t('connectGuideBtn'))}</button>
              <button class="btn btn-sm" type="button" data-edit-agent="${esc(ag.id)}">${ICONS.edit}${esc(t('edit'))}</button>
              ${runningByAgent > 0 ? `<button class="btn btn-sm btn-danger" type="button" data-stop-agent-apps="${esc(ag.id)}">${ICONS.stop}${esc(t('stopAllAppsBtn'))} (${runningByAgent})</button>` : ''}
              <button class="btn btn-sm btn-danger-ghost" type="button" data-revoke-agent="${esc(ag.id)}">${ICONS.trash}${esc(t('revokeBtn'))}</button>
            </div>
          </div>
          <div class="agent-facts">
            ${!isRead ? `<span>${esc(t('quotaApps'))} <strong class="mono">${ag.app_count} / ${g.max_apps ?? 0}</strong></span>
            <span>${esc(t('quotaMem'))} <strong class="mono">${fmtMem(ag.allocated_memory_mb)} / ${fmtMem(g.max_total_memory_mb || 0)}</strong></span>
            <span>CPU <strong>${g.max_cpus || 0}c</strong></span>` : ''}
            <span>${esc(t('lastUsed'))} <strong>${esc(fmtRel(ag.last_used_at))}</strong></span>
            <span>${esc(t('expiryLabel'))} <strong>${esc(fmtExpiry(ag.expires_at))}</strong></span>
          </div>
        </div>`;
      }).join('')}
    ${revoked.length ? `<details class="advanced">
      <summary><span>${esc(t('revokedKeys'))}</span><span class="card-count">${revoked.length}</span></summary>
      <div class="advanced-body">
        ${revoked.map((a) => `<div class="env-row">
          <span class="row"><strong>${esc(a.name)}</strong><span class="badge badge-danger">${esc(t('revoked'))}</span></span>
          <span class="mono t3">${esc(a.prefix)}… · ${esc(fmtTime(a.created_at))}</span>
        </div>`).join('')}
      </div>
    </details>` : ''}`,
  );
}

// ---------------------------------------------------------------------------
// 5. Network & Gateway (Wildcard Domain + Collision-Free Port Pool + Proxy Config)
// ---------------------------------------------------------------------------

export function renderNetworkAdvancedSummary(draft) {
  const scheme = draft.gateway_public_scheme === 'http' ? 'HTTP' : 'HTTPS';
  const defPort = scheme === 'HTTP' ? 80 : 443;
  const port = Number(draft.gateway_public_port) || defPort;
  const poolStart = Number(draft.port_pool_start) || 20000;
  const poolEnd = Number(draft.port_pool_end) || 29999;
  return `${scheme} · :${port} · ${poolStart}–${poolEnd}`;
}

export function renderNetworkPreviewBox(draft) {
  const base = (draft.base_domain || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^\.+|\.+$/g, '');
  const scheme = draft.gateway_public_scheme === 'http' ? 'http' : 'https';
  const port = Number(draft.gateway_public_port) || 0;
  const host = (draft.gateway_public_host || '').trim() || base;
  const poolStart = Number(draft.port_pool_start) || 20000;
  const poolEnd = Number(draft.port_pool_end) || 29999;
  const listen = state.settings.gateway_listen || '127.0.0.1:8082';

  if (!base && !host) {
    return `<div class="preview-banner is-warn"><span class="preview-banner-label">${esc(t('lblLivePreview'))}</span><span class="t2">${esc(t('previewEmpty'))}</span></div>`;
  }
  const domainUrl = base ? formatPublicUrl(scheme, `my-app.${base}`, port) : '';
  const wildcard = base ? `*.${base}` : '';
  const portSample = host ? `${formatPortUrl('tcp', host, poolStart)} (:${poolStart}–${poolEnd})` : '';

  return `<div class="preview-banner">
    <span class="preview-banner-label">${esc(t('lblLivePreview'))}</span>
    ${domainUrl ? `<div class="row between"><span class="t2">${esc(t('previewDomainSample'))}</span><span class="mono" style="font-weight:600">${esc(domainUrl)}</span></div>` : ''}
    ${wildcard ? `<div class="row between"><span class="t2">${esc(t('previewProxyRule'))}</span><span class="mono">${esc(wildcard)} → ${esc(listen)}</span></div>` : ''}
    ${portSample ? `<div class="row between"><span class="t2">${esc(t('previewPortSample'))}</span><span class="mono" style="font-weight:600">${esc(portSample)}</span></div>` : ''}
  </div>`;
}

export function renderEdgeProxyCardHtml(draft) {
  const base = (draft.base_domain || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^\.+|\.+$/g, '');
  const hasDomain = Boolean(base);
  const listen = state.settings.gateway_listen || '127.0.0.1:8082';
  const merged = {
    ...state.settings,
    ...draft,
    base_domain: base,
  };
  return `<div class="card-head">
    <div>
      <div class="card-title">${ICONS.fileCode}${esc(t('edgeProxyTitle'))}</div>
      <div class="card-desc">${esc(t('edgeProxyDesc', { listen }))}</div>
    </div>
    ${hasDomain ? `<div class="seg" style="width:300px">
      <button type="button" class="seg-opt ${state.proxyTab === 'nginx' ? 'active' : ''}" data-proxy-tab="nginx">Nginx</button>
      <button type="button" class="seg-opt ${state.proxyTab === 'caddy' ? 'active' : ''}" data-proxy-tab="caddy">Caddy</button>
      <button type="button" class="seg-opt ${state.proxyTab === 'cloudflare' ? 'active' : ''}" data-proxy-tab="cloudflare">Cloudflare</button>
    </div>` : ''}
  </div>
  ${hasDomain
    ? preBox(generateEdgeProxyConfig(state.proxyTab, merged))
    : `<div class="t3" style="padding:8px 0">${esc(t('edgeProxyNeedDomain'))}</div>`}`;
}

export function renderNetwork() {
  const s = state.settings || {};
  const scheme = s.gateway_public_scheme === 'http' ? 'http' : 'https';
  const defaultPort = scheme === 'http' ? 80 : 443;
  const publicPort = Number(s.gateway_public_port) || 0;
  const poolStart = Number(s.port_pool_start) || 20000;
  const poolEnd = Number(s.port_pool_end) || 29999;
  const nonDefaultAdv = scheme === 'http' || publicPort > 0 || poolStart !== 20000 || poolEnd !== 29999;
  const allRoutes = Array.isArray(state.routes) ? state.routes : [];
  if (state.networkFilterApp !== 'all' && !state.apps.some((a) => a.name === state.networkFilterApp)) {
    state.networkFilterApp = 'all';
  }
  const filteredApps = (state.networkFilterApp === 'all'
    ? state.apps
    : state.apps.filter((a) => a.name === state.networkFilterApp)
  ).slice().sort((a, b) => a.name.localeCompare(b.name));
  const visibleRouteCount = state.networkFilterApp === 'all'
    ? allRoutes.length
    : allRoutes.filter((r) => r.app_name === state.networkFilterApp).length;

  return renderPageLayout(
    renderPageHead(
      `<h1 class="page-h1">${esc(t('navNetwork'))}</h1>`,
      t('networkSub'),
    ),
    `<form id="network-form">
      <div class="card" style="margin-bottom:14px">
        <div class="card-head">
          <div>
            <div class="card-title">${ICONS.globe}${esc(t('netPrimaryTitle'))}</div>
            <div class="card-desc">${esc(t('netPrimaryDesc'))}</div>
          </div>
        </div>
        <div class="grid-2" style="margin-bottom:4px">
          <div class="field">
            <label class="field-label" for="net-base-domain">${esc(t('lblBaseDomain'))}</label>
            <div class="domain-composer">
              <span class="app-tok">&lt;app&gt;.</span>
              <input id="net-base-domain" name="base_domain" class="mono" type="text" value="${esc(s.base_domain || '')}" placeholder="${esc(t('phBaseDomain'))}" maxlength="200" />
            </div>
            <div class="field-hint">${esc(t('hintBaseDomain'))}</div>
          </div>
          <div class="field">
            <label class="field-label" for="net-public-host">${esc(t('lblGatewayPublicHost'))}</label>
            <input id="net-public-host" name="gateway_public_host" class="mono" type="text" value="${esc(s.gateway_public_host || '')}" placeholder="${esc(t('phGatewayPublicHost'))}" maxlength="253" />
            <div class="field-hint">${esc(t('hintGatewayPublicHost'))}</div>
          </div>
        </div>

        <details class="advanced" id="net-advanced-details" ${nonDefaultAdv ? 'open' : ''}>
          <summary><span>${esc(t('netAdvancedTitle'))}</span><span class="mono t3" id="net-advanced-summary" style="margin-left:auto">${esc(renderNetworkAdvancedSummary(s))}</span></summary>
          <div class="advanced-body">
            <div class="grid-2">
              <div class="field">
                <span class="field-label">${esc(t('lblPublicScheme'))}</span>
                <input type="hidden" name="gateway_public_scheme" id="net-scheme-input" value="${scheme}" />
                <div class="seg">
                  <button type="button" class="seg-opt ${scheme === 'https' ? 'active' : ''}" data-net-scheme="https">HTTPS</button>
                  <button type="button" class="seg-opt ${scheme === 'http' ? 'active' : ''}" data-net-scheme="http">HTTP</button>
                </div>
              </div>
              <div class="field">
                <label class="field-label" id="net-public-port-label" for="net-public-port">${esc(t('lblPublicPort', { port: defaultPort }))}</label>
                <input id="net-public-port" name="gateway_public_port" class="mono" type="number" min="1" max="65535" value="${publicPort || ''}" placeholder="${defaultPort}" />
              </div>
            </div>
            <div class="field" style="margin-bottom:0">
              <label class="field-label" for="net-pool-start">${esc(t('lblPortPool'))}</label>
              <div class="grid-2" style="margin-bottom:0">
                <input id="net-pool-start" name="port_pool_start" class="mono" type="number" min="1024" max="65535" value="${poolStart}" placeholder="${esc(t('lblPortPoolStart'))}" aria-label="${esc(t('lblPortPoolStart'))}" required />
                <input id="net-pool-end" name="port_pool_end" class="mono" type="number" min="1024" max="65535" value="${poolEnd}" placeholder="${esc(t('lblPortPoolEnd'))}" aria-label="${esc(t('lblPortPoolEnd'))}" required />
              </div>
              <div class="field-hint">${esc(t('hintPortPool'))}</div>
            </div>
          </div>
        </details>
      </div>

      <div class="net-save-bar">
        <div id="network-preview-wrap" style="flex:1;min-width:240px">${renderNetworkPreviewBox(s)}</div>
        <button class="btn btn-primary" type="submit">${esc(t('netSaveBtn'))}</button>
      </div>
    </form>

    <div class="card" style="margin-bottom:16px">
      <div class="card-head">
        <div>
          <div class="card-title">${ICONS.plug}${esc(t('routesTitle'))} <span class="card-count">${visibleRouteCount}</span></div>
          <div class="card-desc">${esc(t('routesDesc'))}</div>
        </div>
        ${state.apps.length > 0 ? `<div class="row nowrap">
          <select id="network-filter-app" aria-label="${esc(t('routeAllApps'))}" style="width:auto;min-width:140px;height:32px;font-size:12.2px">
            <option value="all">${esc(t('routeAllApps'))}</option>
            ${state.apps.map((a) => `<option value="${esc(a.name)}" ${state.networkFilterApp === a.name ? 'selected' : ''}>${esc(a.name)}</option>`).join('')}
          </select>
        </div>` : ''}
      </div>
      ${state.apps.length === 0
        ? `<div class="t3" style="padding:10px 0">${esc(t('routeNeedApps'))}</div>`
        : filteredApps.map((app) => {
          const appRoutes = allRoutes.filter((r) => r.app_name === app.name);
          return `<div class="route-app-group">
            <div class="route-app-head">
              <div class="row" style="gap:8px;min-width:0">
                <a href="#/apps/${encodeURIComponent(app.name)}" class="mono" style="font-weight:700;font-size:13.5px">${esc(app.name)}</a>
                ${statusBadge(app)}
                <span class="badge">${ICONS.server}${esc(app.node_name)}</span>
                <span class="badge ${appRoutes.length ? 'badge-accent' : ''}">${esc(appRoutes.length ? t('routeCountBadge', { n: appRoutes.length }) : t('routeInternalOnly'))}</span>
              </div>
            </div>
            <div class="route-app-body">
              ${appRoutes.length === 0
                ? `<div class="route-app-empty">${ICONS.lock}<span>${esc(t('routeAppNoRoutesReadonly'))}</span></div>`
                : appRoutes.map((r) => renderRouteRow(r, true)).join('')}
            </div>
          </div>`;
        }).join('')}
    </div>

    <div class="card" id="edge-proxy-wrap">${renderEdgeProxyCardHtml(s)}</div>`,
  );
}

// ---------------------------------------------------------------------------
// 6. Activity Audit Log
// ---------------------------------------------------------------------------

export function renderActivityRow(entry) {
  const meta = activityMeta(entry);
  return `<div class="activity-row">
    <span class="activity-pip cat-${esc(meta.cat)}"></span>
    <div class="activity-main">
      <div class="activity-title"><strong>${esc(meta.label)}</strong><span class="mono t2">${esc(entry.target)}</span></div>
      <div class="activity-sub">
        <span>${esc(entry.actor)}</span>
        ${entry.detail ? `<span class="trunc">${esc(entry.detail)}</span>` : ''}
        ${entry.remote_ip ? `<span class="mono">${esc(entry.remote_ip)}</span>` : ''}
      </div>
    </div>
    <time class="activity-time mono" title="${esc(fmtTime(entry.created_at))}">${esc(fmtRel(entry.created_at))}</time>
  </div>`;
}

export function filteredAudit() {
  const q = state.activityQuery.trim().toLowerCase();
  return state.audit.filter((e) => {
    const meta = activityMeta(e);
    if (state.activityFilter !== 'all' && meta.cat !== state.activityFilter) return false;
    if (!q) return true;
    return [meta.label, e.action, e.target, e.detail, e.actor].some((v) => String(v || '').toLowerCase().includes(q));
  });
}

export function renderActivityListHtml() {
  const list = filteredAudit();
  const rows = list.slice(0, state.activityLimit);
  if (!state.audit.length) return renderEmpty(ICONS.activity, t('noActivity'), '');
  if (!list.length) return renderEmpty(ICONS.filter, t('noMatchingActivity'), '', `<button class="btn btn-sm" type="button" data-clear-activity>${esc(t('clearFilters'))}</button>`);
  return `<div>${rows.map(renderActivityRow).join('')}</div>
    <div class="row between" style="margin-top:12px;padding-top:10px;border-top:1px solid var(--border)">
      <span class="t3" style="font-size:12px">${esc(t('activityShownFmt', { n: rows.length, t: list.length }))}</span>
      ${list.length > rows.length ? `<button class="btn btn-sm" type="button" data-load-more>${esc(t('activityLoadMore'))}</button>` : ''}
    </div>`;
}

export function renderActivity() {
  const filters = [
    ['all', t('activityAll')], ['deploy', t('activityDeploy')], ['apps', t('activityApps')],
    ['agents', t('activityAgents')], ['servers', t('activityServers')], ['security', t('activitySecurity')],
  ];
  const toolbar = state.audit.length === 0 ? '' : `<div class="toolbar">
    <label class="search-field">${ICONS.search}<input id="activity-search" type="search" value="${esc(state.activityQuery)}" placeholder="${esc(t('activitySearchPh'))}" aria-label="${esc(t('activitySearchPh'))}" /></label>
    <div class="chip-group">${filters.map(([v, lbl]) => `<button class="chip ${state.activityFilter === v ? 'active' : ''}" type="button" data-activity-filter="${v}">${esc(lbl)}</button>`).join('')}</div>
  </div>`;

  return renderPageLayout(
    renderPageHead(`<h1 class="page-h1">${esc(t('navActivity'))}</h1>`, t('activitySub')),
    `<div class="card"><div id="activity-list">${renderActivityListHtml()}</div></div>`,
    toolbar,
  );
}

// ---------------------------------------------------------------------------
// 7. Users (Admin Only — Multi-User Quotas & Server Allowlists)
// ---------------------------------------------------------------------------

function renderUserGuardrailBadges(g) {
  return [
    g.require_readonly_rootfs
      ? `<span class="badge badge-ok">${esc(t('badgeReadonlyEnforced'))}</span>`
      : `<span class="badge">${esc(t('rootfsWritable'))}</span>`,
    g.allow_egress
      ? `<span class="badge badge-warn">${esc(t('badgeEgressAllowed'))}</span>`
      : `<span class="badge badge-ok">${esc(t('egressDisabled'))}</span>`,
    g.allow_persistent_data ? `<span class="badge badge-warn">${esc(t('badgePersistentData'))}</span>` : '',
    g.allow_public_ports ? `<span class="badge badge-warn">${esc(t('badgePublicPorts'))}</span>` : '',
  ].filter(Boolean).join('');
}

export function renderUsers() {
  const users = [...state.users].sort((a, b) => {
    if (a.role !== b.role) return a.role === 'admin' ? -1 : 1;
    return a.username.localeCompare(b.username);
  });
  const activeAdmins = users.filter((u) => u.role === 'admin' && !u.disabled).length;
  const selfId = state.identity?.user_id || '';

  return renderPageLayout(
    renderPageHead(
      `<h1 class="page-h1">${esc(t('navUsers'))}</h1>`,
      t('usersSub'),
      `<button class="btn btn-primary" type="button" data-add-user>${ICONS.plus}${esc(t('addUser'))}</button>`,
      `<span class="card-count">${users.length}</span>`,
    ),
    users.length === 0
      ? `<div class="card">${renderEmpty(ICONS.users, t('noUsersTitle'), t('noUsersDesc'), `<button class="btn btn-primary" type="button" data-add-user>${ICONS.plus}${esc(t('addUser'))}</button>`)}</div>`
      : `<div class="card" style="padding:0"><div class="table-wrap"><table class="data-table">
        <thead>
          <tr>
            <th>${esc(t('colUsername'))}</th>
            <th>${esc(t('colRole'))}</th>
            <th>${esc(t('colStatus'))}</th>
            <th>${esc(t('colServers'))}</th>
            <th>${esc(t('colGuardrails'))}</th>
            <th>${esc(t('colApps'))}</th>
            <th>${esc(t('colKeys'))}</th>
            <th>${esc(t('colLastLogin'))}</th>
            <th style="text-align:right">${esc(t('colActions'))}</th>
          </tr>
        </thead>
        <tbody>
          ${users.map((u) => {
            const isSelf = u.id === selfId;
            const isLastAdmin = u.role === 'admin' && !u.disabled && activeAdmins <= 1;
            const cantDisable = !u.disabled && (isSelf || isLastAdmin);
            const hasApps = Number(u.app_count) > 0;
            const cantDelete = isSelf || isLastAdmin || hasApps;
            const delReason = isSelf || isLastAdmin
              ? t('delUserSelfOrLastAdmin')
              : hasApps
                ? t('delUserHasApps', { n: u.app_count })
                : '';
            const g = u.guardrails || {};
            const cleanNodes = (u.allowed_nodes || []).filter((n) => n !== '(none)');
            const srvText = u.role === 'admin' || !u.allowed_nodes?.length
              ? t('serversAllBadge')
              : (cleanNodes.length > 0 ? cleanNodes.join(', ') : t('noAllowedServersShort'));
            const guardrailHtml = u.role === 'admin'
              ? `<span class="badge badge-accent">${esc(t('userUnrestricted'))}</span>`
              : `<div class="stack" style="gap:4px">
                  <span class="mono t2" style="font-size:11.6px">${esc(g.max_apps ?? 0)} apps · ${esc(fmtMem(g.max_memory_mb || 0))}/app · ${esc(fmtMem(g.max_total_memory_mb || 0))} · ${esc(g.max_cpus ?? 0)}c</span>
                  <div class="row" style="gap:4px">${renderUserGuardrailBadges(g)}</div>
                </div>`;
            return `<tr>
              <td>
                <div class="row nowrap" style="gap:6px">
                  <span class="mono" style="font-weight:650">${esc(u.username)}</span>
                  ${isSelf ? `<span class="badge">${esc(t('youTag'))}</span>` : ''}
                </div>
              </td>
              <td><span class="badge ${u.role === 'admin' ? 'badge-accent' : ''}">${esc(u.role === 'admin' ? t('roleAdmin') : t('roleUser'))}</span></td>
              <td><span class="status-label ${u.disabled ? 'danger' : 'ok'}"><span class="${u.disabled ? 'dot' : 'pulse-dot'}"></span>${esc(u.disabled ? t('userStatusDisabled') : t('userStatusActive'))}</span></td>
              <td class="mono t2" style="font-size:11.8px;max-width:180px"><span class="trunc" style="display:block" title="${esc(srvText)}">${esc(srvText)}</span></td>
              <td>${guardrailHtml}</td>
              <td class="mono">${Number(u.app_count) || 0}</td>
              <td class="mono">${Number(u.key_count) || 0}</td>
              <td class="mono t3" style="font-size:11.6px;white-space:nowrap">${esc(u.last_login_at ? fmtRel(u.last_login_at) : t('neverLoggedIn'))}</td>
              <td style="text-align:right;white-space:nowrap">
                <div class="row nowrap" style="justify-content:flex-end;gap:4px">
                  <button class="btn btn-sm" type="button" data-edit-user="${esc(u.id)}">${ICONS.edit}${esc(t('edit'))}</button>
                  <button class="btn btn-sm" type="button" data-toggle-user-disabled="${esc(u.id)}" ${cantDisable ? `disabled title="${esc(t('disableSelfOrLastAdmin'))}"` : ''}>${esc(u.disabled ? t('enableBtn') : t('disableBtn'))}</button>
                  <button class="btn btn-sm btn-danger-ghost" type="button" data-delete-user="${esc(u.id)}" ${cantDelete ? `disabled title="${esc(delReason)}"` : ''}>${ICONS.trash}${esc(t('delete'))}</button>
                </div>
              </td>
            </tr>`;
          }).join('')}
        </tbody>
      </table></div></div>`,
  );
}
