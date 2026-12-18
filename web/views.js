import { ICONS } from './icons.js';
import {
  state, t, esc, storageGet, effectiveHubOrigin, hasConfiguredHubUrl, modKey,
  fmtMem, fmtBytes, fmtImagePolicy, classifyImagePolicy, fmtNodePlatform,
  nodeDisplayState, nodeStatusRank, nodeMemPct, nodeCpuPct, fmtNodeRam, fmtNodeRamRow, fmtNodeCpu, fmtNodeCpuRow,
  isBerthImage, fmtImageDisplay, fmtTime, fmtRel, fmtExpiry, isAgentExpired, isAgentExpiringSoon,
  statusOf, displayStatusOf, routeEffectiveStatus, statusRank, appAccessAddress, isHttpAddress,
  appMemPct, appCpuPct, fmtAppRam, fmtAppRamRow, fmtAppCpu, fmtAppCpuRow, usageTone, isNoneNodeSentinel,
  activityMeta, releaseKindLabel, parseHubOriginInfo, generateHubProxyConfig, generateAppsProxyConfig,
  formatAppUrlTemplate, parseAppUrlTemplate, readAppUrlSchemePortHint, inferRootDomainForPresets,
  isLoopbackOrigin, localDialAddr,
} from './core.js';
import {
  themeIcon, preBox, renderSwitch, renderSelect, renderPasswordInput, renderEmpty,
  renderSkeletonLines, statusBadge, nodeStatusBadge, renderRouteStatusPill, meterHTML,
} from './ui.js';

function renderEmptyAppsAction() {
  const cls = 'btn btn-primary';
  const hasNetwork = Boolean(state.settings.domain_pattern) && Boolean(state.settings.hub_public_url);
  const hasServer = state.nodes.some((n) => n.online);
  if (!hasNetwork) {
    return `<button class="${cls}" type="button" data-nav="network">${ICONS.globe}${esc(t('navNetwork'))}</button>`;
  }
  if (!hasServer) {
    return `<button class="${cls}" type="button" data-nav="servers">${ICONS.server}${esc(t('navServers'))}</button>`;
  }
  return `<button class="${cls}" type="button" data-nav="agents">${ICONS.bot}${esc(t('navAgents'))}</button>`;
}

function renderPageLayout(headHtml, bodyHtml, stickyExtra = '') {
  const errBanner = state.coreError
    ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(state.coreError)}</span></div><button class="btn btn-sm" type="button" data-retry-load>${esc(t('retry'))}</button></div>`
    : '';
  return `<header class="page-sticky"><div class="page-sticky-inner">${headHtml}${stickyExtra}</div></header>
    <div class="page-body">${errBanner}${bodyHtml}</div>`;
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

// Auth & First-Run Setup

export function renderAuth() {
  const isSetup = !state.initialized;
  const setupDraft = isSetup ? (state.setupDraft || {}) : {};
  const defaultUser = isSetup
    ? (setupDraft.username || 'admin')
    : (storageGet('berth_last_user', '') || 'admin');
  const setupHubUrl = isSetup ? String(setupDraft.hubUrl || '') : '';
  const setupHubLoopback = Boolean(setupHubUrl) && isLoopbackOrigin(setupHubUrl);
  return `<div class="auth-screen">
    <div class="auth-box">
      <div class="row between nowrap auth-top">
        <div class="brand">
          <div class="brand-logo">B</div>
          <div class="min-w-0">
            <div class="brand-name">Berth</div>
            <div class="brand-version mono">v${esc(state.hubVersion)}</div>
          </div>
        </div>
        <div class="row nowrap row-gap-xs">
          <button class="btn btn-ghost btn-icon" data-theme-toggle type="button" title="${esc(t('themeToggle'))}" aria-label="${esc(t('themeToggle'))}">${themeIcon()}</button>
          <button class="btn btn-ghost btn-lang" data-lang-toggle type="button">${state.lang === 'zh' ? 'EN' : '中文'}</button>
        </div>
      </div>

      <div class="auth-heading">
        <h1 class="auth-title">${esc(isSetup ? t('setupTitle') : t('signInTitle'))}</h1>
        <p class="auth-sub">${esc(isSetup ? t('setupDesc') : t('signInDesc'))}</p>
      </div>

      ${state.bootError ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(state.bootError)}</span></div><button class="btn btn-sm" type="button" data-boot-retry>${esc(t('retry'))}</button></div>` : ''}

      <form id="${isSetup ? 'setup-form' : 'login-form'}" ${isSetup ? 'novalidate' : ''}>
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
            maxlength: 256,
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
            maxlength: 256,
            required: true,
          })}
        </div>
        <div class="field">
          <div class="row between nowrap row-gap-xs">
            <label class="field-label" for="setup-hub-url">${esc(t('setupHubUrlLabel'))}</label>
            <button type="button" class="btn btn-sm btn-ghost" data-setup-use-origin>${esc(t('setupUseOrigin'))}</button>
          </div>
          <input id="setup-hub-url" name="hub_public_url" class="mono" type="text" inputmode="url" value="${esc(setupHubUrl)}" placeholder="${esc(t('phHubPublicUrl'))}" maxlength="264" autocomplete="off" required />
          <div class="field-hint">${esc(t('setupHubUrlHint'))}</div>
          <div class="field-hint" id="setup-hub-loopback-hint" ${setupHubLoopback ? '' : 'hidden'}>${esc(t('setupHubLoopbackHint'))}</div>
        </div>` : ''}
        <div class="field-err mb-3" id="auth-error" role="alert" hidden></div>
        <button class="btn btn-primary auth-submit" type="submit">${esc(isSetup ? t('setupBtn') : t('signIn'))}</button>
      </form>
    </div>
  </div>`;
}

// App Shell

export function renderShell() {
  const runningApps = state.apps.filter((a) => displayStatusOf(a) === 'running').length;
  const onlineNodes = state.nodes.filter((n) => n.online).length;
  const activeAgents = state.agents.filter((a) => !a.revoked && !isAgentExpired(a)).length;
  const netConfigured = Boolean(state.settings.domain_pattern) && Boolean(state.settings.hub_public_url);

  const navBtn = (view, icon, label, pill = null, pillId = '', dot = '') =>
    `<button class="nav-btn ${state.view === view ? 'active' : ''}" data-nav="${view}" type="button" aria-current="${state.view === view ? 'page' : 'false'}">
      <span class="nav-left">${icon}<span class="trunc">${esc(label)}</span></span>
      <span class="row nowrap row-gap-xs">${dot}${pill !== null ? `<span class="nav-pill" ${pillId ? `id="${pillId}"` : ''}>${esc(pill)}</span>` : ''}</span>
    </button>`;

  const netDot = `<span id="nav-dot-network">${!state.dataLoaded || netConfigured
    ? ''
    : '<span class="dot dot-warn"></span>'}</span>`;

  const mtab = (view, icon, label) =>
    `<button class="mtab ${state.view === view ? 'active' : ''}" data-nav="${view}" type="button" aria-current="${state.view === view ? 'page' : 'false'}">${icon}<span>${esc(label)}</span></button>`;

  return `<div class="layout">
    <a class="skip-link" href="#main-pane">${esc(t('skipToMain'))}</a>

    <header class="mobile-bar">
      <div class="row nowrap min-w-0">
        <button class="btn btn-ghost btn-icon" id="btn-mobile-nav" type="button" aria-label="${esc(t('menu'))}" aria-controls="sidebar-el" aria-expanded="${state.mobileNavOpen ? 'true' : 'false'}">${ICONS.menu}</button>
        <div class="brand-logo brand-logo-sm">B</div>
        <span class="mobile-title trunc" id="mobile-title-el">Berth</span>
      </div>
      <div class="row nowrap row-gap-xs">
        <button class="btn btn-ghost btn-icon" data-open-cmdk type="button" aria-label="${esc(t('searchHint'))}">${ICONS.search}</button>
        <button class="btn btn-ghost btn-icon" data-theme-toggle type="button" aria-label="${esc(t('themeToggle'))}">${themeIcon()}</button>
        <button class="btn btn-ghost btn-lang" data-lang-toggle type="button">${state.lang === 'zh' ? 'EN' : '中文'}</button>
      </div>
    </header>
    <div class="mobile-backdrop ${state.mobileNavOpen ? 'open' : ''}" id="mobile-backdrop"></div>

    <aside class="sidebar ${state.mobileNavOpen ? 'open' : ''}" id="sidebar-el">
      <div class="sidebar-top">
        <div class="brand">
          <div class="brand-logo">B</div>
          <div class="min-w-0">
            <div class="brand-name">Berth</div>
            <div class="brand-version mono">v${esc(state.identity?.version || state.hubVersion)}</div>
          </div>
        </div>
        <div class="row nowrap row-gap-xs">
          <button class="btn btn-ghost btn-icon" data-theme-toggle type="button" title="${esc(t('themeToggle'))}" aria-label="${esc(t('themeToggle'))}">${themeIcon()}</button>
          <button class="btn btn-ghost btn-lang" data-lang-toggle type="button">${state.lang === 'zh' ? 'EN' : '中文'}</button>
          <button class="btn btn-ghost btn-icon mobile-only" id="btn-close-drawer" type="button" aria-label="${esc(t('close'))}">${ICONS.close}</button>
        </div>
      </div>

      <button class="cmdk-trigger" data-open-cmdk type="button">
        <span class="row nowrap row-gap-sm min-w-0">${ICONS.search}<span class="trunc">${esc(t('searchHint'))}</span></span>
        <span class="kbd">${esc(modKey)}</span>
      </button>

      <div class="nav-section">${esc(t('groupWorkspace'))}</div>
      <nav class="sidebar-nav" aria-label="${esc(t('groupWorkspace'))}">
        ${navBtn('overview', ICONS.overview, t('navOverview'))}
        ${navBtn('apps', ICONS.apps, t('navApps'), `${runningApps}/${state.apps.length}`, 'nav-cnt-apps')}
        ${navBtn('servers', ICONS.server, t('navServers'), `${onlineNodes}/${state.nodes.length}`, 'nav-cnt-servers')}
        ${navBtn('agents', ICONS.bot, t('navAgents'), activeAgents, 'nav-cnt-agents')}
      </nav>

      <div class="nav-section">${esc(t('groupSystem'))}</div>
      <nav class="sidebar-nav" aria-label="${esc(t('groupSystem'))}">
        ${navBtn('network', ICONS.globe, t('navNetwork'), null, '', netDot)}
        ${navBtn('activity', ICONS.activity, t('navActivity'))}
      </nav>

      <div class="sidebar-foot">
        <div class="sidebar-user">
          <span class="sidebar-user-name trunc">${esc(state.identity?.username || 'admin')}</span>
          <span class="badge badge-accent">${esc(t('roleOwner'))}</span>
        </div>
        <div class="live-pill" id="live-status-pill">
          <span class="${state.liveConnected ? 'pulse-dot' : 'pulse-dot-warn'}"></span>
          <span>${esc(state.liveConnected ? t('liveConnected') : t('liveReconnecting'))}</span>
        </div>
        <button class="nav-btn" data-change-password type="button"><span class="nav-left">${ICONS.lock}<span>${esc(t('changePassword'))}</span></span></button>
        <button class="nav-btn" data-logout-all type="button"><span class="nav-left">${ICONS.shield}<span>${esc(t('signOutAll'))}</span></span></button>
        <button class="nav-btn" data-logout type="button"><span class="nav-left">${ICONS.logout}<span>${esc(t('signOut'))}</span></span></button>
      </div>
    </aside>

    <main class="content-wrap" id="main-pane" tabindex="-1"></main>

    <nav class="mobile-tabs" aria-label="${esc(t('navMobileLabel'))}">
      ${mtab('overview', ICONS.overview, t('navOverview'))}
      ${mtab('apps', ICONS.apps, t('navApps'))}
      ${mtab('servers', ICONS.server, t('navServers'))}
      ${mtab('agents', ICONS.bot, t('navAgents'))}
      ${mtab('network', ICONS.globe, t('navNetwork'))}
    </nav>
  </div>`;
}

// 1. Overview (Live Visual Topology + Guided Readiness + Activity)

function renderTopology() {
  const nonRevokedAgents = state.agents.filter((a) => !a.revoked);
  const validAgents = nonRevokedAgents.filter((a) => !isAgentExpired(a));
  const expiredAgents = nonRevokedAgents.length - validAgents.length;
  const expiringAgents = validAgents.filter((a) => isAgentExpiringSoon(a)).length;

  let agentsCls = validAgents.length ? 'is-ready' : '';
  let agentsBadgeCls = validAgents.length ? 'badge-ok' : '';
  let agentsSub = validAgents.length ? t('topoAgentsSub', { n: validAgents.length }) : t('topoAgentsEmpty');
  if (expiredAgents > 0) {
    agentsCls = 'is-warn';
    agentsBadgeCls = 'badge-warn';
    agentsSub = t('topoAgentsExpired', { n: validAgents.length, bad: expiredAgents });
  } else if (expiringAgents > 0) {
    agentsCls = 'is-warn';
    agentsBadgeCls = 'badge-warn';
    agentsSub = t('topoAgentsExpiring', { n: validAgents.length, bad: expiringAgents });
  }

  const onlineNodes = state.nodes.filter((n) => n.online);
  const offlineNodes = state.nodes.filter((n) => nodeDisplayState(n) === 'offline').length;
  const pendingNodes = state.nodes.filter((n) => nodeDisplayState(n) === 'pending').length;
  const tunnelDownNodes = state.nodes.filter((n) => n.online && n.tunnel_connected === false).length;
  const drainingNodes = state.nodes.filter((n) => n.online && n.accepting_deploys === false).length;
  const sandboxLabel = onlineNodes.every((n) => n.runtime_enforced_sandbox)
    ? 'gVisor'
    : onlineNodes.some((n) => n.runtime_enforced_sandbox)
      ? 'gVisor / Docker'
      : 'Docker';

  let serversCls = 'is-warn';
  let serversBadgeCls = 'badge-warn';
  let serversSub = t('topoServersEmpty');
  if (state.nodes.length > 0) {
    if (onlineNodes.length === 0) {
      if (offlineNodes === 0 && pendingNodes > 0) {
        serversSub = t('topoServersAllPending', { total: state.nodes.length });
      } else {
        serversCls = 'is-danger';
        serversBadgeCls = 'badge-danger';
        serversSub = t('topoServersNoneOnline', { total: state.nodes.length });
      }
    } else if (tunnelDownNodes > 0) {
      serversSub = t('topoServersTunnelDown', { on: onlineNodes.length, total: state.nodes.length, bad: tunnelDownNodes });
    } else if (offlineNodes > 0) {
      serversSub = t('topoServersOffline', { on: onlineNodes.length, total: state.nodes.length, bad: offlineNodes });
    } else if (pendingNodes > 0) {
      serversSub = t('topoServersPending', { on: onlineNodes.length, total: state.nodes.length, pending: pendingNodes });
    } else if (drainingNodes > 0) {
      serversSub = t('topoServersDraining', { on: onlineNodes.length, total: state.nodes.length, bad: drainingNodes });
    } else {
      serversCls = 'is-ready';
      serversBadgeCls = 'badge-ok';
      serversSub = t('topoServersSub', { on: onlineNodes.length, total: state.nodes.length, sandbox: sandboxLabel });
    }
  }

  const runningApps = state.apps.filter((a) => displayStatusOf(a) === 'running');
  const brokenApps = state.apps.filter((a) => ['oom', 'error'].includes(statusOf(a))).length;
  const unreachableApps = state.apps.filter((a) => displayStatusOf(a) === 'host_offline').length;
  let appsCls = runningApps.length ? 'is-ready' : '';
  let appsBadgeCls = runningApps.length ? 'badge-ok' : '';
  let appsSub = state.apps.length ? t('topoAppsSub', { run: runningApps.length, total: state.apps.length }) : t('topoAppsEmpty');
  let appsNavFilter = '';
  if (brokenApps > 0) {
    appsCls = 'is-danger';
    appsBadgeCls = 'badge-danger';
    appsSub = t('topoAppsIssues', { run: runningApps.length, total: state.apps.length, bad: brokenApps });
    appsNavFilter = 'issues';
  } else if (unreachableApps > 0) {
    appsCls = 'is-warn';
    appsBadgeCls = 'badge-warn';
    appsSub = t('topoAppsUnreachable', { run: runningApps.length, total: state.apps.length, bad: unreachableApps });
    appsNavFilter = 'issues';
  }

  const gw = state.settings || {};
  const hasDomain = Boolean(gw.domain_pattern);
  const gwSub = hasDomain
    ? t('topoHubDomain', { host: gw.domain_pattern })
    : t('topoHubEmpty');
  const hubUrl = effectiveHubOrigin();

  const nodeCard = (cls, nav, icon, title, sub, badge, navFilter = '') => `<button class="topo-node ${cls}" type="button" data-nav="${nav}"${navFilter ? ` data-nav-filter="${esc(navFilter)}"` : ''}>
      <div class="topo-node-top"><span class="topo-node-ico">${icon}</span>${badge}</div>
      <div class="topo-node-name">${esc(title)}</div>
      <div class="topo-node-sub">${esc(sub)}</div>
    </button>`;

  const arrow = (label) => `<div class="topo-arrow" aria-hidden="true"><span>${esc(label)}</span><div class="topo-arrow-line"></div></div>`;

  return `<section class="topo-card" aria-label="${esc(t('topoTitle'))}">
    <div class="topo-head">
      <h2 class="topo-title">${esc(t('topoTitle'))}</h2>
      <div class="row nowrap row-gap-xs min-w-0">
        ${hasConfiguredHubUrl()
          ? `<span class="mono t3 fs-xs trunc">${esc(hubUrl)}</span>
        <button class="btn btn-icon-sm" type="button" data-copy="${esc(hubUrl)}" title="${esc(t('copyHubUrl'))}" aria-label="${esc(t('copyHubUrl'))}">${ICONS.copy}</button>`
          : `<button class="btn btn-sm btn-ghost" type="button" data-nav="network">${ICONS.globe}${esc(t('gotoNetworkBtn'))}</button>`}
      </div>
    </div>
    <div class="topo-flow">
      ${nodeCard(
        agentsCls,
        'agents', ICONS.bot, t('topoAgents'),
        agentsSub,
        `<span class="badge ${agentsBadgeCls}">${validAgents.length}</span>`,
      )}
      ${arrow(t('topoLinkApi'))}
      ${nodeCard(
        hasDomain ? 'is-ready' : 'is-warn',
        'network', ICONS.globe, t('topoHub'),
        gwSub,
        `<span class="badge ${hasDomain ? 'badge-ok' : 'badge-warn'}">${esc(hasDomain ? t('done') : t('pending'))}</span>`,
      )}
      ${arrow(t('topoLinkTunnel'))}
      ${nodeCard(
        serversCls,
        'servers', ICONS.server, t('topoServers'),
        serversSub,
        `<span class="badge ${serversBadgeCls}">${onlineNodes.length}/${state.nodes.length}</span>`,
      )}
      ${arrow(t('topoLinkSandbox'))}
      ${nodeCard(
        appsCls,
        'apps', ICONS.apps, t('topoApps'),
        appsSub,
        `<span class="badge ${appsBadgeCls}">${runningApps.length}/${state.apps.length}</span>`,
        appsNavFilter,
      )}
    </div>
  </section>`;
}

function renderReadinessChecklist() {
  const validAgents = state.agents.filter((a) => !a.revoked && !isAgentExpired(a));
  const hasReadyWork = state.apps.length > 0 || validAgents.length > 0;
  const hasServer = state.nodes.some((n) => n.online);
  const hasNetwork = Boolean(state.settings.domain_pattern) && Boolean(state.settings.hub_public_url);
  if (hasServer && hasNetwork && hasReadyWork) return '';

  const step = (n, done, title, desc, actions) => `<div class="step-item ${done ? 'done' : ''}">
    <div class="step-num">${done ? ICONS.check : n}</div>
    <div class="step-body">
      <div class="step-title"><span>${esc(title)}</span><span class="badge ${done ? 'badge-ok' : ''}">${esc(done ? t('done') : t('pending'))}</span></div>
      <div class="step-desc">${esc(desc)}</div>
    </div>
    <div class="step-act">${actions}</div>
  </div>`;

  return `<section class="card setup-card">
    <div class="card-head">
      <div>
        <h2 class="card-title">${ICONS.rocket}${esc(t('readyTitle'))}</h2>
        <div class="card-desc">${esc(t('readyDesc'))}</div>
      </div>
    </div>
    <div class="step-list">
      ${step(1, hasNetwork, t('readyStep1Title'), t('readyStep1Desc'),
        `<button class="btn btn-sm ${!hasNetwork ? 'btn-primary' : ''}" type="button" data-nav="network">${ICONS.globe}${esc(t('navNetwork'))}</button>`)}
      ${step(2, hasServer, t('readyStep2Title'), t('readyStep2Desc'),
        `<button class="btn btn-sm ${hasNetwork && !hasServer ? 'btn-primary' : ''}" type="button" data-nav="servers">${ICONS.server}${esc(t('navServers'))}</button>`)}
      ${step(3, hasReadyWork, t('readyStep3Title'), t('readyStep3Desc'),
        `<button class="btn btn-sm ${hasNetwork && hasServer && !hasReadyWork ? 'btn-primary' : ''}" type="button" data-nav="agents">${ICONS.bot}${esc(t('navAgents'))}</button>`)}
    </div>
  </section>`;
}

export function renderOverview() {
  const sortedApps = [...state.apps].sort((a, b) => statusRank(a) - statusRank(b) || a.name.localeCompare(b.name));
  const sortedNodes = [...state.nodes].sort((a, b) => nodeStatusRank(a) - nodeStatusRank(b) || a.name.localeCompare(b.name));
  const recentAudit = state.recentAudit.slice(0, 7);

  return renderPageLayout(
    renderPageHead(
      `<h1 class="page-h1">${esc(t('navOverview'))}</h1>`,
      t('overviewSub'),
    ),
    `${renderReadinessChecklist()}
    ${renderTopology()}
    <div class="overview-grid">
      <div class="overview-col">
        <div class="card">
          <div class="card-head">
            <h2 class="card-title">${ICONS.apps}${esc(t('navApps'))} <span class="card-count">${state.apps.length}</span></h2>
            <button class="btn btn-ghost btn-sm" type="button" data-nav="apps">${esc(t('details'))}${ICONS.chevron}</button>
          </div>
          ${sortedApps.length === 0
            ? renderEmpty(ICONS.apps, t('noAppsTitle'), t('noAppsDesc'))
            : `<div class="list">${sortedApps.slice(0, 6).map((app) => {
              const addr = appAccessAddress(app);
              return `<div class="list-row" role="link" tabindex="0" data-open-app="${esc(app.name)}" data-live-app="${esc(app.name)}">
                <div class="list-main">
                  <div class="list-title"><span class="trunc">${esc(app.name)}</span>${statusBadge(app)}</div>
                  <div class="list-sub"><span class="shrink-0">${esc(app.node_name)}</span><span class="dot-sep">·</span><span class="mono trunc">${esc(addr || t('routeInternalOnly'))}</span></div>
                </div>
                <div class="mono t3 text-right fs-xs shrink-0">
                  <div data-live="ram-row">${esc(fmtAppRamRow(app))}</div>
                  <div data-live="cpu-row">${esc(fmtAppCpuRow(app))}</div>
                </div>
              </div>`;
            }).join('')}</div>`}
        </div>

        <div class="card">
          <div class="card-head">
            <h2 class="card-title">${ICONS.server}${esc(t('navServers'))} <span class="card-count">${state.nodes.filter((n) => n.online).length}/${state.nodes.length}</span></h2>
            <button class="btn btn-ghost btn-sm" type="button" data-nav="servers">${esc(t('details'))}${ICONS.chevron}</button>
          </div>
          ${sortedNodes.length === 0
            ? renderEmpty(ICONS.server, t('noServersTitle'), t('noServersDesc'))
            : `<div class="list">${sortedNodes.slice(0, 5).map((node) => `<div class="list-row" role="link" tabindex="0" data-open-node="${esc(node.id)}" data-live-node="${esc(node.id)}">
                <div class="list-main">
                  <div class="list-title">
                    <span class="trunc">${esc(node.name)}</span>
                    ${nodeStatusBadge(node)}
                    ${node.accepting_deploys === false ? `<span class="badge badge-warn">${ICONS.pause}${esc(t('drainingBadge'))}</span>` : ''}
                    ${node.online && node.tunnel_connected === false ? `<span class="badge badge-warn">${ICONS.alert}${esc(t('tunnelDown'))}</span>` : ''}
                  </div>
                  <div class="list-sub"><span>${esc(node.region)}</span><span class="dot-sep">·</span><span>${esc(t('appCountFmt', { n: node.app_count }))}</span>${node.runtime_enforced_sandbox ? `<span class="dot-sep">·</span><span class="text-ok">gVisor</span>` : ''}</div>
                </div>
                <div class="mono t3 text-right fs-xs shrink-0">
                  <div data-live="node-ram-row">${esc(fmtNodeRamRow(node))}</div>
                  <div data-live="node-cpu-row">${esc(fmtNodeCpuRow(node))}</div>
                </div>
              </div>`).join('')}</div>`}
        </div>
      </div>

      <div class="overview-col">
        <div class="card">
          <div class="card-head">
            <h2 class="card-title">${ICONS.activity}${esc(t('navActivity'))}</h2>
            <button class="btn btn-ghost btn-sm" type="button" data-nav="activity">${esc(t('details'))}${ICONS.chevron}</button>
          </div>
          ${recentAudit.length === 0
            ? renderEmpty(ICONS.activity, t('noActivity'), '')
            : `<div>${recentAudit.map(renderActivityRow).join('')}</div>`}
        </div>
      </div>
    </div>`,
  );
}

// 2. Apps (Primary App-First View) & App Workbench (Pure Operations)

function renderAppCard(app) {
  const memPct = appMemPct(app);
  const cpuPct = appCpuPct(app);
  const address = appAccessAddress(app);
  const isLiveUrl = isHttpAddress(address) && routeEffectiveStatus(app) === 'running';
  const label = address || t('routeInternalOnly');
  const ds = displayStatusOf(app);
  const hostNode = state.nodes.find((n) => n.id === app.node_id);
  const hostOffline = ds === 'host_offline' || Boolean(hostNode && !hostNode.online);
  const hubActive = app.status === 'running';
  const disabledAttr = hostOffline ? ` disabled title="${esc(t('hostOffline'))}"` : '';

  return `<div class="app-card" role="link" tabindex="0" data-open-app="${esc(app.name)}" data-live-app="${esc(app.name)}">
    <div class="app-card-top">
      <div class="min-w-0 flex-1">
        <div class="row row-gap-sm"><span class="app-name trunc">${esc(app.name)}</span>${statusBadge(app)}</div>
        <div class="app-meta">
          <span>${ICONS.server}${esc(app.node_name)}</span>
          <span class="dot-sep">·</span>
          <span>${ICONS.bot}${esc(app.deployed_by)}</span>
          <span class="dot-sep">·</span>
          <span>${esc(fmtRel(app.updated_at))}</span>
        </div>
      </div>
    </div>
    <div class="url-box">
      <span class="url-text ${address ? '' : 'is-muted'}" title="${esc(label)}">${esc(label)}</span>
      <span class="row nowrap row-gap-xs shrink-0">
        ${address ? `<button class="btn btn-icon-sm" type="button" data-copy="${esc(address)}" title="${esc(t('copy'))}" aria-label="${esc(t('copy'))}">${ICONS.copy}</button>` : ''}
        ${isLiveUrl ? `<a class="btn btn-icon-sm" href="${esc(address)}" target="_blank" rel="noopener noreferrer" title="${esc(t('open'))}" aria-label="${esc(t('open'))}">${ICONS.ext}</a>` : ''}
      </span>
    </div>
    <div class="meter-stack">
      ${meterHTML('RAM', fmtAppRam(app), memPct, usageTone(memPct), 'ram')}
      ${meterHTML('CPU', fmtAppCpu(app), cpuPct, usageTone(cpuPct), 'cpu')}
    </div>
    <div class="card-foot">
      <button class="btn btn-sm btn-danger-ghost" type="button" data-app-op="delete" data-app-name="${esc(app.name)}">${ICONS.trash}${esc(t('delete'))}</button>
      <div class="row nowrap row-gap-xs">
        ${hubActive
          ? `<button class="btn btn-sm" type="button" data-app-op="stop" data-app-name="${esc(app.name)}"${disabledAttr}>${ICONS.stop}${esc(t('stop'))}</button>
             <button class="btn btn-sm" type="button" data-app-op="restart" data-app-name="${esc(app.name)}"${disabledAttr}>${ICONS.refresh}${esc(t('restart'))}</button>`
          : `<button class="btn btn-sm btn-primary" type="button" data-app-op="start" data-app-name="${esc(app.name)}"${disabledAttr}>${ICONS.play}${esc(t('start'))}</button>`}
      </div>
    </div>
  </div>`;
}

export function renderAppsGridHtml() {
  if (state.apps.length === 0) {
    return `<div class="card">${renderEmpty(ICONS.apps, t('noAppsTitle'), t('noAppsDesc'), renderEmptyAppsAction())}</div>`;
  }
  const activeServer = state.appFilterServer !== 'all' && state.nodes.some((n) => n.id === state.appFilterServer)
    ? state.appFilterServer
    : 'all';
  const q = state.appQuery.trim().toLowerCase();
  const filtered = state.apps
    .filter((app) => {
      const ds = displayStatusOf(app);
      if (state.appFilterStatus === 'running' && ds !== 'running') return false;
      if (state.appFilterStatus === 'stopped' && ds !== 'stopped') return false;
      if (state.appFilterStatus === 'issues' && !['oom', 'error', 'host_offline'].includes(ds)) return false;
      if (activeServer !== 'all' && app.node_id !== activeServer) return false;
      if (!q) return true;
      const routeTerms = (app.routes || []).flatMap((r) => [r.public_url, r.domain]);
      return [app.name, app.node_name, app.deployed_by, ...routeTerms].some((v) => String(v || '').toLowerCase().includes(q));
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
        .map(([v, lbl]) => {
          const active = state.appFilterStatus === v;
          return `<button class="chip ${active ? 'active' : ''}" type="button" data-app-filter-status="${v}" aria-pressed="${active ? 'true' : 'false'}">${esc(lbl)}</button>`;
        }).join('')}
    </div>
    ${state.nodes.length > 1 ? renderSelect({
      id: 'app-filter-server',
      value: state.appFilterServer,
      ariaLabel: t('filterAllServers'),
      compact: true,
      options: [
        { value: 'all', label: t('filterAllServers') },
        ...state.nodes.map((n) => ({ value: n.id, label: n.name })),
      ],
    }) : ''}
  </div>`;

  return renderPageLayout(
    renderPageHead(
      `<h1 class="page-h1">${esc(t('navApps'))}</h1>`,
      t('appsSub'),
      '',
      `<span class="card-count">${state.apps.length}</span>`,
    ),
    `<div id="apps-grid-wrap">${renderAppsGridHtml()}</div>`,
    toolbar,
  );
}

function renderAppEndpointCard(app) {
  const r = Array.isArray(app.routes) ? app.routes[0] : null;
  const eff = routeEffectiveStatus(app);
  const isLiveUrl = Boolean(r && isHttpAddress(r.public_url) && eff === 'running');
  const addr = r ? (r.public_url || r.domain || '') : '';
  const tunnelDown = eff === 'tunnel_down';

  return `<div class="card">
    <div class="card-head">
      <h2 class="card-title">${ICONS.globe}${esc(t('appEndpointTitle'))}</h2>
    </div>
    ${!r
      ? `<div class="endpoint-empty">${ICONS.lock}<span>${esc(t('routeAppNoRoutesReadonly'))}</span></div>`
      : `<div class="endpoint-row">
        <div class="endpoint-row-main">
          ${isLiveUrl
            ? `<a class="endpoint-url" href="${esc(r.public_url)}" target="_blank" rel="noopener noreferrer">${esc(addr)}</a>`
            : `<span class="endpoint-url">${esc(addr)}</span>`}
          <span class="endpoint-port">→ :${Number(r.container_port) || 0}</span>
          ${tunnelDown ? renderRouteStatusPill(app) : ''}
        </div>
        <div class="row nowrap row-gap-xs shrink-0">
          ${r.public_url ? `<button class="btn btn-icon-sm" type="button" data-copy="${esc(r.public_url)}" title="${esc(t('copy'))}" aria-label="${esc(t('copy'))}">${ICONS.copy}</button>` : ''}
          ${isLiveUrl ? `<a class="btn btn-icon-sm" href="${esc(r.public_url)}" target="_blank" rel="noopener noreferrer" title="${esc(t('open'))}" aria-label="${esc(t('open'))}">${ICONS.ext}</a>` : ''}
        </div>
      </div>`}
  </div>`;
}

function renderAppWorkbench(app) {
  const ds = displayStatusOf(app);
  const hostNode = state.nodes.find((n) => n.id === app.node_id);
  const hostOffline = ds === 'host_offline' || Boolean(hostNode && !hostNode.online);
  const isRunningLive = ds === 'running' && !hostOffline;
  const hubActive = app.status === 'running';
  const address = appAccessAddress(app);
  const disabledAttr = hostOffline ? ` disabled title="${esc(t('hostOffline'))}"` : '';

  const tabs = [
    ['overview', t('tabOverview'), ''],
    ['logs', t('tabLogs'), ''],
    ['env', t('tabEnv'), state.appDetailsLoaded ? state.envEntries.length : ''],
    ['releases', t('tabReleases'), state.appDetailsLoaded ? state.releases.length : ''],
  ];
  const tabsHtml = `<div class="tabs" role="tablist">
    ${tabs.map(([id, lbl, cnt]) => {
      const selected = state.appTab === id;
      return `<button class="tab ${selected ? 'active' : ''}" id="app-tab-${id}" type="button" role="tab" aria-selected="${selected ? 'true' : 'false'}" aria-controls="app-tabpanel-${id}" tabindex="${selected ? '0' : '-1'}" data-app-tab="${id}">${esc(lbl)}${cnt !== '' ? `<span class="tab-count">${cnt}</span>` : ''}</button>`;
    }).join('')}
  </div>`;

  const trail = `<nav class="title-trail" aria-label="${esc(t('navBreadcrumbLabel'))}"><a class="trail-link" href="#/apps">${esc(t('navApps'))}</a><span class="trail-sep">/</span><h1 class="page-h1">${esc(app.name)}</h1></nav>`;
  const primaryBtn = isRunningLive
    ? (isHttpAddress(address)
      ? `<a class="btn btn-primary" href="${esc(address)}" target="_blank" rel="noopener noreferrer">${ICONS.ext}${esc(t('openApp'))}</a>`
      : address
        ? `<button class="btn btn-primary" type="button" data-copy="${esc(address)}">${ICONS.copy}${esc(t('copy'))}</button>`
        : '')
    : (!hostOffline || !hubActive
      ? `<button class="btn btn-primary" type="button" data-app-op="start"${disabledAttr}>${ICONS.play}${esc(t('start'))}</button>`
      : '');

  const prevRel = state.appDetailsLoaded && app.previous_release
    ? state.releases.find((r) => r.id === app.previous_release)
    : null;
  const prevPruned = Boolean(prevRel && prevRel.image_cached === false);
  const rollbackDisabledAttr = prevPruned
    ? ` disabled title="${esc(t('relPrunedHint'))}"`
    : disabledAttr;

  const rightActions = [
    app.previous_release ? `<button class="btn" type="button" data-app-op="rollback"${rollbackDisabledAttr}>${ICONS.back}${esc(t('rollback'))}</button>` : '',
    hubActive ? `<button class="btn" type="button" data-app-op="stop"${disabledAttr}>${ICONS.stop}${esc(t('stop'))}</button>` : '',
    isRunningLive || (hostOffline && hubActive) ? `<button class="btn" type="button" data-app-op="restart"${disabledAttr}>${ICONS.refresh}${esc(t('restart'))}</button>` : '',
    primaryBtn,
  ].filter(Boolean).join('\n    ');

  const actions = `
    <button class="btn btn-danger-ghost" type="button" data-app-op="delete">${ICONS.trash}${esc(t('delete'))}</button>
    ${rightActions ? `<span class="action-sep"></span>\n    ${rightActions}` : ''}`;

  let body = '';
  if (state.appTab === 'overview') body = renderAppOverviewTab(app);
  else if (state.appTab === 'logs') body = renderAppLogsTab();
  else if (state.appTab === 'env') body = renderAppEnvTab(app);
  else if (state.appTab === 'releases') body = renderAppReleasesTab(app);

  const panelHtml = `<div id="app-tabpanel-${esc(state.appTab)}" role="tabpanel" aria-labelledby="app-tab-${esc(state.appTab)}">${body}</div>`;

  return renderPageLayout(
    renderPageHead(trail, '', actions, statusBadge(app)),
    panelHtml,
    tabsHtml,
  );
}

function renderAppOverviewTab(app) {
  const node = state.nodes.find((n) => n.id === app.node_id);
  const activeRel = state.releases.find((r) => r.id === app.active_release);
  const memPct = appMemPct(app);
  const cpuPct = appCpuPct(app);

  return `${renderAppEndpointCard(app)}
    <div class="split-2" data-live-app="${esc(app.name)}">
      <div class="card">
        <h2 class="card-title card-title-gap">${ICONS.layers}${esc(t('appMetaTitle'))}</h2>
        <div class="info-list">
          <div class="info-row"><span class="info-label">${esc(t('lblServer'))}</span><span class="info-value">${node ? `<a href="#/servers/${encodeURIComponent(node.id)}" class="mono">${esc(node.name)}</a>` : esc(app.node_name)}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblDeployedBy'))}</span><span class="info-value mono">${esc(app.deployed_by)}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblSource'))}</span><span class="info-value">${activeRel ? `${isBerthImage(activeRel.image) ? `<span class="badge badge-info">${esc(t('localPushBadge'))}</span>` : ''}<span class="mono t2 trunc" title="${esc(activeRel.image)}">${esc(fmtImageDisplay(activeRel.image))}</span>` : '—'}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblRelease'))}</span><span class="info-value mono">${esc(app.active_release || '—')}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblHealthcheck'))}</span><span class="info-value${app.health_mode === 'none' ? '' : ' mono'}">${app.health_mode === 'none' ? esc(t('healthModeNone')) : `${esc(app.health_mode.toUpperCase())} :${app.port}${app.health_mode === 'http' ? ` ${esc(app.health_path)}` : ''}`}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblCreatedAt'))}</span><span class="info-value mono t3">${esc(fmtTime(app.created_at))}</span></div>
        </div>
      </div>

      <div class="card">
        <h2 class="card-title card-title-gap">${ICONS.shield}${esc(t('liveResources'))}</h2>
        <div class="meter-stack">
          ${meterHTML('RAM', fmtAppRam(app), memPct, usageTone(memPct), 'ram')}
          ${meterHTML('CPU', fmtAppCpu(app), cpuPct, usageTone(cpuPct), 'cpu')}
        </div>
        <div class="form-divider">${esc(t('sandboxCaps'))}</div>
        <div class="row row-gap-sm">
          ${node?.configured_runtime ? (node.runtime_enforced_sandbox ? `<span class="badge badge-ok">${ICONS.shield}${esc(t('sandboxGvisor'))}</span>` : `<span class="badge">${ICONS.shield}${esc(t('sandboxRunc'))}</span>`) : ''}
          ${app.egress_disabled ? `<span class="badge badge-ok">${ICONS.lock}${esc(t('appEgressOffBadge'))}</span>` : `<span class="badge badge-warn">${ICONS.globe}${esc(t('appEgressOnBadge'))}</span>`}
          ${app.readonly_rootfs ? `<span class="badge badge-ok">${ICONS.lock}${esc(t('readonlyRootfs'))}</span>` : `<span class="badge">${esc(t('rootfsWritable'))}</span>`}
          ${app.persistent_data ? `<span class="badge badge-info">${ICONS.layers}${esc(t('persistentDataOn'))}</span>` : `<span class="badge">${esc(t('persistentDataOff'))}</span>`}
          ${app.pids_limit && app.pids_limit !== 256 ? `<span class="badge">${esc(t('lblPids'))} ${app.pids_limit}</span>` : ''}
        </div>
      </div>
    </div>`;
}

function filteredLogText() {
  if (state.logStatus === 'offline' && state.logLines.length === 0) return t('logServerOffline');
  const q = state.logFilter.trim().toLowerCase();
  const lines = q ? state.logLines.filter((l) => l.toLowerCase().includes(q)) : state.logLines;
  return lines.length ? lines.join('\n') : t('logEmpty');
}

function renderAppLogsTab() {
  const stCls = state.logStatus === 'live' ? 'ok'
    : (state.logStatus === 'connecting' || state.logStatus === 'offline') ? 'warn'
      : state.logStatus === 'closed' ? 'danger' : 'muted';
  const stLbl = state.logStatus === 'live' ? t('logLive')
    : state.logStatus === 'connecting' ? t('logConnecting')
      : state.logStatus === 'offline' ? t('hostOffline')
        : state.logStatus === 'closed' ? t('logClosed') : t('stopped');

  return `<div class="card">
    <div class="card-head">
      <div class="row">
        <h2 class="card-title">${ICONS.terminal}${esc(t('logsTitle'))}</h2>
        <span class="status-label ${stCls}" id="log-status"><span class="${state.logStatus === 'live' ? 'pulse-dot' : 'dot'}"></span>${esc(stLbl)}</span>
        <span class="mono t3" id="log-count">${esc(t('logLinesFmt', { n: state.logLines.length }))}</span>
      </div>
      <div class="log-toolbar">
        <label class="search-field input-compact">${ICONS.search}<input id="log-filter-input" type="search" value="${esc(state.logFilter)}" placeholder="${esc(t('logSearchPh'))}" aria-label="${esc(t('logSearchPh'))}" /></label>
        <button class="btn btn-sm" id="btn-log-download" type="button" data-log-action="download" ${state.logLines.length ? '' : 'disabled'}>${ICONS.download}<span>${esc(t('logDownload'))}</span></button>
        <button class="btn btn-sm" id="btn-log-clear" type="button" data-log-action="clear" ${state.logLines.length ? '' : 'disabled'}>${ICONS.trash}<span>${esc(t('logClear'))}</span></button>
        <button class="btn btn-sm" id="btn-log-reconnect" type="button" data-log-action="reconnect" ${state.logStatus === 'live' || state.logStatus === 'connecting' || state.logStatus === 'offline' ? 'disabled' : ''}>${ICONS.refresh}<span>${esc(t('logReconnect'))}</span></button>
      </div>
    </div>
    <div id="live-log-box" class="log-box log-box-lg" role="log" tabindex="0">${esc(filteredLogText())}</div>
  </div>`;
}

function renderAppEnvTab(app) {
  const isBulk = state.envMode === 'bulk';
  const hostNode = state.nodes.find((n) => n.id === app.node_id);
  const hostOffline = Boolean(hostNode && !hostNode.online);
  return `<div class="card">
    <div class="card-head">
      <div>
        <h2 class="card-title">${ICONS.lock}${esc(t('envTitle'))}</h2>
        <div class="card-desc">${esc(t('envHint'))}</div>
      </div>
      <div class="seg seg-compact" role="group" aria-label="${esc(t('envTitle'))}">
        <button class="seg-opt ${!isBulk ? 'active' : ''}" type="button" data-env-mode="single" aria-pressed="${!isBulk ? 'true' : 'false'}">${esc(t('envModeSingle'))}</button>
        <button class="seg-opt ${isBulk ? 'active' : ''}" type="button" data-env-mode="bulk" aria-pressed="${isBulk ? 'true' : 'false'}">${esc(t('envModeBulk'))}</button>
      </div>
    </div>

    <form id="env-form" class="stack mb-4">
      ${!isBulk ? `<div class="env-form-single">
        <div class="min-w-0">
          <label class="sr-only" for="env-key-in">${esc(t('lblEnvKey'))}</label>
          <input id="env-key-in" name="key" class="mono" type="text" placeholder="${esc(t('envKeyPh'))}" autocomplete="off" maxlength="128" required />
        </div>
        <div class="min-w-0">
          <label class="sr-only" for="env-val-in">${esc(t('lblEnvVal'))}</label>
          ${renderPasswordInput({
            id: 'env-val-in',
            name: 'value',
            placeholder: t('envValPh'),
            ariaLabel: t('lblEnvVal'),
            autocomplete: 'new-password',
            maxlength: 32768,
            required: true,
          })}
        </div>
        <button class="btn btn-primary" type="submit">${esc(t('envSaveBtn'))}</button>
      </div>` : `<div class="stack">
        <label class="sr-only" for="env-bulk-in">${esc(t('envModeBulk'))}</label>
        <textarea id="env-bulk-in" name="bulk" rows="5" placeholder="${esc(t('envBulkPh'))}" required></textarea>
        <div class="row between">
          <span class="field-hint">KEY=VALUE</span>
          <button class="btn btn-primary" type="submit">${esc(t('envSaveBtn'))}</button>
        </div>
      </div>`}
      <div class="field-err mt-2" id="env-err" role="alert" hidden></div>
      ${app.status === 'running' ? renderSwitch(
        'restart',
        !hostOffline && state.envRestart,
        t('envRestartToggle'),
        hostOffline ? t('envRestartOfflineHint') : '',
        'env-restart-chk',
        hostOffline,
      ) : ''}
    </form>

    ${!state.appDetailsLoaded
      ? renderSkeletonLines(3)
      : state.envEntries.length === 0
        ? `<div class="empty-inline">${esc(t('envEmpty'))}</div>`
        : `<div>${state.envEntries.map((entry) => `<div class="env-row">
          <div>
            <div class="mono fw-600">${esc(entry.key)}</div>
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
    return `<div class="card">${renderSkeletonLines(3)}</div>`;
  }
  if (!state.releases.length) return `<div class="card">${renderEmpty(ICONS.terminal, t('noReleases'), '')}</div>`;
  const hostNode = state.nodes.find((n) => n.id === app.node_id);
  const hostOffline = Boolean(hostNode && !hostNode.online);
  return `<div class="card">
    ${state.releases.map((r) => {
      const active = r.id === app.active_release;
      const failed = r.status === 'failed';
      const pruned = !active && !failed && r.image_cached === false;
      const badge = active ? `<span class="badge badge-ok">${esc(t('relActive'))}</span>`
        : failed ? `<span class="badge badge-danger">${esc(t('relFailed'))}</span>` : '';
      const rollbackBtn = !active && !failed
        ? (pruned
          ? `<button class="btn btn-sm" type="button" disabled title="${esc(t('relPrunedHint'))}">${ICONS.back}${esc(t('rollback'))}</button>`
          : hostOffline
            ? `<button class="btn btn-sm" type="button" disabled title="${esc(t('hostOffline'))}">${ICONS.back}${esc(t('rollback'))}</button>`
            : `<button class="btn btn-sm" type="button" data-rollback-id="${esc(r.id)}">${ICONS.back}${esc(t('rollback'))}</button>`)
        : '';
      return `<div class="release-row">
        <div class="min-w-0">
          <div class="row row-gap-sm">
            <span class="mono fw-600">${esc(r.id)}</span>
            ${badge}
            <span class="badge">${esc(releaseKindLabel(r.kind))}</span>
            ${isBerthImage(r.image) ? `<span class="badge badge-info">${esc(t('localPushBadge'))}</span>` : ''}
            ${pruned ? `<span class="badge badge-warn" title="${esc(t('relPrunedHint'))}">${esc(t('relPruned'))}</span>` : ''}
            ${r.duration_ms ? `<span class="mono t3">${(r.duration_ms / 1000).toFixed(1)}s</span>` : ''}
          </div>
          <div class="field-hint mono mt-1" title="${esc(r.image)}">${esc(fmtImageDisplay(r.image))} · ${esc(fmtTime(r.created_at))}</div>
        </div>
        <div class="row">
          <button class="btn btn-sm" type="button" data-view-rel-log="${esc(r.id)}">${ICONS.terminal}${esc(t('viewDeployLog'))}</button>
          ${rollbackBtn}
        </div>
      </div>`;
    }).join('')}
  </div>`;
}

// 3. Servers (with Hub-Driven Drain Mode & Orphaned /data Volume Pruning)

export function renderServerVolumesCardHtml(node) {
  const sv = state.serverVolumes;
  const matching = sv.nodeId === node.id;
  const items = matching ? sv.items : [];
  const loading = matching && sv.loading;
  const err = matching ? sv.error : '';

  let body = '';
  if (loading) {
    body = `<div class="py-2"><div class="field-hint mb-2">${esc(t('volumesLoading'))}</div>${renderSkeletonLines(3)}</div>`;
  } else if (err) {
    body = `<div class="callout callout-warn mb-0"><div class="callout-msg">${ICONS.alert}<span>${esc(err)}</span></div><button class="btn btn-sm" type="button" data-refresh-volumes="${esc(node.id)}">${esc(t('retry'))}</button></div>`;
  } else if (items.length === 0) {
    body = `<div class="row row-gap-sm empty-inline"><span class="text-ok">${ICONS.checkCircle}</span><span>${esc(t('volumesEmpty'))}</span></div>`;
  } else {
    body = `<div>${items.map((v) => `<div class="list-item-row">
      <div class="min-w-0">
        <div class="row row-gap-sm">
          <span class="mono fw-600">${esc(v.name)}</span>
          ${v.app_name ? `<span class="badge">${esc(v.app_name)}</span>` : ''}
          <span class="mono t3 fs-xs">${esc(fmtBytes(v.size_bytes))}</span>
        </div>
        ${v.created_at ? `<div class="field-hint">${esc(t('lblCreatedAt'))} ${esc(fmtTime(v.created_at))}</div>` : ''}
      </div>
      <button class="btn btn-sm btn-danger-ghost" type="button" data-prune-volume="${esc(v.name)}" data-node-id="${esc(node.id)}">${ICONS.trash}${esc(t('delete'))}</button>
    </div>`).join('')}</div>`;
  }

  return `<div class="card-head">
    <div>
      <h2 class="card-title">${ICONS.hardDrive}${esc(t('volumesTitle'))}${node.online && !loading && !err ? ` <span class="card-count">${items.length}</span>` : ''}</h2>
      <div class="card-desc">${esc(t('volumesDesc'))}</div>
    </div>
    ${node.online ? `<div class="row nowrap row-gap-sm">
      <button class="btn btn-sm" type="button" data-refresh-volumes="${esc(node.id)}" ${loading ? 'disabled' : ''}>${ICONS.refresh}${esc(t('volumesRefresh'))}</button>
      ${items.length > 0 ? `<button class="btn btn-sm btn-danger-ghost" type="button" data-prune-all-volumes="${esc(node.id)}">${ICONS.trash}${esc(t('volumesPruneAll'))}</button>` : ''}
    </div>` : ''}
  </div>${body}`;
}

export function renderServers() {
  if (state.selectedNode) return renderServerDetail(state.selectedNode);
  const sortedNodes = [...state.nodes].sort((a, b) => nodeStatusRank(a) - nodeStatusRank(b) || a.name.localeCompare(b.name));
  return renderPageLayout(
    renderPageHead(
      `<h1 class="page-h1">${esc(t('navServers'))}</h1>`,
      t('serversSub'),
      `<button class="btn btn-primary" type="button" data-add-node>${ICONS.plus}${esc(t('addServer'))}</button>`,
      `<span class="card-count">${state.nodes.filter((n) => n.online).length}/${state.nodes.length}</span>`,
    ),
    sortedNodes.length === 0
      ? `<div class="card">${renderEmpty(ICONS.server, t('noServersTitle'), t('noServersDesc'))}</div>`
      : `<div class="cards-grid">${sortedNodes.map((node) => {
        const memPct = nodeMemPct(node);
        const cpuPct = nodeCpuPct(node);
        const platform = fmtNodePlatform(node);
        const serverAppCount = state.apps.filter((a) => a.node_id === node.id).length;
        const appCnt = Math.max(Number(node.app_count) || 0, serverAppCount);
        const hasApps = appCnt > 0;
        const isDraining = node.accepting_deploys === false;
        const sandboxBadge = node.configured_runtime
          ? (node.runtime_enforced_sandbox
            ? `<span class="badge badge-ok">${ICONS.shield}${esc(t('sandboxGvisor'))}</span>`
            : `<span class="badge">${ICONS.shield}${esc(t('sandboxRunc'))}</span>`)
          : '';
        const drainBadge = isDraining
          ? `<span class="badge badge-warn">${ICONS.pause}${esc(t('drainingBadge'))}</span>`
          : '';
        const tunnelBadge = node.online && node.tunnel_connected === false
          ? `<span class="badge badge-warn">${ICONS.alert}${esc(t('tunnelDown'))}</span>`
          : '';
        return `<div class="app-card" role="link" tabindex="0" data-open-node="${esc(node.id)}" data-live-node="${esc(node.id)}">
          <div class="app-card-top">
            <div class="min-w-0 flex-1">
              <div class="row row-gap-sm">
                <span class="app-name trunc">${esc(node.name)}</span>
                ${nodeStatusBadge(node)}
                ${drainBadge}
                ${sandboxBadge}
                ${tunnelBadge}
              </div>
              <div class="app-meta">
                <span>${esc(node.region)}</span>
                ${platform ? `<span class="dot-sep">·</span><span class="mono">${esc(platform)}</span>` : ''}
                ${node.docker_version ? `<span class="dot-sep">·</span><span class="mono">Docker ${esc(node.docker_version)}</span>` : ''}
              </div>
            </div>
          </div>
          <div class="meter-stack">
            ${meterHTML('RAM', fmtNodeRam(node), memPct, usageTone(memPct), 'node-ram')}
            ${meterHTML('CPU', fmtNodeCpu(node), cpuPct, usageTone(cpuPct), 'node-cpu')}
          </div>
          <div class="row between t3 fs-sm">
            <span class="mono">${esc(t('appCountFmt', { n: appCnt }))}</span>
            ${!node.online ? `<span>${esc(node.last_seen_at ? fmtRel(node.last_seen_at) : (node.enrolled ? t('offline') : t('awaitingFirstConnect')))}</span>` : ''}
          </div>
          <div class="card-foot">
            <button class="btn btn-sm btn-danger-ghost" type="button" data-del-node="${esc(node.id)}" ${hasApps ? `disabled title="${esc(t('delNodeHasApps', { n: appCnt }))}"` : ''}>${ICONS.trash}${esc(t('delete'))}</button>
            <div class="row nowrap row-gap-xs">
              <button class="btn btn-sm" type="button" data-toggle-node-drain="${esc(node.id)}">${isDraining ? ICONS.play : ICONS.pause}${esc(isDraining ? t('resumeDeploysBtn') : t('pauseDeploysBtn'))}</button>
              ${!node.enrolled ? `<button class="btn btn-sm btn-primary" type="button" data-view-node-token="${esc(node.id)}">${ICONS.key}${esc(t('connectGuideBtn'))}</button>` : ''}
            </div>
          </div>
        </div>`;
      }).join('')}</div>`,
  );
}

function renderServerDetail(node) {
  const memPct = nodeMemPct(node);
  const cpuPct = nodeCpuPct(node);
  const serverApps = state.apps.filter((a) => a.node_id === node.id).sort((a, b) => statusRank(a) - statusRank(b));
  const runningServerApps = serverApps.filter((a) => displayStatusOf(a) === 'running').length;
  const trail = `<nav class="title-trail" aria-label="${esc(t('navBreadcrumbLabel'))}"><a class="trail-link" href="#/servers">${esc(t('navServers'))}</a><span class="trail-sep">/</span><h1 class="page-h1">${esc(node.name)}</h1></nav>`;
  const hasApps = node.app_count > 0 || serverApps.length > 0;
  const appCnt = Math.max(Number(node.app_count) || 0, serverApps.length);
  const maxImgLabel = node.max_image_size_mb > 0 ? fmtMem(node.max_image_size_mb) : t('unlimited');
  const platformDisplay = fmtNodePlatform(node) || '—';
  const heartbeatDisplay = node.last_seen_at ? fmtTime(node.last_seen_at) : (node.enrolled ? t('offline') : t('awaitingFirstConnect'));
  const policyTrust = classifyImagePolicy(node.allowed_images);
  const isWildcardAll = Array.isArray(node.allowed_images) && node.allowed_images.length === 1 && node.allowed_images[0] === '*';
  const policyValueHtml = policyTrust === 'disabled'
    ? `<span class="badge">${esc(t('imagePolicyDisabled'))}</span>`
    : policyTrust === 'curated_trusted'
      ? `<span class="badge badge-ok">${esc(t('imagePolicyTrusted'))}</span><span class="mono t3 fs-xs trunc" title="${esc(fmtImagePolicy(node.allowed_images))}">${esc(fmtImagePolicy(node.allowed_images))}</span>`
      : isWildcardAll
        ? `<span class="badge badge-warn">${esc(t('imagePolicyAnyPublic'))}</span>`
        : `<span class="badge badge-warn">${esc(t('imagePolicyCustom'))}</span><span class="mono t2 fs-xs trunc" title="${esc(fmtImagePolicy(node.allowed_images))}">${esc(fmtImagePolicy(node.allowed_images))}</span>`;
  const isDraining = node.accepting_deploys === false;
  const runtimeDisplay = node.configured_runtime
    ? (node.runtime_enforced_sandbox ? `${node.configured_runtime} (gVisor)` : node.configured_runtime)
    : '—';
  const tunnelTileHtml = !node.online
    ? '<span class="metric-tile-val">—</span>'
    : node.tunnel_connected
      ? `<span class="status-label ok"><span class="pulse-dot"></span>${esc(t('tunnelConnected'))}</span>`
      : `<span class="status-label warn"><span class="dot"></span>${esc(t('tunnelDown'))}</span>`;

  return renderPageLayout(
    renderPageHead(
      trail, '',
      `<button class="btn btn-danger-ghost" type="button" data-del-node="${esc(node.id)}" ${hasApps ? `disabled title="${esc(t('delNodeHasApps', { n: appCnt }))}"` : ''}>${ICONS.trash}${esc(t('delete'))}</button>
       <span class="action-sep"></span>
       <button class="btn" type="button" data-toggle-node-drain="${esc(node.id)}">${isDraining ? ICONS.play : ICONS.pause}${esc(isDraining ? t('resumeDeploysBtn') : t('pauseDeploysBtn'))}</button>
       <button class="btn" type="button" data-edit-node="${esc(node.id)}">${ICONS.edit}${esc(t('edit'))}</button>
       ${!node.enrolled ? `<button class="btn btn-primary" type="button" data-view-node-token="${esc(node.id)}">${ICONS.key}${esc(t('connectGuideBtn'))}</button>` : ''}`,
      `${nodeStatusBadge(node)}
       ${isDraining ? `<span class="badge badge-warn">${ICONS.pause}${esc(t('drainingBadge'))}</span>` : ''}
       ${node.online && node.tunnel_connected === false ? `<span class="badge badge-warn">${ICONS.alert}${esc(t('tunnelDown'))}</span>` : ''}`,
    ),
    `${!node.online && (node.enrolled || node.last_seen_at) && hasApps ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(t('serverOfflineHint'))}</span></div></div>` : ''}
    ${isDraining ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.pause}<span>${esc(t('riskNodeDraining'))}</span></div><button class="btn btn-sm" type="button" data-toggle-node-drain="${esc(node.id)}">${ICONS.play}${esc(t('resumeDeploysBtn'))}</button></div>` : ''}
    ${node.online && node.tunnel_connected === false ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(t('riskNodeTunnelDown'))}</span></div></div>` : ''}
    ${node.configured_runtime && !node.runtime_enforced_sandbox ? `<div class="risk-note is-subtle mt-0 mb-3">${ICONS.shield}<span>${esc(t('nodeRuncAdminNote'))}</span></div>` : ''}
    ${policyTrust === 'custom_or_wildcard' ? `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(t('riskNodeCustomRegistry'))}</span></div></div>` : ''}
    <div class="split-2 mb-4" data-live-node="${esc(node.id)}">
      <div class="card">
        <h2 class="card-title card-title-gap">${ICONS.server}${esc(t('lblHostInfo'))}</h2>
        <div class="info-list">
          <div class="info-row"><span class="info-label">${esc(t('lblRegion'))}</span><span class="info-value">${esc(node.region)}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblPlatform'))}</span><span class="info-value mono">${esc(platformDisplay)}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblDocker'))}</span><span class="info-value mono">${esc(node.docker_version || '—')}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblRuntime'))}</span><span class="info-value mono">${esc(runtimeDisplay)}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblImagePolicy'))}</span><span class="info-value">${policyValueHtml}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblMaxImageSize'))}</span><span class="info-value mono">${esc(maxImgLabel)}</span></div>
          <div class="info-row"><span class="info-label">${esc(t('lblLastSeen'))}</span><span class="info-value mono t3">${esc(heartbeatDisplay)}</span></div>
        </div>
      </div>
      <div class="card">
        <h2 class="card-title card-title-gap">${ICONS.activity}${esc(t('serverResourcesTitle'))}</h2>
        <div class="meter-stack">
          ${meterHTML('RAM', fmtNodeRam(node), memPct, usageTone(memPct), 'node-ram')}
          ${meterHTML('CPU', fmtNodeCpu(node), cpuPct, usageTone(cpuPct), 'node-cpu')}
        </div>
        <div class="server-detail-grid">
          <div class="metric-tile">
            <span class="metric-tile-label">${esc(t('serverHostedAppsTile'))}</span>
            <span class="metric-tile-val">${serverApps.length}</span>
            ${serverApps.length > 0 ? `<span class="metric-tile-sub">${esc(t('topoAppsSub', { run: runningServerApps, total: serverApps.length }))}</span>` : ''}
          </div>
          <div class="metric-tile">
            <span class="metric-tile-label">${esc(t('serverTunnelTile'))}</span>
            ${tunnelTileHtml}
          </div>
        </div>
      </div>
    </div>

    ${node.online ? `<div class="card" id="server-volumes-card">${renderServerVolumesCardHtml(node)}</div>` : ''}

    <div class="row between mb-3">
      <h2 class="card-title">${esc(t('serverAppsTitle'))} <span class="card-count">${serverApps.length}</span></h2>
    </div>
    ${serverApps.length === 0
      ? `<div class="card">${renderEmpty(ICONS.apps, t('serverAppsEmpty'), '')}</div>`
      : `<div class="cards-grid">${serverApps.map(renderAppCard).join('')}</div>`}`,
  );
}

// 4. Harness (Immutable Keys + Connect Guide + Emergency Stop)

export function renderAgents() {
  const active = state.agents.filter((a) => !a.revoked);

  return renderPageLayout(
    renderPageHead(
      `<h1 class="page-h1">${esc(t('navAgents'))}</h1>`,
      t('agentsSub'),
      `<button class="btn btn-primary" type="button" data-add-agent>${ICONS.plus}${esc(t('addAgent'))}</button>`,
      `<span class="card-count">${active.length}</span>`,
    ),
    active.length === 0
      ? `<div class="card">${renderEmpty(ICONS.bot, t('noAgentsTitle'), t('noAgentsDesc'))}</div>`
      : `<div class="card card-flush"><div class="agent-list">${active.map((ag) => {
        const g = ag.guardrails || {};
        const isRead = ag.access === 'read';
        const isExpired = isAgentExpired(ag);
        const isExpiringSoon = isAgentExpiringSoon(ag);
        const appsAtLimit = !isRead && g.max_apps > 0 && ag.app_count >= g.max_apps;
        const memAtLimit = !isRead && g.max_total_memory_mb > 0 && ag.allocated_memory_mb >= g.max_total_memory_mb;
        const scopeLabel = isRead ? t('levelRead') : t('levelFull');
        const cleanAgentNodes = (ag.allowed_nodes || []).filter((n) => !isNoneNodeSentinel(n));
        const srvText = !ag.allowed_nodes?.length
          ? t('serversAllBadge')
          : (cleanAgentNodes.length > 0 ? cleanAgentNodes.join(', ') : t('noAllowedServersShort'));
        const sharedApps = Array.isArray(ag.shared_apps) ? ag.shared_apps.filter(Boolean) : [];
        const runningByAgent = state.apps.filter((a) => a.agent_key_id === ag.id && a.status === 'running').length;
        return `<div class="agent-row">
          <div class="agent-row-main">
            <div class="row row-gap-sm">
              <span class="agent-name trunc">${esc(ag.name)}</span>
              <span class="badge ${isRead ? '' : 'badge-accent'}">${esc(scopeLabel)}</span>
              ${isExpired ? `<span class="badge badge-danger">${esc(t('expired'))}</span>` : ''}
              ${isExpiringSoon ? `<span class="badge badge-warn">${esc(t('expiringSoon'))}</span>` : ''}
            </div>
            <div class="key-card-meta">
              <span class="mono shrink-0">${esc(ag.prefix)}…</span>
              <span class="dot-sep">·</span>
              <span class="row nowrap row-gap-xs min-w-0" title="${esc(srvText)}">${ICONS.server}<span class="trunc">${esc(srvText)}</span></span>
              ${sharedApps.length > 0 ? `<span class="dot-sep">·</span><span class="row row-gap-xs"><span class="fs-xs t3">${esc(t('sharedAppsLabel'))}</span>${sharedApps.map((appName) => `<a class="badge mono" href="#/apps/${encodeURIComponent(appName)}">${esc(appName)}</a>`).join('')}</span>` : ''}
            </div>
            <div class="agent-facts">
              ${!isRead ? `<span>${esc(t('quotaApps'))} <strong${appsAtLimit ? ' class="is-warn"' : ''}>${ag.app_count} / ${g.max_apps ?? 0}</strong></span>
              <span>${esc(t('quotaMem'))} <strong${memAtLimit ? ' class="is-warn"' : ''}>${fmtMem(ag.allocated_memory_mb)} / ${fmtMem(g.max_total_memory_mb || 0)}</strong></span>
              <span>${esc(t('quotaCpu'))} <strong>${g.max_cpus || 0}c</strong></span>` : ''}
              <span>${esc(t('lastUsed'))} <strong>${esc(fmtRel(ag.last_used_at))}</strong></span>
              <span>${esc(t('expiryLabel'))} <strong${isExpiringSoon ? ' class="is-warn"' : ''}>${esc(fmtExpiry(ag.expires_at))}</strong></span>
            </div>
          </div>
          <div class="agent-row-actions">
            <button class="btn btn-sm btn-danger-ghost" type="button" data-revoke-agent="${esc(ag.id)}">${ICONS.trash}${esc(t('delete'))}</button>
            ${runningByAgent > 0 ? `<button class="btn btn-sm btn-danger" type="button" data-stop-agent-apps="${esc(ag.id)}">${ICONS.stop}${esc(t('stopAllAppsBtn'))} (${runningByAgent})</button>` : ''}
            ${!isExpired ? `<button class="btn btn-sm btn-primary" type="button" data-view-agent-key="${esc(ag.id)}">${ICONS.key}${esc(t('connectGuideBtn'))}</button>` : ''}
          </div>
        </div>`;
      }).join('')}</div></div>`,
  );
}

// 5. Network & Gateway (Single App URL Template + Edge Proxy Config)

export function renderDomainPresetsHtml(rawTemplate) {
  const root = inferRootDomainForPresets(rawTemplate);
  const { scheme, port } = readAppUrlSchemePortHint(rawTemplate);
  const presetPatterns = [
    `{app}.apps.${root}`,
    `app-{app}.${root}`,
    `{app}-app.${root}`,
  ].map((pattern) => formatAppUrlTemplate({ scheme, pattern, port }));
  return `<span class="field-hint mr-1">${esc(t('netPresetsLabel'))}</span>
    ${presetPatterns.map((p) => `<button type="button" class="chip chip-sm mono" data-domain-preset="${esc(p)}">${esc(p)}</button>`).join('')}`;
}

export function renderNetworkPreviewBox(draft) {
  const raw = formatAppUrlTemplate(draft).trim();
  const rawHub = (draft.hub_public_url || '').trim();
  const hubInfo = rawHub ? parseHubOriginInfo(rawHub) : null;

  if (rawHub && !hubInfo) {
    return `<div class="preview-banner is-warn"><span class="preview-banner-label">${esc(t('lblLivePreview'))}</span><span class="t2">${esc(t('errInvalidHubPublicUrl'))}</span></div>`;
  }
  const parsed = raw ? parseAppUrlTemplate(raw) : null;
  if (raw && !parsed) {
    return `<div class="preview-banner is-warn"><span class="preview-banner-label">${esc(t('lblLivePreview'))}</span><span class="t2">${esc(t('previewInvalid'))}</span></div>`;
  }
  if (!hubInfo && !parsed) {
    return `<div class="preview-banner is-warn"><span class="preview-banner-label">${esc(t('lblLivePreview'))}</span><span class="t2">${esc(t('previewEmpty'))}</span></div>`;
  }
  const primaryUrl = parsed ? parsed.formatUrl('demo') : '';

  return `<div class="preview-banner">
    <span class="preview-banner-label">${esc(t('lblLivePreview'))}</span>
    ${hubInfo ? `<div class="row between"><span class="t2">${esc(t('previewHubEndpoint'))}</span><span class="preview-url">${esc(hubInfo.origin)}</span></div>` : ''}
    ${parsed ? `<div class="row between"><span class="t2">${esc(t('previewDomainSample'))}</span><span class="preview-url">${esc(primaryUrl)}</span></div>` : ''}
  </div>`;
}

function renderDnsGuide(hub, apps) {
  const tunnel = state.proxyTab === 'cloudflare';
  const hubTls = hub?.isDomain && !hub.isHttp;
  const records = [];
  if (hub?.isDomain) {
    records.push([t('dnsConsole'), hub.host, t('dnsHubTarget')]);
  }
  if (apps && apps.parent !== 'localhost' && !apps.parent.endsWith('.localhost')) {
    records.push([t('dnsApps'), apps.wildcard, t('dnsAppsTarget')]);
  }
  if (!records.length) return `<div class="empty-inline">${esc(t('dnsEmpty'))}</div>`;

  return `<div class="dns-guide">
    <p class="card-desc">${esc(t(tunnel ? 'dnsTunnelHint' : 'dnsAddressHint'))}</p>
    <table class="dns-records" aria-label="DNS">
      <thead><tr>
        <th scope="col">${esc(t('dnsService'))}</th>
        <th scope="col">${esc(t('dnsName'))}</th>
        <th scope="col">${esc(t('dnsType'))}</th>
        <th scope="col">${esc(t('dnsTarget'))}</th>
      </tr></thead>
      <tbody>${records.map(([service, host, target]) => `<tr>
        <th scope="row">${esc(service)}</th>
        <td><div class="dns-host"><code>${esc(host)}</code>
          <button type="button" class="btn btn-icon-sm" data-copy="${esc(host)}" title="${esc(t('copy'))}" aria-label="${esc(t('copy'))} ${esc(host)}">${ICONS.copy}</button>
        </div></td>
        <td class="mono">${tunnel ? 'CNAME' : 'A / AAAA'}</td>
        <td>${tunnel ? '<code>&lt;UUID&gt;.cfargotunnel.com</code>' : esc(target)}</td>
      </tr>`).join('')}</tbody>
    </table>
    <p class="field-hint">${esc(t('dnsRelativeHint'))}</p>
    ${tunnel && records.length === 2 ? `<p class="field-hint">${esc(t('dnsSharedTunnel'))}</p>` : ''}
    ${hubTls || apps?.scheme === 'https' ? `<p class="field-hint">${esc(t(state.proxyTab === 'nginx' ? 'dnsNginxHttps' : 'dnsHttps'))}
      ${hubTls ? `<a href="https://github.com/L4nterns/berth/blob/main/docs/operations.md#https" target="_blank" rel="noopener noreferrer">${esc(t('dnsHttpsGuide'))}</a>` : ''}
    </p>` : ''}
  </div>`;
}

export function renderEdgeProxyCardHtml(draft) {
  const template = formatAppUrlTemplate(draft);
  const parsed = parseAppUrlTemplate(template);
  const hubInfo = parseHubOriginInfo(draft.hub_public_url || '');
  const hasDomain = Boolean(parsed);
  const hasHub = Boolean(hubInfo && hubInfo.isDomain);
  const listen = localDialAddr(state.settings.gateway_listen, '127.0.0.1:8082');
  const hubListen = localDialAddr(state.settings.hub_listen, '127.0.0.1:8081');
  const merged = {
    ...state.settings,
    ...draft,
    domain_pattern: template,
    hub_public_url: hubInfo ? hubInfo.origin : '',
  };
  const hubProxyLabel = state.proxyTab === 'caddy'
    ? 'Caddyfile (Hub)'
    : state.proxyTab === 'cloudflare'
      ? 'cloudflared-hub.yml'
      : 'berth-hub.conf';
  const appsProxyLabel = state.proxyTab === 'caddy'
    ? 'Caddyfile (Apps)'
    : state.proxyTab === 'cloudflare'
      ? 'cloudflared-apps.yml'
      : 'berth-apps.conf';

  if (!hasHub && !hasDomain) {
    return `<h2 class="card-title">${ICONS.globe}${esc(t('edgeProxyTitle'))}</h2>
      <div class="empty-inline">${esc(t('dnsEmpty'))}</div>`;
  }
  return `<div class="card-head">
    <div>
      <h2 class="card-title">${ICONS.globe}${esc(t('edgeProxyTitle'))}</h2>
    </div>
    <div class="seg seg-wide" role="group" aria-label="${esc(t('edgeProxyTitle'))}">
      <button type="button" class="seg-opt ${state.proxyTab === 'nginx' ? 'active' : ''}" data-proxy-tab="nginx" aria-pressed="${state.proxyTab === 'nginx' ? 'true' : 'false'}">Nginx</button>
      <button type="button" class="seg-opt ${state.proxyTab === 'caddy' ? 'active' : ''}" data-proxy-tab="caddy" aria-pressed="${state.proxyTab === 'caddy' ? 'true' : 'false'}">Caddy</button>
      <button type="button" class="seg-opt ${state.proxyTab === 'cloudflare' ? 'active' : ''}" data-proxy-tab="cloudflare" aria-pressed="${state.proxyTab === 'cloudflare' ? 'true' : 'false'}">Cloudflare</button>
    </div>
  </div>
  ${renderDnsGuide(hubInfo, parsed)}
  <div class="field mb-4">
    <div class="field-label">${esc(t('edgeProxyHubTitle', { hubListen }))}</div>
    ${hasHub
      ? preBox(generateHubProxyConfig(state.proxyTab, merged), false, hubProxyLabel)
      : `<div class="empty-inline">${esc(t('edgeProxyNeedHub'))}</div>`}
  </div>
  <div class="field mb-0">
    <div class="field-label">${esc(t('edgeProxyAppsTitle', { listen }))}</div>
    ${hasDomain
      ? preBox(generateAppsProxyConfig(state.proxyTab, merged), false, appsProxyLabel)
      : `<div class="empty-inline">${esc(t('edgeProxyNeedDomain'))}</div>`}
  </div>`;
}

export function renderNetwork() {
  const s = state.settings || {};
  const activeFilterApp = state.networkFilterApp !== 'all' && state.apps.some((a) => a.name === state.networkFilterApp)
    ? state.networkFilterApp
    : 'all';
  const filteredApps = (activeFilterApp === 'all'
    ? state.apps
    : state.apps.filter((a) => a.name === activeFilterApp)
  ).slice().sort((a, b) => a.name.localeCompare(b.name));
  const visibleRouteCount = filteredApps.filter((a) => Boolean(a.routes?.[0])).length;

  return renderPageLayout(
    renderPageHead(
      `<h1 class="page-h1">${esc(t('navNetwork'))}</h1>`,
      t('networkSub'),
    ),
    `<form id="network-form">
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">${ICONS.server}${esc(t('netHubTitle'))} <span class="badge ${hasConfiguredHubUrl() ? 'badge-ok' : 'badge-warn'}">${esc(hasConfiguredHubUrl() ? t('hubUrlSavedBadge') : t('hubUrlUnsetBadge'))}</span></h2>
            <div class="card-desc">${esc(t('netHubDesc'))}</div>
          </div>
          <button class="btn btn-sm btn-primary" type="submit" data-net-save="hub">${esc(t('save'))}</button>
        </div>
        <div class="field mb-0">
          <label class="field-label" for="net-hub-public-url">${esc(t('lblHubPublicUrl'))}</label>
          <input id="net-hub-public-url" name="hub_public_url" class="mono" type="text" inputmode="url" value="${esc(s.hub_public_url || '')}" placeholder="${esc(t('phHubPublicUrl'))}" maxlength="264" />
          <div class="chip-group mt-2">
            <button type="button" class="chip chip-sm mono" data-fill-current-origin="${esc(window.location.origin)}"><span class="trunc">${esc(t('fillCurrentOriginBtn', { origin: window.location.origin }))}</span></button>
          </div>
          <div class="field-hint">${esc(t('hintHubPublicUrl'))}</div>
          <div class="field-err mt-2" id="net-hub-err" role="alert" hidden></div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">${ICONS.globe}${esc(t('netAppsTitle'))} <span class="badge ${s.domain_pattern ? 'badge-ok' : 'badge-warn'}">${esc(s.domain_pattern ? t('hubUrlSavedBadge') : t('hubUrlUnsetBadge'))}</span></h2>
            <div class="card-desc">${esc(t('netAppsDesc'))}</div>
          </div>
          <button class="btn btn-sm btn-primary" type="submit" data-net-save="apps">${esc(t('save'))}</button>
        </div>
        <div class="field mb-0">
          <label class="field-label" for="net-domain-pattern">${esc(t('lblDomainPattern'))}</label>
          <input id="net-domain-pattern" name="domain_pattern" class="mono" type="text" value="${esc(formatAppUrlTemplate(s))}" placeholder="${esc(t('phDomainPattern'))}" maxlength="264" />
          <div class="chip-group mt-2" id="net-domain-presets">
            ${renderDomainPresetsHtml(formatAppUrlTemplate(s))}
          </div>
          <div class="field-hint">${esc(t('hintDomainPattern'))}</div>
          <div class="field-err mt-2" id="net-err" role="alert" hidden></div>
        </div>
      </div>

      <div class="net-save-bar">
        <div id="network-preview-wrap" class="preview-wrap">${renderNetworkPreviewBox(s)}</div>
        <span id="net-unsaved-pill" class="fs-xs shrink-0" hidden><span class="unsaved-pill">${esc(t('unsavedChanges'))}</span></span>
      </div>
    </form>

    <div class="card" id="edge-proxy-wrap">${renderEdgeProxyCardHtml(s)}</div>

    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">${ICONS.plug}${esc(t('routesTitle'))} <span class="card-count">${visibleRouteCount}</span></h2>
          <div class="card-desc">${esc(t('routesDesc'))}</div>
        </div>
        ${state.apps.length > 1 ? `<div class="row nowrap">
          ${renderSelect({
            id: 'network-filter-app',
            value: activeFilterApp,
            ariaLabel: t('routeAllApps'),
            compact: true,
            options: [
              { value: 'all', label: t('routeAllApps') },
              ...state.apps.map((a) => ({ value: a.name, label: a.name })),
            ],
          })}
        </div>` : ''}
      </div>
      ${state.apps.length === 0
        ? `<div class="empty-inline">${esc(t('routeNeedApps'))}</div>`
        : `<div class="endpoint-list">${filteredApps.map((app) => {
          const r = Array.isArray(app.routes) ? app.routes[0] : null;
          if (!r) {
            return `<div class="endpoint-row">
              <div class="endpoint-row-main">
                <a href="#/apps/${encodeURIComponent(app.name)}" class="mono fw-700">${esc(app.name)}</a>
                <span class="badge">${ICONS.server}${esc(app.node_name)}</span>
                <span class="badge">${ICONS.lock}${esc(t('routeInternalOnly'))}</span>
                ${statusBadge(app)}
              </div>
            </div>`;
          }
          const addr = r.public_url || r.domain || '';
          const isLiveUrl = isHttpAddress(r.public_url) && routeEffectiveStatus(app) === 'running';
          return `<div class="endpoint-row">
            <div class="endpoint-row-main">
              <a href="#/apps/${encodeURIComponent(app.name)}" class="mono fw-700">${esc(app.name)}</a>
              <span class="badge">${ICONS.server}${esc(app.node_name)}</span>
              ${isLiveUrl
                ? `<a class="endpoint-url max-w-url trunc" href="${esc(r.public_url)}" target="_blank" rel="noopener noreferrer" title="${esc(addr)}">${esc(addr)}</a>`
                : `<span class="endpoint-url max-w-url trunc" title="${esc(addr)}">${esc(addr)}</span>`}
              <span class="endpoint-port">→ :${Number(r.container_port) || 0}</span>
              ${renderRouteStatusPill(app)}
            </div>
            <div class="row nowrap row-gap-xs shrink-0">
              ${r.public_url ? `<button class="btn btn-icon-sm" type="button" data-copy="${esc(r.public_url)}" title="${esc(t('copy'))}" aria-label="${esc(t('copy'))}">${ICONS.copy}</button>` : ''}
              ${isLiveUrl ? `<a class="btn btn-icon-sm" href="${esc(r.public_url)}" target="_blank" rel="noopener noreferrer" title="${esc(t('open'))}" aria-label="${esc(t('open'))}">${ICONS.ext}</a>` : ''}
            </div>
          </div>`;
        }).join('')}</div>`}
    </div>`,
  );
}

// 6. Activity Audit Log (Server-Side Cursor Pagination & Filtering)

function renderActivityRow(entry) {
  const meta = activityMeta(entry);
  return `<div class="activity-row">
    <span class="activity-pip cat-${esc(meta.cat)}"></span>
    <div class="activity-main">
      <div class="activity-title"><strong>${esc(meta.label)}</strong><span class="mono t2">${esc(entry.target)}</span></div>
      <div class="activity-sub">
        <span class="shrink-0">${esc(entry.actor)}</span>
        ${entry.detail ? `<span class="trunc" title="${esc(entry.detail)}">${esc(entry.detail)}</span>` : ''}
        ${entry.remote_ip ? `<span class="mono shrink-0">${esc(entry.remote_ip)}</span>` : ''}
      </div>
    </div>
    <time class="activity-time mono"${entry.created_at ? ` datetime="${esc(entry.created_at)}"` : ''} title="${esc(fmtTime(entry.created_at))}">${esc(fmtRel(entry.created_at))}</time>
  </div>`;
}

export function renderActivityListHtml() {
  if (state.activityLoading && !state.activityLoaded) {
    return renderSkeletonLines(4);
  }
  const hasFilters = state.activityFilter !== 'all' || Boolean(state.activityQuery.trim());
  if (!state.activityItems.length) {
    return hasFilters
      ? renderEmpty(ICONS.filter, t('noMatchingActivity'), '', `<button class="btn btn-sm" type="button" data-clear-activity>${esc(t('clearFilters'))}</button>`)
      : renderEmpty(ICONS.activity, t('noActivity'), '');
  }
  return `<div>${state.activityItems.map(renderActivityRow).join('')}</div>
    <div class="activity-foot">
      <span class="t3 fs-sm">${esc(t('activityShownFmt', { n: state.activityItems.length, t: state.activityTotal }))}</span>
      ${state.activityHasMore ? `<button class="btn btn-sm" type="button" data-load-more ${state.activityLoading ? 'disabled' : ''}>${esc(t('activityLoadMore'))}</button>` : ''}
    </div>`;
}

export function renderActivity() {
  const filters = [
    ['all', t('activityAll')], ['deploy', t('activityDeploy')], ['apps', t('activityApps')],
    ['agents', t('activityAgents')], ['servers', t('activityServers')], ['security', t('activitySecurity')],
  ];
  const toolbar = `<div class="toolbar">
    <label class="search-field">${ICONS.search}<input id="activity-search" type="search" value="${esc(state.activityQuery)}" placeholder="${esc(t('activitySearchPh'))}" aria-label="${esc(t('activitySearchPh'))}" /></label>
    <div class="chip-group">${filters.map(([v, lbl]) => {
      const active = state.activityFilter === v;
      return `<button class="chip ${active ? 'active' : ''}" type="button" data-activity-filter="${v}" aria-pressed="${active ? 'true' : 'false'}">${esc(lbl)}</button>`;
    }).join('')}</div>
  </div>`;

  return renderPageLayout(
    renderPageHead(`<h1 class="page-h1">${esc(t('navActivity'))}</h1>`, t('activitySub')),
    `<div class="card"><div id="activity-list">${renderActivityListHtml()}</div></div>`,
    toolbar,
  );
}
