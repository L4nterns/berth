import { ICONS } from './icons.js';
import {
  state, t, esc, fmtMem, DEFAULT_TRUSTED_LIST,
  effectiveHubOrigin, isLoopbackOrigin, hasConfiguredHubUrl,
  validHarnessName, skillSetupCmd, skillPromptText, nodeJoinSystemdCmd,
} from './core.js';
import { codeBox, preBox, renderSwitch, renderSelect, renderPasswordInput } from './ui.js';

function renderPipeline(stage, failed = false) {
  const steps = [
    { key: 'pull', label: t('pipePull') },
    { key: 'start', label: t('pipeStart') },
    { key: 'health', label: t('pipeHealth') },
    { key: 'live', label: t('pipeLive') },
  ];
  const stageIdx = {
    pull: 0, pulling: 0, importing: 0,
    start: 1, starting: 1, container: 1,
    health: 2, healthcheck: 2, running: 2,
    done: 4, live: 4, failed: 0,
  }[stage] ?? 0;

  return `<div class="pipeline">${steps.map((s, idx) => {
    let cls = '';
    if (failed) cls = idx < stageIdx ? 'done' : idx === stageIdx ? 'fail' : '';
    else if (stageIdx >= 4 || idx < stageIdx) cls = 'done';
    else if (idx === stageIdx) cls = 'active';
    return `<div class="pipe-step ${cls}">${esc(s.label)}</div>`;
  }).join('')}</div>`;
}

// 1. Server Add / Edit & Live Connection Watcher

export function renderNodeAdvancedSummary(d) {
  const n = Number(d?.maxImageSizeMb);
  if (!Number.isFinite(n) || n < 0) return '?';
  return n === 0 ? t('unlimited') : fmtMem(n);
}

function renderNodeModal(m) {
  const edit = Boolean(m.node);
  if (edit) {
    const body = `<form id="node-form">
      <div class="field">
        <label class="field-label" for="node-name-in">${esc(t('lblServerName'))}</label>
        <input id="node-name-in" name="name" type="text" value="${esc(m.node?.name || '')}" placeholder="${esc(t('phServerName'))}" maxlength="40" required autofocus />
      </div>
      <div class="field">
        <label class="field-label" for="node-region-in">${esc(t('lblRegion'))}</label>
        <input id="node-region-in" name="region" type="text" value="${esc(m.node?.region || t('defaultRegion'))}" placeholder="${esc(t('phRegion'))}" maxlength="32" required />
      </div>
      <div class="field-err" id="node-err" role="alert" hidden></div>
    </form>`;
    const foot = `<button class="btn" type="button" data-modal-close>${esc(t('cancel'))}</button>
      <button class="btn btn-primary" type="submit" form="node-form">${esc(t('save'))}</button>`;
    return {
      type: 'node',
      title: t('editNode'),
      body,
      foot,
      size: 'modal-sm',
    };
  }

  const d = m.draft || {
    name: '',
    region: t('defaultRegion'),
    colocated: false,
    requireGvisor: false,
    remotePull: true,
    pullScope: 'trusted',
    customImages: DEFAULT_TRUSTED_LIST.join(', '),
    maxImageSizeMb: 2048,
    advancedOpen: false,
  };
  const remotePull = d.remotePull !== false;
  const pullScope = d.pullScope === 'custom' ? 'custom' : 'trusted';
  const pullDetail = pullScope === 'trusted'
    ? `<div class="field-hint mono">${esc(DEFAULT_TRUSTED_LIST.join(', '))}</div>`
    : `<textarea id="node-images-in" name="custom_images" rows="2" placeholder="${esc(t('nodePolicyCustomPh'))}" aria-label="${esc(t('lblRemotePullScope'))}">${esc(d.customImages || '')}</textarea>
      <div class="field-hint">${esc(t('nodePolicyCustomHint'))}</div>`;

  const body = `<form id="node-form">
    <div class="grid-2">
      <div class="field">
        <label class="field-label" for="node-name-in">${esc(t('lblServerName'))}</label>
        <input id="node-name-in" name="name" type="text" value="${esc(d.name)}" placeholder="${esc(t('phServerName'))}" maxlength="40" required autofocus />
      </div>
      <div class="field">
        <label class="field-label" for="node-region-in">${esc(t('lblRegion'))}</label>
        <input id="node-region-in" name="region" type="text" value="${esc(d.region)}" placeholder="${esc(t('phRegion'))}" maxlength="32" required />
      </div>
    </div>

    <div class="grid-2">
      ${renderSwitch('colocated', Boolean(d.colocated), t('joinOptColocated'), t('joinOptColocatedDesc'), 'node-colocated-chk')}
      ${renderSwitch('require_gvisor', Boolean(d.requireGvisor), t('joinOptGvisor'), t('joinOptGvisorDesc'), 'node-gvisor-chk')}
    </div>

    <div class="field">
      ${renderSwitch('remote_pull', remotePull, t('lblRemotePullSwitch'), t('descRemotePullSwitch'), 'node-remote-pull-chk')}
      ${remotePull ? `<div class="mt-3">
        <span class="field-label">${esc(t('lblRemotePullScope'))}</span>
        <div class="seg mb-2" role="group" aria-label="${esc(t('lblRemotePullScope'))}">
          <button type="button" class="seg-opt ${pullScope === 'trusted' ? 'active' : ''}" data-node-pull-scope="trusted" aria-pressed="${pullScope === 'trusted' ? 'true' : 'false'}">${esc(t('imagePolicyTrusted'))}</button>
          <button type="button" class="seg-opt ${pullScope === 'custom' ? 'active' : ''}" data-node-pull-scope="custom" aria-pressed="${pullScope === 'custom' ? 'true' : 'false'}">${esc(t('nodePullScopeCustom'))}</button>
        </div>
        ${pullDetail}
      </div>` : ''}
    </div>

    <details class="advanced" id="node-advanced-details" ${d.advancedOpen ? 'open' : ''}>
      <summary>
        <span>${esc(t('nodeAdvancedTitle'))}</span>
        <span class="mono t3 ml-auto" id="node-adv-summary">${esc(renderNodeAdvancedSummary(d))}</span>
      </summary>
      <div class="advanced-body">
        <div class="field mb-0">
          <label class="field-label" for="node-max-img">${esc(t('lblMaxImageSizeMb'))}</label>
          <input id="node-max-img" name="max_image_size_mb" class="mono" type="number" min="0" max="1048576" value="${Number.isFinite(d.maxImageSizeMb) ? d.maxImageSizeMb : ''}" />
        </div>
      </div>
    </details>
    <div class="field-err mt-2" id="node-err" role="alert" hidden></div>
  </form>`;

  const foot = `<button class="btn" type="button" data-modal-close>${esc(t('cancel'))}</button>
    <button class="btn btn-primary" type="submit" form="node-form">${esc(t('genJoinCmd'))}</button>`;
  return {
    type: 'node',
    title: t('addServer'),
    body,
    foot,
    size: 'modal-lg',
  };
}

function renderHubUrlCallout() {
  const origin = effectiveHubOrigin();
  if (!hasConfiguredHubUrl()) {
    return `<div class="callout callout-warn">
      <div class="callout-msg">${ICONS.alert}<span>${esc(t('hubUnsetWarn', { origin }))}</span></div>
      <button class="btn btn-sm" type="button" data-goto-network>${esc(t('gotoNetworkBtn'))}</button>
    </div>`;
  }
  if (!isLoopbackOrigin(origin)) return '';
  return `<div class="callout callout-warn">
    <div class="callout-msg">${ICONS.alert}<span>${esc(t('loopbackHubWarn', { origin }))}</span></div>
    <button class="btn btn-sm" type="button" data-goto-network>${esc(t('gotoNetworkBtn'))}</button>
  </div>`;
}

function renderNodeJoinModal(m) {
  const liveNode = state.nodes.find((n) => n.id === m.nodeId) || null;
  const isEnrolled = Boolean(liveNode?.enrolled);
  const isOnline = Boolean(liveNode?.online);
  const showInspect = Boolean(liveNode && (isOnline || isEnrolled) && state.selectedNode?.id !== liveNode.id);

  const statusBox = isOnline
    ? `<div class="waiting-box is-online">
        <span class="pulse-dot"></span>
        <div>
          <div class="waiting-title">${esc(t('joinConnectedTitle', { name: liveNode.name }))}</div>
          <div class="field-hint">${esc(t('joinConnectedDesc', { runtime: liveNode.configured_runtime || 'docker', cpus: liveNode.cpu_cores, mem: fmtMem(liveNode.total_memory_mb) }))}</div>
          <div class="field-hint mt-1">${esc(t('joinTokenConsumedNote'))}</div>
        </div>
      </div>`
    : isEnrolled
      ? `<div class="waiting-box is-online">
          <span class="pulse-dot"></span>
          <div>
            <div class="waiting-title">${esc(t('joinEnrolledTitle', { name: liveNode.name }))}</div>
            <div class="field-hint">${esc(t('joinEnrolledDesc'))}</div>
          </div>
        </div>`
      : `<div class="waiting-box">
          <span class="pulse-dot-warn"></span>
          <div>
            <div class="waiting-title">${esc(t('joinWaitingTitle', { name: m.nodeName }))}</div>
            <div class="field-hint">${esc(t('joinWaitingDesc'))}</div>
          </div>
        </div>`;

  const body = isEnrolled
    ? statusBox
    : `${statusBox}
    ${!liveNode?.colocated ? renderHubUrlCallout() : ''}
    <div class="field">
      <div class="field-label">${esc(t('joinCmdLabel'))}</div>
      <div class="field-hint mb-2">${esc(t('joinSystemdHint'))}</div>
      ${preBox(nodeJoinSystemdCmd(liveNode), true, 'sh')}
    </div>
    <div class="field">
      <div class="field-label">${esc(t('joinTokenLabel'))}</div>
      <div class="field-hint mb-2">${esc(t('joinTokenPasteHint'))}</div>
      ${codeBox(m.joinToken)}
    </div>`;

  const foot = `<button class="btn" type="button" data-modal-close>${esc(t('close'))}</button>
    ${!isEnrolled ? `<button class="btn btn-danger" type="button" data-rotate-node-token="${esc(m.nodeId)}">${ICONS.refresh}${esc(t('rotateKey'))}</button>` : ''}
    ${showInspect ? `<button class="btn btn-primary" type="button" data-open-node-modal="${esc(liveNode.id)}">${esc(t('details'))}</button>` : ''}`;

  return {
    type: 'node_join',
    title: t('joinModalTitle', { name: m.nodeName }),
    body,
    foot,
    size: 'modal-lg',
  };
}

// 2. Harness Key Create (Immutable) & Universal Connect Guide

function checkChip(name, value, label, checked) {
  return `<label class="check-chip">
    <input type="checkbox" name="${esc(name)}" value="${esc(value)}" ${checked ? 'checked' : ''} />
    <span class="check-chip-box">${ICONS.check}</span>
    <span class="mono trunc">${esc(label)}</span>
  </label>`;
}

export function renderAgentGuardrailSummary(d) {
  const apps = Number.isFinite(d.maxApps) ? d.maxApps : '?';
  const mem = Number.isFinite(d.maxTotalMemoryMb) && d.maxTotalMemoryMb > 0 ? fmtMem(d.maxTotalMemoryMb) : '?';
  const cpus = Number.isFinite(d.maxCpus) && d.maxCpus > 0 ? d.maxCpus : '?';
  return `<span class="mono t3">${esc(t('guardrailSummaryFmt', { apps, mem, cpus }))}</span>`;
}

function renderAgentModal(m) {
  const d = m.draft;
  const isRead = d.access === 'read';
  const selectedNodeSet = new Set(d.allowedNodes || []);
  const eligibleApps = d.serverMode === 'selected'
    ? state.apps.filter((a) => selectedNodeSet.has(a.node_name))
    : state.apps;
  const selectedEligibleCount = eligibleApps.filter((a) => d.sharedApps.includes(a.name)).length;
  const allEligibleSelected = eligibleApps.length > 0 && selectedEligibleCount === eligibleApps.length;

  const body = `<form id="agent-form">
    <div class="grid-2">
      <div class="field">
        <label class="field-label" for="agent-name-in">${esc(t('lblAgentName'))}</label>
        <input id="agent-name-in" name="name" type="text" value="${esc(d.name)}" placeholder="${esc(t('phAgentName'))}" maxlength="64" required autofocus />
      </div>
      <div class="field">
        <label class="field-label" for="agent-expiry-sel-btn">${esc(t('lblExpiry'))}</label>
        ${renderSelect({
          id: 'agent-expiry-sel',
          name: 'expiry',
          value: d.expiry,
          ariaLabel: t('lblExpiry'),
          options: [
            { value: '7', label: t('expiry7') },
            { value: '30', label: t('expiry30') },
            { value: '90', label: t('expiry90') },
            { value: 'unlimited', label: t('expiryUnlimited') },
          ],
        })}
      </div>
    </div>

    <div class="field">
      <span class="field-label">${esc(t('lblAccess'))}</span>
      <div class="grid-2" role="group" aria-label="${esc(t('lblAccess'))}">
        <button type="button" class="choice-card ${!isRead ? 'active' : ''}" data-agent-access="full" aria-pressed="${!isRead ? 'true' : 'false'}">
          <span class="choice-title">${esc(t('levelFull'))}</span>
          <span class="choice-desc">${esc(t('levelFullDesc'))}</span>
        </button>
        <button type="button" class="choice-card ${isRead ? 'active' : ''}" data-agent-access="read" aria-pressed="${isRead ? 'true' : 'false'}">
          <span class="choice-title">${esc(t('levelRead'))}</span>
          <span class="choice-desc">${esc(t('levelReadDesc'))}</span>
        </button>
      </div>
    </div>

    <div class="field">
      <span class="field-label">${esc(isRead ? t('lblVisibleServers') : t('lblAllowedServers'))}</span>
      <div class="seg mb-2" role="group" aria-label="${esc(isRead ? t('lblVisibleServers') : t('lblAllowedServers'))}">
        <button type="button" class="seg-opt ${d.serverMode === 'all' ? 'active' : ''}" data-agent-srv-mode="all" aria-pressed="${d.serverMode === 'all' ? 'true' : 'false'}">${esc(t('srvModeAll'))}</button>
        <button type="button" class="seg-opt ${d.serverMode === 'selected' ? 'active' : ''}" data-agent-srv-mode="selected" aria-pressed="${d.serverMode === 'selected' ? 'true' : 'false'}">${esc(t('srvModeSelected'))}</button>
      </div>
      ${d.serverMode === 'selected' ? `<div class="check-chip-group">
        ${state.nodes.length === 0
          ? `<span class="t3">${esc(t('noServersTitle'))}</span>`
          : state.nodes.map((n) => checkChip('allowed_nodes', n.name, n.name, d.allowedNodes.includes(n.name))).join('')}
      </div>` : ''}
    </div>

    ${state.apps.length > 0 ? `<div class="field">
      <div class="row between mb-1">
        <span class="field-label mb-0">${esc(isRead ? t('lblVisibleApps') : t('lblSharedApps'))}</span>
        ${eligibleApps.length > 1 ? `<button type="button" class="btn btn-ghost btn-sm" data-agent-apps-toggle="${allEligibleSelected ? 'none' : 'all'}">${esc(allEligibleSelected ? t('clearSelection') : t('selectAll'))}</button>` : ''}
      </div>
      ${eligibleApps.length === 0
        ? `<div class="field-hint">${esc(t('hintNoAppsOnSelectedServers'))}</div>`
        : `<div class="check-chip-group">
          ${eligibleApps.map((a) => checkChip('shared_apps', a.name, a.name, d.sharedApps.includes(a.name))).join('')}
        </div>
        ${isRead && selectedEligibleCount === 0
          ? `<div class="risk-note is-subtle mt-2">${ICONS.alert}<span>${esc(t('hintReadOnlyNoApps'))}</span></div>`
          : `<div class="field-hint">${esc(isRead ? t('hintVisibleApps') : t('hintSharedApps'))}</div>`}`}
    </div>` : ''}

    ${!isRead ? `<details class="advanced" id="agent-advanced-details" ${d.advancedOpen ? 'open' : ''}>
      <summary>
        <span>${esc(t('advancedCaps'))}</span>
        <span class="row row-gap-xs ml-auto justify-end" id="agent-guardrail-summary">${renderAgentGuardrailSummary(d)}</span>
      </summary>
      <div class="advanced-body">
        <div class="grid-2">
          <div class="field"><label class="field-label" for="agent-max-apps">${esc(t('lblMaxApps'))}</label><input id="agent-max-apps" name="max_apps" class="mono" type="number" min="0" max="500" value="${Number.isFinite(d.maxApps) ? d.maxApps : ''}" /></div>
          <div class="field"><label class="field-label" for="agent-max-cpus">${esc(t('lblMaxCpus'))}</label><input id="agent-max-cpus" name="max_cpus" class="mono" type="number" step="0.05" min="0.1" max="64" value="${Number.isFinite(d.maxCpus) ? d.maxCpus : ''}" /></div>
          <div class="field mb-0"><label class="field-label" for="agent-max-mem">${esc(t('lblMaxMemApp'))}</label><input id="agent-max-mem" name="max_memory_mb" class="mono" type="number" min="32" max="65536" value="${Number.isFinite(d.maxMemoryMb) ? d.maxMemoryMb : ''}" /></div>
          <div class="field mb-0"><label class="field-label" for="agent-total-mem">${esc(t('lblTotalMemPool'))}</label><input id="agent-total-mem" name="max_total_memory_mb" class="mono" type="number" min="32" max="131072" value="${Number.isFinite(d.maxTotalMemoryMb) ? d.maxTotalMemoryMb : ''}" /></div>
        </div>
      </div>
    </details>` : ''}
    <div class="field-hint mt-3">${esc(t('hintKeyImmutable'))}</div>
    <div class="field-err mt-2" id="agent-err" role="alert" hidden></div>
  </form>`;

  const foot = `<button class="btn" type="button" data-modal-close>${esc(t('cancel'))}</button>
    <button class="btn btn-primary" type="submit" form="agent-form">${esc(t('addAgent'))}</button>`;

  return {
    type: 'agent',
    title: t('addAgent'),
    body,
    foot,
    size: 'modal-lg',
  };
}

function renderAgentConnectModal(m) {
  const suggested = m.agentName.toLowerCase().replaceAll(' ', '-');
  const name = m.harness ?? (validHarnessName(suggested) ? suggested : '');
  const body = `${renderHubUrlCallout()}
    <div class="field">
      <label class="field-label" for="local-harness">${esc(t('localHarness'))}</label>
      <input id="local-harness" type="text" value="${esc(name)}" placeholder="codex / claude-code / cursor" maxlength="63" autocomplete="off" spellcheck="false" aria-describedby="local-harness-hint" autofocus />
      <div id="local-harness-hint" class="field-hint">${esc(t('localHarnessHint'))}</div>
    </div>
    <div id="connect-steps">${renderConnectSteps(m, name)}</div>`;

  const foot = `<button class="btn" type="button" data-modal-close>${esc(t('close'))}</button>
    <button class="btn btn-danger" type="button" data-rotate-agent="${esc(m.agentId)}">${ICONS.refresh}${esc(t('rotateKey'))}</button>`;

  return {
    type: 'agent_connect',
    title: t('connectModalTitle', { name: m.agentName }),
    body,
    foot,
    size: 'modal-lg',
  };
}

export function renderConnectSteps(m, name) {
  if (!validHarnessName(name)) {
    return name ? `<div class="field-err" role="alert">${esc(t('invalidHarness'))}</div>` : '';
  }
  const skillOs = state.skillOs;
  const command = skillSetupCmd(skillOs, name, m.agentId);
  if (!command) return `<div class="field-err" role="alert">${esc(t('loadErrorDesc'))}</div>`;
  return `<div class="field">
      <div class="row between mb-1">
        <div class="field-label">${esc(t('skillStep1PromptLabel'))}</div>
        <a class="btn btn-sm btn-ghost" href="${esc(effectiveHubOrigin())}/api/v1/skill/SKILL.md" target="_blank" rel="noopener noreferrer">${ICONS.ext}<span>${esc(t('openSkillMd'))}</span></a>
      </div>
      ${preBox(skillPromptText(name), true, 'prompt')}
    </div>
    <div class="field">
      <div class="row between mb-1">
        <div class="field-label">${esc(t('skillStep2CredLabel'))}</div>
        <div class="seg seg-compact" role="group" aria-label="${esc(t('skillStep2CredLabel'))}">
          <button type="button" class="seg-opt ${skillOs === 'win' ? 'active' : ''}" data-skill-os="win" aria-pressed="${skillOs === 'win' ? 'true' : 'false'}">${esc(t('skillOsWin'))}</button>
          <button type="button" class="seg-opt ${skillOs === 'unix' ? 'active' : ''}" data-skill-os="unix" aria-pressed="${skillOs === 'unix' ? 'true' : 'false'}">${esc(t('skillOsUnix'))}</button>
        </div>
      </div>
      <div class="field-hint mb-2">${esc(t(skillOs === 'win' ? 'skillTerminalWin' : 'skillTerminalUnix'))}</div>
      ${preBox(command, true, skillOs === 'win' ? 'powershell' : 'sh')}
    </div>
    <div class="field">
      <div class="field-label">${esc(t('skillStep3KeyLabel'))}</div>
      ${codeBox(m.token)}
    </div>`;
}

// 3. Confirm, Release Deploy Log & Change Password

function renderConfirmModal(m) {
  const body = `<p class="modal-lead" id="modal-confirm-desc">${esc(m.desc)}</p>
    ${m.purgeOption ? renderSwitch('purge_data', false, t('purgeDataLabel'), m.purgeDesc || t('purgeDataDesc')) : ''}`;
  const foot = `<button class="btn" type="button" data-modal-close>${esc(t('cancel'))}</button>
    <button class="btn ${m.danger ? 'btn-danger' : 'btn-primary'}" type="button" data-confirm-ok>${esc(m.confirmText || t('confirm'))}</button>`;
  return {
    type: 'confirm',
    title: m.title,
    body,
    foot,
    size: 'modal-sm',
  };
}

function renderRelLogModal(m) {
  const body = `<div class="log-box log-box-lg" role="log" tabindex="0">${esc(m.log || t('noDeployLog'))}</div>`;
  const foot = `<button class="btn" type="button" data-modal-close>${esc(t('close'))}</button>`;
  return {
    type: 'rel_log',
    title: `${t('deployLogTitle')} · ${m.releaseId}`,
    body,
    foot,
    size: 'modal-lg',
  };
}

function renderChangePasswordModal() {
  const body = `<form id="password-form">
    <p class="modal-lead">${esc(t('changePasswordDesc'))}</p>
    <div class="field">
      <label class="field-label" for="pw-current">${esc(t('currentPassword'))}</label>
      ${renderPasswordInput({ id: 'pw-current', name: 'current_password', autocomplete: 'current-password', minlength: 1, maxlength: 256, required: true, autofocus: true })}
    </div>
    <div class="field">
      <label class="field-label" for="pw-new">${esc(t('newPassword'))}</label>
      ${renderPasswordInput({ id: 'pw-new', name: 'new_password', autocomplete: 'new-password', minlength: 10, maxlength: 256, required: true })}
    </div>
    <div class="field">
      <label class="field-label" for="pw-confirm">${esc(t('confirmNewPassword'))}</label>
      ${renderPasswordInput({ id: 'pw-confirm', name: 'confirm_password', autocomplete: 'new-password', minlength: 10, maxlength: 256, required: true })}
    </div>
    <div class="field-err" id="pw-err" role="alert" hidden></div>
  </form>`;
  const foot = `<button class="btn" type="button" data-modal-close>${esc(t('cancel'))}</button>
    <button class="btn btn-primary" type="submit" form="password-form">${esc(t('save'))}</button>`;
  return {
    type: 'change_password',
    title: t('changePasswordTitle'),
    body,
    foot,
    size: 'modal-sm',
  };
}

export function buildModalSpec() {
  const m = state.modal;
  if (!m) return null;
  if (m.type === 'node') return renderNodeModal(m);
  if (m.type === 'node_join') return renderNodeJoinModal(m);
  if (m.type === 'agent') return renderAgentModal(m);
  if (m.type === 'agent_connect') return renderAgentConnectModal(m);
  if (m.type === 'confirm') return renderConfirmModal(m);
  if (m.type === 'rel_log') return renderRelLogModal(m);
  if (m.type === 'change_password') return renderChangePasswordModal();
  return null;
}

export function renderModalFrame(spec, entering = false) {
  const isConfirm = spec.type === 'confirm';
  const role = isConfirm ? 'alertdialog' : 'dialog';
  const describedBy = isConfirm ? ' aria-describedby="modal-confirm-desc"' : '';
  return `<div class="modal-backdrop">
    <div class="modal ${spec.size || ''} ${entering ? 'is-entering' : ''}" data-modal-type="${esc(spec.type)}" role="${role}" aria-modal="true" aria-labelledby="modal-title-el"${describedBy}>
      <div class="modal-head">
        <h2 class="modal-title" id="modal-title-el">${esc(spec.title)}</h2>
      </div>
      <div class="modal-body" id="modal-body-el">${spec.body}</div>
      <div class="modal-foot" id="modal-foot-el" ${spec.foot ? '' : 'hidden'}>${spec.foot || ''}</div>
    </div>
  </div>`;
}

// Command Palette & Floating Live Deploy

export function renderCmdkListHtml() {
  const groups = [];
  let idx = 0;
  for (const it of state.cmdkItems) {
    let g = groups.find((x) => x.label === it.group);
    if (!g) { g = { label: it.group, items: [] }; groups.push(g); }
    g.items.push({ ...it, idx: idx++ });
  }
  return groups.length === 0
    ? `<div class="empty-inline-center">${esc(t('cmdkEmpty'))}</div>`
    : groups.map((g) => `<div class="cmdk-group-label" role="presentation">${esc(g.label)}</div>
      ${g.items.map((it) => `<button type="button" id="cmdk-opt-${it.idx}" role="option" aria-selected="${it.idx === state.cmdkIdx ? 'true' : 'false'}" class="cmdk-item ${it.idx === state.cmdkIdx ? 'active' : ''}" data-cmdk-idx="${it.idx}">
        <span class="row nowrap">${it.icon}<span>${esc(it.label)}</span></span>
        ${it.hint ? `<span class="mono t3 fs-xs">${esc(it.hint)}</span>` : ''}
      </button>`).join('')}`).join('');
}

export function renderCmdkFrame(entering = false) {
  const activeOpt = state.cmdkItems.length > 0 ? `cmdk-opt-${state.cmdkIdx}` : '';
  return `<div class="modal-backdrop cmdk-backdrop" data-cmdk-backdrop>
    <div class="cmdk-box ${entering ? 'is-entering' : ''}" role="dialog" aria-modal="true" aria-label="${esc(t('searchHint'))}">
      <div class="cmdk-search">
        ${ICONS.search}
        <input id="cmdk-input" class="cmdk-input" type="text" value="${esc(state.cmdkQuery)}" placeholder="${esc(t('searchHint'))}" autocomplete="off" role="combobox" aria-autocomplete="list" aria-expanded="true" aria-controls="cmdk-list"${activeOpt ? ` aria-activedescendant="${activeOpt}"` : ''} />
      </div>
      <div class="cmdk-list" id="cmdk-list" role="listbox">${renderCmdkListHtml()}</div>
      <div class="cmdk-foot"><span>${esc(t('cmdkHint'))}</span><span class="mono">Berth v${esc(state.hubVersion)}</span></div>
    </div>
  </div>`;
}

export function renderLiveDeploy() {
  const d = state.liveDeploy;
  if (!d) return '';
  const pipeStage = d.failed ? (d.failedStage || d.lastActiveStage || d.stage) : d.stage;
  const iconCls = d.done ? 'row text-ok' : d.failed ? 'row text-danger' : 'row';
  return `<div id="live-deploy-el" class="live-deploy-card ${d.failed ? 'is-failed' : ''}" data-live-deploy-app="${esc(d.app)}" data-live-deploy-rel="${esc(d.release_id || '')}">
    <div class="row between mb-2">
      <div class="row row-gap-sm">
        <span class="${iconCls}" data-live-deploy-icon>${d.done ? ICONS.checkCircle : d.failed ? ICONS.alert : '<span class="pulse-dot"></span>'}</span>
        <a href="#/apps/${encodeURIComponent(d.app)}" class="mono fw-700">${esc(d.app)}</a>
        <span class="badge" data-live-deploy-badge>${esc(d.release_id || d.stage)}</span>
      </div>
      <button class="btn btn-ghost btn-icon-sm" type="button" data-close-live-deploy aria-label="${esc(t('close'))}">${ICONS.close}</button>
    </div>
    ${renderPipeline(pipeStage, d.failed)}
    <div class="log-box" data-live-deploy-log role="log" tabindex="0">${esc((d.logs || []).slice(-80).join('\n') || d.message || '')}</div>
  </div>`;
}
