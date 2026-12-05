import { ICONS } from './icons.js';
import {
  state, t, esc, fmtMem, isIpOnlyGateway, agentOwnerScope,
  clampDraftToCeiling, mcpConfigJson, localMcpConfigJson, claudeCodeCmd, claudeCodeLocalCmd,
  skillSetupCmd, skillPromptText, cliLoginCmd,
  nodeJoinQuickCmd, nodeJoinSystemdCmd,
} from './core.js';
import { codeBox, preBox, renderSwitch, renderPasswordInput } from './views.js';

export function renderPipeline(stage, failed = false) {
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

// ---------------------------------------------------------------------------
// 1. Server Add / Edit & Live Connection Watcher
// ---------------------------------------------------------------------------

function renderNodeModal(m) {
  const edit = Boolean(m.node);
  const body = `<form id="node-form">
    <div class="field">
      <label class="field-label" for="node-name-in">${esc(t('lblServerName'))}</label>
      <input id="node-name-in" name="name" type="text" value="${esc(m.node?.name || '')}" placeholder="${esc(t('phServerName'))}" maxlength="40" required autofocus />
    </div>
    <div class="field">
      <label class="field-label" for="node-region-in">${esc(t('lblRegion'))}</label>
      <input id="node-region-in" name="region" type="text" value="${esc(m.node?.region || 'default')}" placeholder="${esc(t('phRegion'))}" maxlength="32" required />
    </div>
    <div class="field-err" id="node-err" role="alert" hidden></div>
  </form>`;
  const foot = `<button class="btn" type="button" data-modal-close>${esc(t('cancel'))}</button>
    <button class="btn btn-primary" type="submit" form="node-form">${esc(edit ? t('save') : t('genJoinCmd'))}</button>`;
  return {
    type: 'node',
    title: edit ? t('editNode') : t('addServer'),
    body,
    foot,
    size: 'modal-sm',
  };
}

function renderNodeJoinModal(m) {
  const liveNode = state.nodes.find((n) => n.id === m.nodeId);
  const isOnline = Boolean(liveNode?.online);
  const joinTab = state.joinTab === 'systemd' ? 'systemd' : 'quick';

  const statusBox = isOnline
    ? `<div class="waiting-box is-online">
        <span class="pulse-dot"></span>
        <div>
          <div style="font-weight:650;color:var(--ok)">${esc(t('joinConnectedTitle', { name: liveNode.name }))}</div>
          <div class="field-hint">${esc(t('joinConnectedDesc', { runtime: liveNode.configured_runtime || 'docker', cpus: liveNode.cpu_cores, mem: fmtMem(liveNode.total_memory_mb) }))}</div>
        </div>
      </div>`
    : `<div class="waiting-box">
        <span class="pulse-dot-warn"></span>
        <div>
          <div style="font-weight:650">${esc(t('joinWaitingTitle', { name: m.nodeName }))}</div>
          <div class="field-hint">${esc(t('joinWaitingDesc'))}</div>
        </div>
      </div>`;

  const cmdPanel = joinTab === 'systemd'
    ? `<div class="field-hint" style="margin-bottom:8px">${esc(t('joinSystemdHint'))}</div>${preBox(nodeJoinSystemdCmd(), true)}`
    : `<div class="field-hint" style="margin-bottom:8px">${esc(t('joinQuickHint'))}</div>${preBox(nodeJoinQuickCmd(), true)}`;

  const body = `${statusBox}
    <div class="field">
      <div class="field-label">${esc(t('joinTokenLabel'))}</div>
      ${codeBox(m.joinToken)}
    </div>
    <div class="seg" style="margin-bottom:12px">
      <button type="button" class="seg-opt ${joinTab === 'quick' ? 'active' : ''}" data-join-tab="quick">${esc(t('joinTabQuick'))}</button>
      <button type="button" class="seg-opt ${joinTab === 'systemd' ? 'active' : ''}" data-join-tab="systemd">${esc(t('joinTabSystemd'))}</button>
    </div>
    <div class="field">${cmdPanel}</div>
    <div class="field-hint" style="margin-bottom:8px">${ICONS.shield} ${esc(t('joinDevHint'))}</div>
    <div class="field-hint" style="margin-bottom:8px">${ICONS.terminal} ${esc(t('joinLocalGuiHint'))}</div>
    <div class="field-hint">${esc(t('joinOnceHint'))}</div>`;

  const foot = isOnline
    ? `<button class="btn" type="button" data-modal-close>${esc(t('close'))}</button>
       <button class="btn btn-primary" type="button" data-open-node-modal="${esc(liveNode.id)}">${esc(t('details'))}</button>`
    : `<button class="btn btn-primary" type="button" data-modal-close>${esc(t('close'))}</button>`;

  return {
    type: 'node_join',
    title: t('joinModalTitle'),
    body,
    foot,
    size: 'modal-lg',
  };
}

// ---------------------------------------------------------------------------
// 2. AI Agent Key Create / Edit & 4-Tab Connect Guide
// ---------------------------------------------------------------------------

function checkChip(name, value, label, checked) {
  return `<label class="check-chip">
    <input type="checkbox" name="${esc(name)}" value="${esc(value)}" ${checked ? 'checked' : ''} />
    <span class="check-chip-box">${ICONS.check}</span>
    <span class="mono">${esc(label)}</span>
  </label>`;
}

export function renderAgentGuardrailChips(d) {
  const chips = [
    d.requireReadonlyRootfs
      ? `<span class="badge badge-ok">${esc(t('badgeReadonlyEnforced'))}</span>`
      : `<span class="badge">${esc(t('rootfsWritable'))}</span>`,
    d.allowEgress
      ? `<span class="badge badge-warn">${esc(t('badgeEgressAllowed'))}</span>`
      : `<span class="badge badge-ok">${esc(t('egressDisabled'))}</span>`,
    d.allowPersistentData
      ? `<span class="badge badge-warn">${esc(t('badgePersistentData'))}</span>`
      : '',
    d.allowPublicPorts
      ? `<span class="badge badge-warn">${esc(t('badgePublicPorts'))}</span>`
      : `<span class="badge">${esc(t('badgeNoPublicPorts'))}</span>`,
  ].filter(Boolean);
  return chips.join('');
}

export function renderAgentGuardrailSummary(d) {
  const apps = Number.isFinite(d.maxApps) ? d.maxApps : '?';
  const mem = Number.isFinite(d.maxTotalMemoryMb) && d.maxTotalMemoryMb > 0 ? fmtMem(d.maxTotalMemoryMb) : '?';
  return `<span class="mono t3">${esc(apps)} apps · ${esc(mem)}</span>${renderAgentGuardrailChips(d)}`;
}

function renderAgentModal(m) {
  const ag = m.agent;
  const isEdit = Boolean(ag);
  const d = m.draft;
  const isRead = d.access === 'read';
  const ipOnly = isIpOnlyGateway();
  const { ownerUser, isOtherNonAdminOwner, ceiling, nodeCeiling, selectableApps } = agentOwnerScope(ag);
  const liveNodeNames = new Set(state.nodes.map((n) => n.name));
  const liveNodeCeiling = nodeCeiling.filter((name) => name !== '(none)' && liveNodeNames.has(name));
  const noAllowedLiveServers = nodeCeiling.length > 0 && liveNodeCeiling.length === 0;
  const selectableNodes = nodeCeiling.length > 0
    ? state.nodes.filter((n) => liveNodeCeiling.includes(n.name))
    : state.nodes;
  const noAllowedServersMsg = isOtherNonAdminOwner
    ? t('ownerNoAllowedServersHint', { owner: ownerUser.username })
    : t('noAllowedServersHint');

  const safePreset = clampDraftToCeiling({
    requireReadonlyRootfs: true,
    allowEgress: false,
    allowPersistentData: false,
    allowPublicPorts: ipOnly,
  }, ceiling);
  const stdPreset = clampDraftToCeiling({
    requireReadonlyRootfs: false,
    allowEgress: true,
    allowPersistentData: true,
    allowPublicPorts: ipOnly,
  }, ceiling);

  const presets = [
    {
      id: 'safe',
      title: t('presetSafe'),
      desc: t('presetSafeDesc'),
      chips: renderAgentGuardrailChips(safePreset),
    },
    {
      id: 'standard',
      title: t('presetStandard'),
      desc: t('presetStandardDesc'),
      chips: renderAgentGuardrailChips(stdPreset),
    },
    {
      id: 'read',
      title: t('presetRead'),
      desc: t('presetReadDesc'),
      chips: `<span class="badge">${esc(t('levelRead'))}</span>`,
    },
  ];

  const ceilingBanner = ceiling
    ? `<div class="risk-note is-subtle" style="margin:0 0 12px">${ICONS.shield}<span>${esc(
      isOtherNonAdminOwner
        ? t('ownerCeilingBanner', {
          owner: ownerUser.username,
          apps: ceiling.max_apps,
          mem: fmtMem(ceiling.max_memory_mb),
          totalMem: fmtMem(ceiling.max_total_memory_mb),
          cpus: ceiling.max_cpus,
          pids: ceiling.max_pids,
        })
        : t('userCeilingBanner', {
          apps: ceiling.max_apps,
          mem: fmtMem(ceiling.max_memory_mb),
          totalMem: fmtMem(ceiling.max_total_memory_mb),
          cpus: ceiling.max_cpus,
          pids: ceiling.max_pids,
        }),
    )}</span></div>`
    : '';

  const maxAppsCap = ceiling ? ceiling.max_apps : 500;
  const maxMemCap = ceiling ? ceiling.max_memory_mb : 65536;
  const maxTotalMemCap = ceiling ? ceiling.max_total_memory_mb : 131072;
  const maxCpusCap = ceiling ? ceiling.max_cpus : 64;
  const maxPidsCap = ceiling ? ceiling.max_pids : 8192;
  const lockReadonly = Boolean(ceiling?.require_readonly_rootfs);
  const lockEgress = Boolean(ceiling && !ceiling.allow_egress);
  const lockData = Boolean(ceiling && !ceiling.allow_persistent_data);
  const lockPorts = Boolean(ceiling && !ceiling.allow_public_ports);

  const body = `<form id="agent-form">
    ${ceilingBanner}
    ${!isEdit ? `<div class="field">
      <div class="choice-grid">
        ${presets.map((p) => `<button type="button" class="choice-card ${d.preset === p.id ? 'active' : ''}" data-agent-preset="${p.id}">
          <span class="choice-title">${esc(p.title)}</span>
          <span class="choice-desc">${esc(p.desc)}</span>
          <span class="choice-chips">${p.chips}</span>
        </button>`).join('')}
      </div>
    </div>` : ''}

    <div class="grid-2">
      <div class="field">
        <label class="field-label" for="agent-name-in">${esc(t('lblAgentName'))}</label>
        <input id="agent-name-in" name="name" type="text" value="${esc(d.name)}" placeholder="${esc(t('phAgentName'))}" maxlength="64" required autofocus />
      </div>
      <div class="field">
        <label class="field-label" for="agent-expiry-sel">${esc(t('lblExpiry'))}</label>
        <select id="agent-expiry-sel" name="expiry">
          ${isEdit ? `<option value="keep" ${d.expiry === 'keep' ? 'selected' : ''}>${esc(t('expiryKeep'))}</option>` : ''}
          <option value="never" ${d.expiry === 'never' ? 'selected' : ''}>${esc(t('expiryNever'))}</option>
          <option value="7" ${d.expiry === '7' ? 'selected' : ''}>${esc(t('expiry7'))}</option>
          <option value="30" ${d.expiry === '30' ? 'selected' : ''}>${esc(t('expiry30'))}</option>
          <option value="90" ${d.expiry === '90' ? 'selected' : ''}>${esc(t('expiry90'))}</option>
        </select>
      </div>
    </div>

    ${isEdit ? `<div class="field">
      <span class="field-label">${esc(t('lblAccess'))}</span>
      <div class="grid-2">
        <button type="button" class="choice-card ${!isRead ? 'active' : ''}" data-agent-access="full">
          <span class="choice-title">${esc(t('levelFull'))}</span>
          <span class="choice-desc">${esc(t('levelFullDesc'))}</span>
        </button>
        <button type="button" class="choice-card ${isRead ? 'active' : ''}" data-agent-access="read">
          <span class="choice-title">${esc(t('levelRead'))}</span>
          <span class="choice-desc">${esc(t('levelReadDesc'))}</span>
        </button>
      </div>
    </div>` : ''}

    ${!isEdit && !isRead && ipOnly && d.allowPublicPorts ? `<div class="risk-note is-subtle" style="margin:0 0 12px">${ICONS.plug}<span>${esc(t('ipOnlyPortsHint'))}</span></div>` : ''}

    <div class="field">
      <span class="field-label">${esc(isRead ? t('lblVisibleServers') : t('lblAllowedServers'))}</span>
      ${noAllowedLiveServers
        ? `<div class="risk-note" style="margin:0">${ICONS.alert}<span>${esc(noAllowedServersMsg)}</span></div>`
        : `<div class="seg" style="margin-bottom:8px">
        <button type="button" class="seg-opt ${d.serverMode === 'all' ? 'active' : ''}" data-agent-srv-mode="all">${esc(nodeCeiling.length > 0 ? t('srvModeAllAllowed') : t('srvModeAll'))}</button>
        <button type="button" class="seg-opt ${d.serverMode === 'selected' ? 'active' : ''}" data-agent-srv-mode="selected">${esc(t('srvModeSelected'))}</button>
      </div>
      ${d.serverMode === 'selected' ? `<div class="check-chip-group">
        ${selectableNodes.length === 0
          ? `<span class="t3">${esc(t('noServersTitle'))}</span>`
          : selectableNodes.map((n) => checkChip('allowed_nodes', n.name, n.name, d.allowedNodes.includes(n.name))).join('')}
      </div>` : ''}`}
    </div>

    ${selectableApps.length > 0 ? `<div class="field">
      <span class="field-label">${esc(isRead ? t('lblVisibleApps') : t('lblSharedApps'))}</span>
      <div class="check-chip-group">
        ${selectableApps.map((a) => checkChip('shared_apps', a.name, a.name, d.sharedApps.includes(a.name))).join('')}
      </div>
      <div class="field-hint">${esc(isRead ? t('hintVisibleApps') : t('hintSharedApps'))}</div>
    </div>` : ''}

    ${!isRead ? `<details class="advanced" id="agent-advanced-details" ${isEdit || d.advancedOpen ? 'open' : ''}>
      <summary>
        <span>${esc(t('advancedCaps'))}</span>
        <span class="row" id="agent-guardrail-summary" style="gap:5px;margin-left:auto;justify-content:flex-end">${renderAgentGuardrailSummary(d)}</span>
      </summary>
      <div class="advanced-body">
        <div class="grid-3">
          <div class="field"><label class="field-label" for="agent-max-apps">${esc(t('lblMaxApps'))}</label><input id="agent-max-apps" name="max_apps" class="mono" type="number" min="0" max="${maxAppsCap}" value="${Number.isFinite(d.maxApps) ? d.maxApps : ''}" /></div>
          <div class="field"><label class="field-label" for="agent-max-mem">${esc(t('lblMaxMemApp'))}</label><input id="agent-max-mem" name="max_memory_mb" class="mono" type="number" min="32" max="${maxMemCap}" value="${Number.isFinite(d.maxMemoryMb) ? d.maxMemoryMb : ''}" /></div>
          <div class="field"><label class="field-label" for="agent-total-mem">${esc(t('lblTotalMemPool'))}</label><input id="agent-total-mem" name="max_total_memory_mb" class="mono" type="number" min="32" max="${maxTotalMemCap}" value="${Number.isFinite(d.maxTotalMemoryMb) ? d.maxTotalMemoryMb : ''}" /></div>
        </div>
        <div class="grid-2">
          <div class="field"><label class="field-label" for="agent-max-cpus">${esc(t('lblMaxCpus'))}</label><input id="agent-max-cpus" name="max_cpus" class="mono" type="number" step="0.05" min="0.1" max="${maxCpusCap}" value="${Number.isFinite(d.maxCpus) ? d.maxCpus : ''}" /></div>
          <div class="field"><label class="field-label" for="agent-max-pids">${esc(t('lblMaxPids'))}</label><input id="agent-max-pids" name="max_pids" class="mono" type="number" min="32" max="${maxPidsCap}" value="${Number.isFinite(d.maxPids) ? d.maxPids : ''}" /></div>
        </div>
        <div class="stack">
          <div>
            ${renderSwitch('require_readonly_rootfs', Boolean(d.requireReadonlyRootfs || lockReadonly), t('swRequireReadonlyTitle'), lockReadonly ? t('ceilingLockedHint') : t('swRequireReadonlyDesc'), '', lockReadonly)}
            <div class="risk-note is-subtle" id="risk-agent-rootfs" style="${(d.requireReadonlyRootfs || lockReadonly) ? 'display:none' : ''}">${ICONS.shield}<span>${esc(t('riskRootfsWritable'))}</span></div>
          </div>
          <div>
            ${renderSwitch('allow_egress', Boolean(d.allowEgress && !lockEgress), t('swAllowEgressTitle'), lockEgress ? t('ceilingLockedHint') : t('swAllowEgressDesc'), '', lockEgress)}
            <div class="risk-note" id="risk-agent-egress" style="${(d.allowEgress && !lockEgress) ? '' : 'display:none'}">${ICONS.alert}<span>${esc(t('riskEgressOpen'))}</span></div>
          </div>
          <div>
            ${renderSwitch('allow_persistent_data', Boolean(d.allowPersistentData && !lockData), t('swPersistentDataTitle'), lockData ? t('ceilingLockedHint') : t('swPersistentDataDesc'), '', lockData)}
            <div class="risk-note is-subtle" id="risk-agent-data" style="${(d.allowPersistentData && !lockData) ? '' : 'display:none'}">${ICONS.alert}<span>${esc(t('riskPersistentData'))}</span></div>
          </div>
          <div>
            ${renderSwitch('allow_public_ports', Boolean(d.allowPublicPorts && !lockPorts), t('swPublicPortsTitle'), lockPorts ? t('ceilingLockedHint') : t('swPublicPortsDesc', { start: state.settings?.port_pool_start || 20000, end: state.settings?.port_pool_end || 29999 }), '', lockPorts)}
            <div class="risk-note" id="risk-agent-ports" style="${(d.allowPublicPorts && !lockPorts) ? '' : 'display:none'}">${ICONS.alert}<span>${esc(t('riskPublicPorts'))}</span></div>
          </div>
        </div>
      </div>
    </details>` : ''}
    <div class="field-err" id="agent-err" role="alert" hidden style="margin-top:10px"></div>
  </form>`;

  const foot = `<button class="btn" type="button" data-modal-close>${esc(t('cancel'))}</button>
    <button class="btn btn-primary" type="submit" form="agent-form"${noAllowedLiveServers ? ` disabled title="${esc(noAllowedServersMsg)}"` : ''}>${esc(isEdit ? t('save') : t('addAgent'))}</button>`;

  return {
    type: 'agent',
    title: isEdit ? `${t('edit')} · ${ag.name}` : t('addAgent'),
    body,
    foot,
    size: 'modal-lg',
  };
}

function renderAgentConnectModal(m) {
  const token = m.token;
  const tab = state.connectTab || 'mcp';

  if (!token) {
    const body = `<div class="callout callout-warn"><div class="callout-msg">${ICONS.alert}<span>${esc(t('keyTokenUnavailable'))}</span></div></div>`;
    const foot = `<button class="btn" type="button" data-modal-close>${esc(t('close'))}</button>
      <button class="btn btn-primary" type="button" data-rotate-agent="${esc(m.agentId)}">${ICONS.refresh}${esc(t('rotateKey'))}</button>`;
    return {
      type: 'agent_connect',
      title: t('connectModalTitle', { name: m.agentName }),
      body,
      foot,
      size: '',
    };
  }

  let panel = '';
  if (tab === 'mcp') {
    panel = `<div class="field">
        <div class="field-label">${esc(t('mcpRemoteLabel'))}</div>
        <div class="field-hint" style="margin-bottom:8px">${esc(t('mcpSafeHint'))}</div>
        ${preBox(mcpConfigJson(token))}
      </div>
      <div class="field">
        <div class="field-label">${esc(t('mcpLocalLabel'))}</div>
        <div class="field-hint" style="margin-bottom:8px">${esc(t('mcpLocalHint'))}</div>
        ${preBox(localMcpConfigJson())}
      </div>`;
  } else if (tab === 'claude') {
    panel = `<div class="field">
        <div class="field-label">${esc(t('mcpRemoteLabel'))}</div>
        <div class="field-hint" style="margin-bottom:8px">${esc(t('claudeCodeHint'))}</div>
        ${preBox(claudeCodeCmd(token), true)}
      </div>
      <div class="field">
        <div class="field-label">${esc(t('mcpLocalLabel'))}</div>
        <div class="field-hint" style="margin-bottom:8px">${esc(t('claudeCodeLocalHint'))}</div>
        ${preBox(claudeCodeLocalCmd(), true)}
      </div>`;
  } else if (tab === 'skill') {
    panel = `<div class="field"><div class="field-label">${esc(t('skillStep1Label'))}</div>${preBox(skillSetupCmd(), true)}</div>
      <div class="field">
        <div class="row between"><div class="field-label">${esc(t('skillStep2Label'))}</div><a class="btn btn-sm btn-ghost" href="/skill.md" target="_blank" rel="noopener noreferrer">${ICONS.ext}<span>${esc(t('openSkillMd'))}</span></a></div>
        ${preBox(skillPromptText(), true)}
      </div>`;
  } else {
    panel = `<div class="field-hint" style="margin-bottom:8px">${esc(t('cliHint'))}</div>${preBox(cliLoginCmd(), true)}`;
  }

  const body = `<div class="field">
      <div class="field-label">API Token</div>
      ${codeBox(token)}
    </div>
    <div class="seg" style="margin-bottom:14px">
      <button type="button" class="seg-opt ${tab === 'mcp' ? 'active' : ''}" data-connect-tab="mcp">${esc(t('tabMcpJson'))}</button>
      <button type="button" class="seg-opt ${tab === 'claude' ? 'active' : ''}" data-connect-tab="claude">${esc(t('tabClaudeCode'))}</button>
      <button type="button" class="seg-opt ${tab === 'skill' ? 'active' : ''}" data-connect-tab="skill">${esc(t('tabSkill'))}</button>
      <button type="button" class="seg-opt ${tab === 'cli' ? 'active' : ''}" data-connect-tab="cli">${esc(t('tabCli'))}</button>
    </div>
    ${panel}`;

  const foot = `<button class="btn btn-danger-ghost" type="button" data-rotate-agent="${esc(m.agentId)}">${ICONS.refresh}${esc(t('rotateKey'))}</button>
    <button class="btn btn-primary" type="button" data-modal-close>${esc(t('close'))}</button>`;

  return {
    type: 'agent_connect',
    title: t('connectModalTitle', { name: m.agentName }),
    body,
    foot,
    size: 'modal-lg',
  };
}

// ---------------------------------------------------------------------------
// 3. Confirm & Release Deploy Log
// ---------------------------------------------------------------------------

function renderConfirmModal(m) {
  const body = `<p style="margin:0 0 12px;color:var(--text-2)">${esc(m.desc)}</p>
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
  const body = `<div class="log-box log-box-lg">${esc(m.log || t('noDeployLog'))}</div>`;
  const foot = `<button class="btn btn-primary" type="button" data-modal-close>${esc(t('close'))}</button>`;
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
    <p style="margin:0 0 12px;color:var(--text-2)">${esc(t('changePasswordDesc'))}</p>
    <div class="field">
      <label class="field-label" for="pw-current">${esc(t('currentPassword'))}</label>
      ${renderPasswordInput({ id: 'pw-current', name: 'current_password', autocomplete: 'current-password', minlength: 1, maxlength: 128, required: true, autofocus: true })}
    </div>
    <div class="field">
      <label class="field-label" for="pw-new">${esc(t('newPassword'))}</label>
      ${renderPasswordInput({ id: 'pw-new', name: 'new_password', autocomplete: 'new-password', minlength: 10, maxlength: 128, required: true })}
    </div>
    <div class="field">
      <label class="field-label" for="pw-confirm">${esc(t('confirmNewPassword'))}</label>
      ${renderPasswordInput({ id: 'pw-confirm', name: 'confirm_password', autocomplete: 'new-password', minlength: 10, maxlength: 128, required: true })}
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

function renderUserModal(m) {
  const u = m.user;
  const isEdit = Boolean(u);
  const d = m.draft;
  const isUserRole = d.role !== 'admin';
  const ipOnly = isIpOnlyGateway();
  const activeAdmins = state.users.filter((x) => x.role === 'admin' && !x.disabled).length;
  const lockDisable = Boolean(
    isEdit && !u.disabled && (u.id === state.identity?.user_id || (u.role === 'admin' && activeAdmins <= 1)),
  );

  const presets = [
    {
      id: 'safe',
      title: t('presetSafe'),
      desc: t('presetSafeDesc'),
      chips: renderAgentGuardrailChips({
        requireReadonlyRootfs: true,
        allowEgress: false,
        allowPersistentData: false,
        allowPublicPorts: ipOnly,
      }),
    },
    {
      id: 'standard',
      title: t('presetStandard'),
      desc: t('presetStandardDesc'),
      chips: renderAgentGuardrailChips({
        requireReadonlyRootfs: false,
        allowEgress: true,
        allowPersistentData: true,
        allowPublicPorts: ipOnly,
      }),
    },
  ];

  const hadOnlyNone = isEdit
    && Array.isArray(u.allowed_nodes)
    && u.allowed_nodes.length > 0
    && u.allowed_nodes.every((n) => String(n).toLowerCase() === '(none)');

  const body = `<form id="user-form">
    ${!isEdit ? `<div class="grid-2">
      <div class="field">
        <label class="field-label" for="user-name-in">${esc(t('username'))}</label>
        <input id="user-name-in" name="username" class="mono" type="text" value="${esc(d.username)}" placeholder="alice" minlength="2" maxlength="32" required autofocus />
      </div>
      <div class="field">
        <label class="field-label" for="user-pass-in">${esc(t('lblUserPassword'))}</label>
        ${renderPasswordInput({ id: 'user-pass-in', name: 'password', autocomplete: 'new-password', minlength: 10, maxlength: 128, required: true })}
      </div>
    </div>
    <div class="field">
      <span class="field-label">${esc(t('lblUserRole'))}</span>
      <div class="grid-2">
        <button type="button" class="choice-card ${isUserRole ? 'active' : ''}" data-user-role="user">
          <span class="choice-title">${esc(t('roleUser'))}</span>
          <span class="choice-desc">${esc(t('roleUserDesc'))}</span>
        </button>
        <button type="button" class="choice-card ${!isUserRole ? 'active' : ''}" data-user-role="admin">
          <span class="choice-title">${esc(t('roleAdmin'))}</span>
          <span class="choice-desc">${esc(t('roleAdminDesc'))}</span>
        </button>
      </div>
    </div>` : `<div class="row between" style="margin-bottom:14px">
      <div class="row" style="gap:8px">
        <span class="mono" style="font-size:15px;font-weight:700">${esc(u.username)}</span>
        <span class="badge ${u.role === 'admin' ? 'badge-accent' : ''}">${esc(u.role === 'admin' ? t('roleAdmin') : t('roleUser'))}</span>
      </div>
      <span class="mono t3" style="font-size:12px">${Number(u.app_count) || 0} apps · ${Number(u.key_count) || 0} keys</span>
    </div>
    <div class="field">
      ${renderSwitch('disabled', Boolean(d.disabled), t('swUserDisabledTitle'), lockDisable ? t('disableSelfOrLastAdmin') : t('swUserDisabledDesc'), 'user-disabled-chk', lockDisable)}
    </div>
    <div class="field">
      <label class="field-label" for="user-reset-pw">${esc(t('lblResetPassword'))}</label>
      ${renderPasswordInput({ id: 'user-reset-pw', name: 'password', placeholder: t('phResetPassword'), autocomplete: 'new-password', maxlength: 128 })}
    </div>`}

    ${isUserRole ? `
    <div class="field">
      <span class="field-label">${esc(t('lblAllowedServers'))}</span>
      <div class="seg" style="margin-bottom:8px">
        <button type="button" class="seg-opt ${d.serverMode === 'all' ? 'active' : ''}" data-user-srv-mode="all">${esc(t('srvModeAll'))}</button>
        <button type="button" class="seg-opt ${d.serverMode === 'selected' ? 'active' : ''}" data-user-srv-mode="selected">${esc(t('srvModeSelected'))}</button>
      </div>
      ${d.serverMode === 'selected' ? `<div class="check-chip-group">
        ${state.nodes.length === 0
          ? `<span class="t3">${esc(t('noServersTitle'))}</span>`
          : state.nodes.map((n) => checkChip('allowed_nodes', n.name, n.name, d.allowedNodes.includes(n.name))).join('')}
      </div>${hadOnlyNone ? `<div class="field-hint" id="user-preserve-none-hint"${d.allowedNodes.length > 0 ? ' hidden' : ''}>${esc(t('userPreserveNoneHint'))}</div>` : ''}` : ''}
    </div>

    ${!isEdit ? `<div class="field">
      <div class="grid-2">
        ${presets.map((p) => `<button type="button" class="choice-card ${d.preset === p.id ? 'active' : ''}" data-user-preset="${p.id}">
          <span class="choice-title">${esc(p.title)}</span>
          <span class="choice-desc">${esc(p.desc)}</span>
          <span class="choice-chips">${p.chips}</span>
        </button>`).join('')}
      </div>
    </div>` : ''}

    <details class="advanced" id="user-advanced-details" open>
      <summary>
        <span>${esc(t('userCeilingSection'))}</span>
        <span class="row" id="user-guardrail-summary" style="gap:5px;margin-left:auto;justify-content:flex-end">${renderAgentGuardrailSummary(d)}</span>
      </summary>
      <div class="advanced-body">
        <div class="grid-3">
          <div class="field"><label class="field-label" for="user-max-apps">${esc(t('lblMaxApps'))}</label><input id="user-max-apps" name="max_apps" class="mono" type="number" min="0" max="500" value="${Number.isFinite(d.maxApps) ? d.maxApps : ''}" /></div>
          <div class="field"><label class="field-label" for="user-max-mem">${esc(t('lblMaxMemApp'))}</label><input id="user-max-mem" name="max_memory_mb" class="mono" type="number" min="32" max="65536" value="${Number.isFinite(d.maxMemoryMb) ? d.maxMemoryMb : ''}" /></div>
          <div class="field"><label class="field-label" for="user-total-mem">${esc(t('lblTotalMemPool'))}</label><input id="user-total-mem" name="max_total_memory_mb" class="mono" type="number" min="32" max="131072" value="${Number.isFinite(d.maxTotalMemoryMb) ? d.maxTotalMemoryMb : ''}" /></div>
        </div>
        <div class="grid-2">
          <div class="field"><label class="field-label" for="user-max-cpus">${esc(t('lblMaxCpus'))}</label><input id="user-max-cpus" name="max_cpus" class="mono" type="number" step="0.05" min="0.1" max="64" value="${Number.isFinite(d.maxCpus) ? d.maxCpus : ''}" /></div>
          <div class="field"><label class="field-label" for="user-max-pids">${esc(t('lblMaxPids'))}</label><input id="user-max-pids" name="max_pids" class="mono" type="number" min="32" max="8192" value="${Number.isFinite(d.maxPids) ? d.maxPids : ''}" /></div>
        </div>
        <div class="stack">
          ${renderSwitch('require_readonly_rootfs', Boolean(d.requireReadonlyRootfs), t('swRequireReadonlyTitle'), t('swRequireReadonlyDesc'))}
          ${renderSwitch('allow_egress', Boolean(d.allowEgress), t('swAllowEgressTitle'), t('swAllowEgressDesc'))}
          ${renderSwitch('allow_persistent_data', Boolean(d.allowPersistentData), t('swPersistentDataTitle'), t('swPersistentDataDesc'))}
          ${renderSwitch('allow_public_ports', Boolean(d.allowPublicPorts), t('swPublicPortsTitle'), t('swPublicPortsDesc', { start: state.settings?.port_pool_start || 20000, end: state.settings?.port_pool_end || 29999 }))}
        </div>
      </div>
    </details>` : ''}
    <div class="field-err" id="user-err" role="alert" hidden style="margin-top:10px"></div>
  </form>`;

  const foot = `<button class="btn" type="button" data-modal-close>${esc(t('cancel'))}</button>
    <button class="btn btn-primary" type="submit" form="user-form">${esc(isEdit ? t('save') : t('addUser'))}</button>`;

  return {
    type: 'user',
    title: isEdit ? `${t('editUser')} · ${u.username}` : t('addUser'),
    body,
    foot,
    size: 'modal-lg',
  };
}

export function buildModalSpec() {
  const m = state.modal;
  if (!m) return null;
  if (m.type === 'node') return renderNodeModal(m);
  if (m.type === 'node_join') return renderNodeJoinModal(m);
  if (m.type === 'agent') return renderAgentModal(m);
  if (m.type === 'agent_connect') return renderAgentConnectModal(m);
  if (m.type === 'user') return renderUserModal(m);
  if (m.type === 'confirm') return renderConfirmModal(m);
  if (m.type === 'rel_log') return renderRelLogModal(m);
  if (m.type === 'change_password') return renderChangePasswordModal();
  return null;
}

export function renderModalFrame(spec, entering = false) {
  return `<div class="modal-backdrop" data-modal-backdrop>
    <div class="modal ${spec.size || ''} ${entering ? 'is-entering' : ''}" data-modal-type="${esc(spec.type)}" role="dialog" aria-modal="true" aria-labelledby="modal-title-el">
      <div class="modal-head">
        <h2 class="modal-title" id="modal-title-el">${esc(spec.title)}</h2>
        <button class="btn btn-ghost btn-icon" type="button" data-modal-close aria-label="${esc(t('close'))}">${ICONS.close}</button>
      </div>
      <div class="modal-body" id="modal-body-el">${spec.body}</div>
      <div class="modal-foot" id="modal-foot-el" ${spec.foot ? '' : 'hidden'}>${spec.foot || ''}</div>
    </div>
  </div>`;
}

// ---------------------------------------------------------------------------
// Command Palette & Floating Live Deploy
// ---------------------------------------------------------------------------

export function renderCmdkListHtml() {
  const groups = [];
  let idx = 0;
  for (const it of state.cmdkItems) {
    let g = groups.find((x) => x.label === it.group);
    if (!g) { g = { label: it.group, items: [] }; groups.push(g); }
    g.items.push({ ...it, idx: idx++ });
  }
  return groups.length === 0
    ? `<div class="t3" style="padding:20px;text-align:center">${esc(t('cmdkEmpty'))}</div>`
    : groups.map((g) => `<div class="cmdk-group-label">${esc(g.label)}</div>
      ${g.items.map((it) => `<button type="button" class="cmdk-item ${it.idx === state.cmdkIdx ? 'active' : ''}" data-cmdk-idx="${it.idx}">
        <span class="row nowrap" style="gap:8px">${it.icon}<span>${esc(it.label)}</span></span>
        ${it.hint ? `<span class="mono t3" style="font-size:11.2px">${esc(it.hint)}</span>` : ''}
      </button>`).join('')}`).join('');
}

export function renderCmdkFrame(entering = false) {
  return `<div class="modal-backdrop" data-cmdk-backdrop>
    <div class="cmdk-box ${entering ? 'is-entering' : ''}" role="dialog" aria-modal="true" aria-label="${esc(t('searchHint'))}">
      <div class="cmdk-search">
        ${ICONS.search}
        <input id="cmdk-input" class="cmdk-input" type="text" value="${esc(state.cmdkQuery)}" placeholder="${esc(t('searchHint'))}" autocomplete="off" />
      </div>
      <div class="cmdk-list" id="cmdk-list-el">${renderCmdkListHtml()}</div>
      <div class="cmdk-foot"><span>${esc(t('cmdkHint'))}</span><span class="mono">Berth v${esc(state.hubVersion)}</span></div>
    </div>
  </div>`;
}

export function renderLiveDeploy() {
  const d = state.liveDeploy;
  if (!d) return '';
  const pipeStage = d.failed ? (d.failedStage || d.lastActiveStage || d.stage) : d.stage;
  return `<div class="live-deploy-card ${d.failed ? 'is-failed' : ''}">
    <div class="row between" style="margin-bottom:6px">
      <div class="row" style="gap:7px">
        ${d.done ? ICONS.checkCircle : d.failed ? ICONS.alert : '<span class="pulse-dot"></span>'}
        <a href="#/apps/${encodeURIComponent(d.app)}" class="mono" style="font-weight:700">${esc(d.app)}</a>
        <span class="badge">${esc(d.release_id || d.stage)}</span>
      </div>
      <button class="btn btn-ghost btn-icon-sm" type="button" data-close-live-deploy aria-label="${esc(t('close'))}">${ICONS.close}</button>
    </div>
    ${renderPipeline(pipeStage, d.failed)}
    <div class="log-box">${esc((d.logs || []).slice(-18).join('\n') || d.message || '')}</div>
  </div>`;
}
