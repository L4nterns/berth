import { ICONS } from './icons.js';
import {
  state, el, t, esc, displayStatusOf, routeEffectiveStatus, nodeDisplayState,
} from './core.js';

export function themeIcon() {
  return `<span data-theme-icon>${state.theme === 'dark' ? ICONS.sun : ICONS.moon}</span>`;
}

export function codeBox(text) {
  return `<div class="code-row">
    <span class="trunc">${esc(text)}</span>
    <button class="btn btn-sm code-block-copy" type="button" data-copy="${esc(text)}">${ICONS.copy}<span>${esc(t('copy'))}</span></button>
  </div>`;
}

export function preBox(text, wrap = false, label = '') {
  return `<div class="code-block">
    <div class="code-block-head">
      <span class="code-block-label">${esc(label)}</span>
      <button class="btn btn-sm code-block-copy" type="button" data-copy="${esc(text)}">${ICONS.copy}<span>${esc(t('copy'))}</span></button>
    </div>
    <pre${wrap ? ' class="pre-wrap"' : ''}>${esc(text)}</pre>
  </div>`;
}

export function renderSwitch(name, checked, title, desc = '', id = '', disabled = false) {
  return `<label class="switch-row${disabled ? ' is-disabled' : ''}">
    <span><span class="switch-title">${esc(title)}</span>${desc ? `<span class="field-hint">${esc(desc)}</span>` : ''}</span>
    <span class="switch"><input type="checkbox"${id ? ` id="${esc(id)}"` : ''} name="${esc(name)}" ${checked ? 'checked' : ''}${disabled ? ' disabled' : ''} /><span class="switch-track"></span></span>
  </label>`;
}

export function renderSelect({
  id = '', name = '', value = '', options = [], ariaLabel = '', compact = false,
}) {
  const current = options.find((o) => String(o.value) === String(value)) || options[0] || { value: '', label: '' };
  const btnId = id ? `${id}-btn` : '';
  const listId = id ? `${id}-list` : '';
  return `<div class="custom-select${compact ? ' is-compact' : ''}" data-select>
    <input type="hidden"${id ? ` id="${esc(id)}"` : ''}${name ? ` name="${esc(name)}"` : ''} value="${esc(current.value)}" />
    <button type="button" class="select-trigger"${btnId ? ` id="${esc(btnId)}"` : ''} data-select-trigger role="combobox" aria-haspopup="listbox" aria-expanded="false"${listId ? ` aria-controls="${esc(listId)}"` : ''}${ariaLabel ? ` aria-label="${esc(ariaLabel)}"` : ''}>
      <span class="trunc" data-select-label>${esc(current.label)}</span>
      <span class="select-chev">${ICONS.chevronDown}</span>
    </button>
    <div class="select-menu"${listId ? ` id="${esc(listId)}"` : ''} role="listbox"${ariaLabel ? ` aria-label="${esc(ariaLabel)}"` : ''} hidden>
      ${options.map((o) => {
        const sel = String(o.value) === String(current.value);
        return `<button type="button" class="select-opt${sel ? ' is-selected' : ''}" role="option" aria-selected="${sel ? 'true' : 'false'}" data-select-opt="${esc(o.value)}">
          <span class="trunc">${esc(o.label)}</span>
          <span class="select-check">${ICONS.check}</span>
        </button>`;
      }).join('')}
    </div>
  </div>`;
}

export function renderPasswordInput({
  id = '', name, placeholder = '', ariaLabel = '', autocomplete = 'off',
  minlength = 0, maxlength = 0, required = false, autofocus = false,
}) {
  return `<div class="pw-wrap">
    <input${id ? ` id="${esc(id)}"` : ''} name="${esc(name)}" type="password"${placeholder ? ` placeholder="${esc(placeholder)}"` : ''}${ariaLabel ? ` aria-label="${esc(ariaLabel)}"` : ''} autocomplete="${esc(autocomplete)}"${minlength ? ` minlength="${minlength}"` : ''}${maxlength ? ` maxlength="${maxlength}"` : ''}${required ? ' required' : ''}${autofocus ? ' autofocus' : ''} />
    <button class="pw-toggle" type="button" data-pw-toggle title="${esc(t('showSecret'))}" aria-label="${esc(t('showSecret'))}" aria-pressed="false">${ICONS.eye}</button>
  </div>`;
}

export function renderEmpty(icon, title, desc = '', actions = '') {
  return `<div class="empty">
    <div class="empty-ico">${icon}</div>
    <div class="empty-title">${esc(title)}</div>
    ${desc ? `<div class="empty-desc">${esc(desc)}</div>` : ''}
    ${actions ? `<div class="empty-actions">${actions}</div>` : ''}
  </div>`;
}

export function renderSkeletonLines(count = 3) {
  const widths = ['skeleton-line-w80', 'skeleton-line-w60', 'skeleton-line-w40'];
  const lines = Array.from({ length: Math.max(1, count) }, (_, i) =>
    `<span class="skeleton-line ${widths[i % widths.length]}"></span>`,
  ).join('');
  return `<div class="skeleton" role="status" aria-busy="true" aria-label="${esc(t('loadingData'))}">${lines}<span class="sr-only">${esc(t('loadingData'))}</span></div>`;
}

export function renderSkeletonCards(count = 3) {
  const cards = Array.from({ length: Math.max(1, count) }, () => `<div class="card skeleton-card" aria-hidden="true">
    <span class="skeleton-line skeleton-line-lg skeleton-line-w40"></span>
    <span class="skeleton-line skeleton-line-w80"></span>
    <span class="skeleton-line skeleton-line-sm skeleton-line-w60"></span>
  </div>`).join('');
  return `<div class="cards-grid" role="status" aria-busy="true" aria-label="${esc(t('loadingData'))}">${cards}<span class="sr-only">${esc(t('loadingData'))}</span></div>`;
}

export function statusBadge(app) {
  const s = displayStatusOf(app);
  if (s === 'running') return `<span class="status-label ok"><span class="pulse-dot"></span>${esc(t('running'))}</span>`;
  if (s === 'host_offline') return `<span class="status-label warn"><span class="dot"></span>${esc(t('hostOffline'))}</span>`;
  if (s === 'oom') return `<span class="status-label danger"><span class="dot"></span>${esc(t('oom'))}</span>`;
  if (s === 'error') return `<span class="status-label danger"><span class="dot"></span>${esc(t('crashed'))}</span>`;
  return `<span class="status-label muted"><span class="dot"></span>${esc(t('stopped'))}</span>`;
}

export function nodeStatusBadge(node) {
  const s = nodeDisplayState(node);
  if (s === 'online') return `<span class="status-label ok"><span class="pulse-dot"></span>${esc(t('online'))}</span>`;
  if (s === 'pending') return `<span class="status-label warn"><span class="dot"></span>${esc(t('nodePending'))}</span>`;
  return `<span class="status-label danger"><span class="dot"></span>${esc(t('offline'))}</span>`;
}

export function renderRouteStatusPill(app) {
  const eff = routeEffectiveStatus(app);
  if (eff === 'running') {
    return `<span class="status-label ok"><span class="pulse-dot"></span>${esc(t('routeDomainReady'))}</span>`;
  }
  if (eff === 'tunnel_down') {
    return `<span class="status-label warn"><span class="dot"></span>${esc(t('tunnelDown'))}</span>`;
  }
  if (eff === 'offline') {
    return `<span class="status-label warn"><span class="dot"></span>${esc(t('hostOffline'))}</span>`;
  }
  if (eff === 'issue') {
    const lbl = displayStatusOf(app) === 'oom' ? t('oom') : t('crashed');
    return `<span class="status-label danger"><span class="dot"></span>${esc(lbl)}</span>`;
  }
  return `<span class="status-label muted"><span class="dot"></span>${esc(t('routeAppStopped'))}</span>`;
}

export function meterHTML(label, value, pct, tone = '', liveKey = '') {
  const p = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
  const vAttr = liveKey ? ` data-live="${esc(liveKey)}"` : '';
  const bAttr = liveKey ? ` data-live-bar="${esc(liveKey)}"` : '';
  const toneCls = tone ? ` ${esc(tone)}` : '';
  return `<div>
    <div class="meter-head"><span>${esc(label)}</span><span class="mono"${vAttr}>${esc(value)}</span></div>
    <progress class="meter-bar${toneCls}" value="${p}" max="100"${bAttr} aria-label="${esc(label)}"></progress>
  </div>`;
}

export function toast(msg, kind = 'ok', opts = {}) {
  const root = el('toast-root');
  if (!root) return;
  const isErrObj = msg instanceof Error;
  const raw = isErrObj ? msg.message : msg;
  const compact = String(raw ?? '').replace(/\s+/g, ' ').trim();
  const display = compact.length > 280 ? `${compact.slice(0, 277)}…` : compact;
  const reload = opts.reload ?? Boolean(isErrObj && msg.reloadSuggested);

  while (root.children.length >= 4) root.firstElementChild.remove();
  const node = document.createElement('div');
  node.className = `toast ${kind}`;
  node.setAttribute('role', kind === 'err' ? 'alert' : 'status');
  const reloadBtn = reload
    ? `<button class="btn btn-sm toast-act" type="button" data-toast-reload>${esc(t('reloadPage'))}</button>`
    : '';
  node.innerHTML = `<span class="toast-ico">${kind === 'err' ? ICONS.alert : ICONS.checkCircle}</span>
    <span class="toast-msg">${esc(display)}</span>${reloadBtn}
    <button class="toast-x" type="button" data-toast-close aria-label="${esc(t('close'))}">${ICONS.close}</button>`;
  root.appendChild(node);
  let timer = setTimeout(() => node.remove(), reload ? 12000 : (kind === 'err' ? 6500 : 3200));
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
      ta.className = 'sr-only';
      ta.setAttribute('readonly', '');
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
