// Shared building blocks of the web UI: DOM helpers, formatting, the API
// client, status bullets, sections, grids, messages and the confirmation
// dialog. Server data reaches the DOM through textContent only.

const $ = (sel, root = document) => root.querySelector(sel);
const el = (tag, props = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k.startsWith('data-') || k.startsWith('aria-') || k === 'role' || k === 'for' || k === 'list' || k === 'spellcheck') e.setAttribute(k, v === true ? '' : v);
    else e[k] = v;
  }
  e.append(...kids.flat().filter((k) => k != null && k !== false));
  return e;
};
const icon = (name) => el('img', { src: `icons/${name}.svg`, alt: '', width: 16, height: 16 });

const fmtBytes = (n) => {
  if (!n) return '0';
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const i = Math.min(Math.floor(Math.log2(n) / 10), u.length - 1);
  return `${(n / 2 ** (10 * i)).toFixed(i ? 1 : 0)} ${u[i]}`;
};
const fmtDur = (ms) => (ms < 1000 ? `${ms} ms` : ms < 60000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.floor(ms / 60000)} min ${Math.round((ms % 60000) / 1000)} s`);
const fmtTime = (t) => new Date(t).toLocaleTimeString([], { hour12: false });
const fmtDateTime = (t) => new Date(t).toLocaleString([], { hour12: false });
const pretty = (v) => {
  if (v == null || v === '') return '';
  if (typeof v === 'string') {
    try { return JSON.stringify(JSON.parse(v), null, 2); } catch { return v; }
  }
  return JSON.stringify(v, null, 2);
};

async function api(path, opts = {}) {
  const r = await fetch(path, {
    ...opts,
    headers: opts.body ? { 'Content-Type': 'application/json' } : {},
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  if (!r.ok) throw new Error((await r.text()).trim() || r.statusText);
  return r.headers.get('Content-Type')?.includes('json') ? r.json() : r;
}

// ------------------------------------------------------------------ status bullets

const TONES = {
  running: 'green', ok: 'green', succeeded: 'green',
  stopped: 'gray', starting: 'blue', paused: 'orange', inmigrate: 'orange', prelaunch: 'orange', suspended: 'orange', restarting: 'orange',
  'guest-panicked': 'red', 'internal-error': 'red', shutdown: 'red', exited: 'red', dead: 'red', failed: 'red', error: 'red', crash: 'red',
};
const status = (text, tone = TONES[text] ?? 'gray') => el('span', { class: `hpsm-status hpsm-status--${tone}` },
  el('span', { class: 'hpsm-status__bullet', 'aria-hidden': 'true' }), el('span', { text }));
const bullet = (tone) => el('span', { class: `hpsm-status hpsm-status--${tone}` }, el('span', { class: 'hpsm-status__bullet', 'aria-hidden': 'true' }));

// A collapsible HPSM section: a +/- header button and a body.
function section(title, { extra, flush, open = true } = {}) {
  const body = el('div', { class: `hpsm-section__body${flush ? ' hpsm-section__body--flush' : ''}`, hidden: !open });
  const toggle = el('span', { class: 'hpsm-section__toggle', 'aria-hidden': 'true', text: open ? '−' : '+' });
  const titleSpan = el('span', { text: title });
  const extraSpan = el('span', { class: 'hpsm-section__extra' });
  if (extra) extraSpan.append(extra);
  const head = el('button', { type: 'button', class: 'hpsm-section__head', 'aria-expanded': String(open) }, toggle, titleSpan, extraSpan);
  head.addEventListener('click', () => {
    const now = body.hidden;
    body.hidden = !now;
    head.setAttribute('aria-expanded', String(now));
    toggle.textContent = now ? '−' : '+';
  });
  return { root: el('section', { class: 'hpsm-section' }, head, body), body, title: titleSpan, extra: extraSpan };
}

// A record grid: semantic table in a keyboard-scrollable, named region.
let gridSeq = 0;
function grid(caption, columns, { tall } = {}) {
  const id = `grid-${++gridSeq}`;
  const tbody = el('tbody');
  const table = el('table', { class: 'hpsm-grid' },
    el('caption', { id, text: caption }),
    el('thead', {}, el('tr', {}, columns.map((c) => el('th', { scope: 'col', class: c.cls, text: c.label })))),
    tbody);
  const wrap = el('div', { class: `dl-grid${tall ? ' dl-grid--tall' : ''}`, role: 'region', tabIndex: 0, 'aria-labelledby': id }, table);
  const foot = el('div', { class: 'dl-table-foot' });
  return { wrap, foot, tbody, columns };
}
const cell = (label, content, cls) => el('td', { 'data-label': label, class: cls }, content);
const emptyRow = (g, text) => el('tr', { class: 'hpsm-grid__empty' }, el('td', { colSpan: g.columns.length, text }));
const showing = (n, total = n) => (n ? `Showing records 1 to ${n} of ${total}` : 'No records');

function pageHead(title, subtitle) {
  const h = el('h1', { class: 'dl-page-header', text: title });
  const s = el('p', { class: 'dl-page-subtitle', text: subtitle });
  return { root: el('div', { class: 'dl-page-head' }, el('div', { class: 'dl-page-head__title' }, h, s)), h, s };
}

// ------------------------------------------------------------------ messages

function message(kind, text) {
  const bar = $('#msgbar');
  const glyph = { error: '×', warning: '!', info: 'i' }[kind] ?? 'i';
  const close = el('button', { type: 'button', class: 'hpsm-msg__close', 'aria-label': 'Dismiss', text: '×' });
  const m = el('div', { class: `hpsm-msg hpsm-msg--${kind}`, role: kind === 'error' ? 'alert' : 'status' },
    el('span', { class: 'hpsm-msg__icon', 'aria-hidden': 'true', text: glyph }),
    el('span', { class: 'hpsm-msg__text', text }), close);
  close.addEventListener('click', () => m.remove());
  bar.prepend(m);
  while (bar.children.length > 4) bar.lastElementChild.remove();
  return m;
}

// ------------------------------------------------------------------ confirmation

// A destructive confirmation: Cancel has the focus; Esc closes without a
// choice (returnValue '').
function confirmDialog(title, text, ok) {
  const d = $('#confirm');
  $('#confirm-title').textContent = title;
  $('#confirm-text').textContent = text;
  $('#confirm-ok').textContent = ok;
  d.returnValue = '';
  d.showModal();
  return new Promise((resolve) => d.addEventListener('close', () => {
    resolve(d.returnValue === 'ok');
    d.returnValue = '';
  }, { once: true }));
}

// promptDialog asks for a value in a modal dialog: the value, or null when
// cancelled. multiline: a text area; pattern/title: the field's rule.
let promptSeq = 0;
function promptDialog(title, text, { value = '', ok = 'OK', multiline = false, pattern, hint, placeholder } = {}) {
  const n = ++promptSeq;
  const field = multiline
    ? el('textarea', { class: 'dl-field dl-field--wide hpsm-modal__field', id: `prompt-field-${n}`, rows: 8, spellcheck: 'true' })
    : el('input', { class: 'dl-field dl-field--wide hpsm-modal__field', id: `prompt-field-${n}`, autocomplete: 'off', spellcheck: 'false', required: true, pattern, title: hint, placeholder });
  field.value = value;
  const d = el('dialog', { class: 'hpsm-modal__box hpsm-modal__box--wide', 'aria-labelledby': `prompt-title-${n}` },
    el('h1', { class: 'hpsm-modal__head', id: `prompt-title-${n}`, text: title }),
    el('form', { method: 'dialog' },
      el('div', { class: 'hpsm-modal__body hpsm-modal__body--stack' },
        el('label', { for: field.id, class: 'hpsm-modal__message', text }), field,
        hint ? el('span', { class: 'dl-form__hint', text: hint }) : null),
      el('div', { class: 'hpsm-modal__actions' },
        el('button', { class: 'dl-btn', value: 'cancel', formNoValidate: true, text: 'Cancel' }),
        el('button', { class: 'dl-btn dl-btn--primary', value: 'ok', text: ok }))));
  document.body.append(d);
  d.showModal();
  field.focus();
  if (!multiline) field.select();
  return new Promise((resolve) => d.addEventListener('close', () => {
    resolve(d.returnValue === 'ok' ? field.value : null);
    d.remove();
  }, { once: true }));
}

export {
  $, el, icon, fmtBytes, fmtDur, fmtTime, fmtDateTime, pretty, api, TONES, status, bullet, section, grid, cell, emptyRow, showing, pageHead, message, confirmDialog,
  promptDialog,
};
