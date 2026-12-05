// qfa web UI, in DeepLook's visual model: blue top bar, a navigator tree,
// document tabs for the open pages, and record pages made of sections and
// grids. Plain modules, no build step. Server data reaches the DOM through
// textContent only, never as HTML.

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

// A VM whose container is not running is "stopped", whatever QEMU last said.
const vmStopped = (v) => Boolean(v.container_state) && !['running', 'restarting'].includes(v.container_state);
// Its container runs but qfa is not attached to QEMU yet (a start in
// progress): no QEMU state to show, nor a display or console to open.
const vmStarting = (v) => !vmStopped(v) && !v.qemu_state;
const vmState = (v) => (vmStopped(v) ? 'stopped' : vmStarting(v) ? 'starting' : v.qemu_state || v.container_state || 'unknown');
const vmExpired = (v) => !v.pinned && v.expires_at && new Date(v.expires_at) <= new Date();
const vmFlags = (v) => [v.profile, v.rr, v.fork_of && 'fork', v.vbs && 'vbs', v.debugging && 'gdb', v.kd && 'kd', v.pinned && 'pinned', vmExpired(v) && 'expired']
  .filter(Boolean).map((f) => el('span', { class: 'dl-flag', text: f }));
// "in 3 h", "5 min ago"
const RTF = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
const fmtRel = (t) => {
  const s = (new Date(t) - Date.now()) / 1000;
  const [n, unit] = Math.abs(s) < 3600 ? [s / 60, 'minute'] : Math.abs(s) < 172800 ? [s / 3600, 'hour'] : [s / 86400, 'day'];
  return RTF.format(Math.round(n), unit);
};
// A VM's lifetime for the summary line.
const fmtExpiry = (v) => (v.pinned ? 'never (pinned)' : !v.expires_at ? 'never'
  : `${fmtDateTime(v.expires_at)} (${fmtRel(v.expires_at)})${vmExpired(v) ? ', stopped and due for deletion' : ''}`);

// ------------------------------------------------------------------ VM actions

// The VM actions, which of them a VM allows now, and their confirmations.
const ACTIONS = {
  start: { label: 'Start', icon: 'start', busy: 'Starting', done: 'started' },
  stop: {
    label: 'Stop', icon: 'stop', busy: 'Stopping', done: 'stopped',
    confirm: { title: 'Stop VM', ok: 'Stop', text: (n) => `Stop ${n}? The guest is asked to shut down and is killed after 30 s if it has not. The disk is kept: Start boots it again.` },
  },
  kill: {
    label: 'Force stop', icon: 'kill', busy: 'Killing', done: 'killed', danger: true,
    confirm: { title: 'Force stop VM', ok: 'Force stop', text: (n) => `Kill ${n} now? Like pulling the plug: what the guest has not written to its disk is lost. The disk is kept: Start boots it again.` },
  },
  pause: { label: 'Pause', icon: 'pause', busy: 'Pausing', done: 'paused' },
  resume: { label: 'Resume', icon: 'play', busy: 'Resuming', done: 'resumed' },
  reset: { label: 'Reset', icon: 'refresh', busy: 'Resetting', done: 'reset' },
  destroy: {
    label: 'Destroy', icon: 'trash', busy: 'Destroying', done: 'destroyed', danger: true,
    confirm: { title: 'Destroy VM', ok: 'Destroy', text: (n) => `Destroy ${n}? The container, its disk overlay and snapshots are deleted. This cannot be undone.` },
  },
};
const allowed = (v, action) => {
  const st = vmState(v);
  switch (action) {
    case 'start': return st === 'stopped' && !v.rr;
    case 'stop': case 'kill': return st !== 'stopped';
    case 'pause': return st === 'running';
    case 'resume': return st === 'paused' || st === 'guest-panicked';
    case 'reset': return st !== 'stopped' && st !== 'starting';
    default: return true;
  }
};
const vmLabel = (v) => (v.name ? `VM ${v.name} (${v.id})` : `VM ${v.id}`);

// runAction posts one action, with progress and outcome in the message bar.
async function runAction(v, action) {
  const a = ACTIONS[action];
  const slow = ['start', 'stop', 'destroy'].includes(action);
  if (slow) message('info', `${a.busy} ${vmLabel(v)}…${action === 'start' ? ' (a cold boot: up to a few minutes)' : ''}`);
  try {
    await api(`/ui/api/vms/${encodeURIComponent(v.id)}/action`, { method: 'POST', body: { action } });
    message('info', `${vmLabel(v)}: ${a.done}.`);
    return true;
  } catch (e) {
    message('error', `${a.label} ${vmLabel(v)}: ${e.message}`);
    return false;
  }
}

// vmActions confirms (once, for all of vms) and runs action on each.
async function vmActions(vms, action) {
  const a = ACTIONS[action];
  if (!vms.length) return;
  if (a.confirm) {
    const names = vms.length === 1 ? vmLabel(vms[0]) : `these ${vms.length} VMs (${vms.map((v) => v.name || v.id).join(', ')})`;
    if (!(await confirmDialog(a.confirm.title, a.confirm.text(names), a.confirm.ok))) return;
  }
  for (const v of vms) await runAction(v, action);
  refresh();
}

// ------------------------------------------------------------------ building blocks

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
}

// ------------------------------------------------------------------ state

const state = {
  overview: null, // last /ui/api/overview
  tabs: JSON.parse(sessionStorage.getItem('qfa.tabs') || '["home"]'),
  route: null,
  page: null, // { key, update(overview), onCall(call), cleanup() }
  folders: JSON.parse(localStorage.getItem('qfa.folders') || '{"vms":true,"builds":false}'),
};
const calls = new Map(); // id -> call, oldest first
const MAX_CALLS = 500;

const keyFromHash = () => {
  const h = location.hash.slice(1);
  const vm = new URLSearchParams(h).get('vm');
  if (vm) return `vm:${vm}`;
  return ['activity', 'builds', 'home'].includes(h) ? h : 'home';
};
const hashFor = (key) => (key.startsWith('vm:') ? `#vm=${encodeURIComponent(key.slice(3))}` : `#${key}`);
const vmByID = (id) => state.overview?.vms.find((v) => v.id === id);
const titleFor = (key) => {
  if (key === 'home') return 'Overview';
  if (key === 'activity') return 'Agent activity';
  if (key === 'builds') return 'Builds';
  const v = vmByID(key.slice(3));
  return v ? `VM ${v.name || v.id}` : `VM ${key.slice(3)}`;
};
const saveTabs = () => sessionStorage.setItem('qfa.tabs', JSON.stringify(state.tabs));

// ------------------------------------------------------------------ shell: tree, tabs, top bar

function treeLink(key, label, { img, tone, count } = {}) {
  const a = el('a', { class: 'hpsm-tree__row hpsm-tree__leaf', href: hashFor(key), 'aria-current': state.route === key ? 'page' : null },
    img ? icon(img) : tone ? el('span', { class: 'hpsm-tree__bullet' }, bullet(tone)) : el('span', { class: 'hpsm-tree__spacer' }),
    el('span', { class: 'hpsm-tree__label', text: label }),
    count != null ? el('span', { class: 'hpsm-tree__count', text: `(${count})` }) : null);
  return el('li', {}, a);
}

function treeFolder(id, label, children, empty) {
  const open = state.folders[id] !== false;
  const btn = el('button', { type: 'button', class: 'hpsm-tree__row', 'aria-expanded': String(open) },
    el('span', { class: 'hpsm-tree__toggle', 'aria-hidden': 'true', text: open ? '−' : '+' }),
    icon('folder'), el('span', { class: 'hpsm-tree__label', text: label }));
  btn.addEventListener('click', () => {
    state.folders[id] = !open;
    localStorage.setItem('qfa.folders', JSON.stringify(state.folders));
    renderTree();
  });
  const kids = el('ul', { class: 'hpsm-tree__children', hidden: !open },
    children.length ? children : el('li', { class: 'hpsm-tree__empty', text: empty }));
  return el('li', {}, btn, kids);
}

function renderTree() {
  const o = state.overview;
  const vms = o?.vms ?? [];
  const builds = o?.builds ?? [];
  const running = builds.filter((b) => b.state === 'running').length;
  $('#tree').replaceChildren(el('ul', { class: 'hpsm-tree__list' },
    treeLink('home', 'Overview', { img: 'home' }),
    treeFolder('vms', `Virtual machines (${vms.length})`,
      vms.map((v) => treeLink(`vm:${v.id}`, v.name || v.id, { tone: TONES[vmState(v)] ?? 'gray' })),
      'None. An agent creates them with vm_create.'),
    treeLink('activity', 'Agent activity', { img: 'history' }),
    treeFolder('builds', 'Builds', [
      treeLink('builds', 'All builds', { img: 'bricks', count: builds.length }),
      ...builds.slice(0, 8).map((b) => {
        const a = treeLink('builds', `${b.build_id} ${b.kind}${b.name ? ` ${b.name}` : b.preset ? ` ${b.preset}` : ''}`, { tone: TONES[b.state] ?? 'blue' });
        a.firstChild.removeAttribute('aria-current');
        return a;
      }),
    ], ''),
    running ? el('li', { class: 'hpsm-tree__empty', text: `${running} build(s) running` }) : null,
  ));
}

function renderTabs() {
  $('#doctabs').replaceChildren(...state.tabs.map((key) => {
    const title = titleFor(key);
    const close = el('button', { type: 'button', class: 'hpsm-doctab__close', 'aria-label': `Close ${title}`, title: 'Close', text: '×' });
    close.addEventListener('click', () => closeTab(key));
    return el('div', { class: 'hpsm-doctab' },
      el('a', { class: 'hpsm-doctab__link', href: hashFor(key), title, 'aria-current': key === state.route ? 'page' : null, text: title }),
      close);
  }));
}

function closeTab(key) {
  const i = state.tabs.indexOf(key);
  if (i < 0) return;
  state.tabs.splice(i, 1);
  saveTabs();
  if (key === state.route) {
    const next = state.tabs[Math.min(i, state.tabs.length - 1)] ?? 'home';
    location.hash = hashFor(next);
  } else renderTabs();
}

function renderTop() {
  const o = state.overview;
  if (!o) return;
  const h = o.host;
  const memUsed = h.mem_total - h.mem_available;
  $('#host-summary').textContent = `CPU ${h.load1.toFixed(2)}/${h.cpus} · Memory ${fmtBytes(memUsed)} of ${fmtBytes(h.mem_total)} · Disk ${fmtBytes(h.disk_free)} free`;
  $('#goto-vms').replaceChildren(...o.vms.map((v) => el('option', { value: v.name || v.id, label: `${v.id} · ${v.image}` })));
}

// ------------------------------------------------------------------ routing

function route() {
  let key = keyFromHash();
  if (key.startsWith('vm:') && state.overview && !vmByID(key.slice(3))) {
    message('warning', `VM ${key.slice(3)} does not exist (any more).`);
    closeTabSilently(key);
    key = 'home';
    history.replaceState(null, '', '#home');
  }
  if (!state.tabs.includes(key)) {
    state.tabs.push(key);
    saveTabs();
  }
  if (state.route !== key || !state.page) {
    state.page?.cleanup?.();
    state.route = key;
    const box = $('#page');
    box.replaceChildren();
    state.page = key === 'home' ? overviewPage(box)
      : key === 'activity' ? activityPage(box)
        : key === 'builds' ? buildsPage(box)
          : vmPage(box, key.slice(3));
    $('#sidebar').classList.remove('is-open');
    $('#backdrop').classList.remove('is-open');
    $('#menu-toggle').setAttribute('aria-expanded', 'false');
  }
  document.title = `${titleFor(key)} · qfa`;
  renderTree();
  renderTabs();
}

function closeTabSilently(key) {
  const i = state.tabs.indexOf(key);
  if (i >= 0) { state.tabs.splice(i, 1); saveTabs(); }
}

// ------------------------------------------------------------------ overview

async function refresh() {
  try {
    const o = await api('/ui/api/overview');
    state.overview = o;
    const conn = $('#conn');
    conn.textContent = `Updated ${fmtTime(o.time)}`;
    conn.classList.remove('is-down');
    // VMs that went away: their tabs close; the open page says so.
    for (const key of state.tabs.filter((k) => k.startsWith('vm:') && !vmByID(k.slice(3)))) {
      if (key === state.route) {
        message('info', `VM ${key.slice(3)} was destroyed.`);
        closeTab(key);
      } else closeTabSilently(key);
    }
    renderTop();
    if (!state.page) route();
    else {
      state.page.update?.(o);
      renderTree();
      renderTabs();
    }
  } catch (e) {
    const conn = $('#conn');
    conn.textContent = `Server unreachable: ${e.message}`;
    conn.classList.add('is-down');
  }
}

function overviewPage(box) {
  const head = pageHead('Overview', 'Host usage, the virtual machines and the latest builds. Updated every 3 seconds.');

  const host = section('Host');
  const usage = el('div', { class: 'dl-usage' });
  const gcBtn = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, icon('trash'), 'Clean up old builds…');
  const gcNote = el('span', { class: 'muted' });
  gcBtn.addEventListener('click', () => cleanup(gcBtn));
  host.body.append(usage, el('div', { class: 'dl-host-actions' }, gcBtn, gcNote));

  const vms = section('Virtual machines', { flush: true });
  const vg = grid('Virtual machines', [
    { label: 'Select', cls: 'hpsm-grid-check' }, { label: 'Name' }, { label: 'ID' }, { label: 'Image' }, { label: 'Status' }, { label: 'vCPU', cls: 'num' },
    { label: 'RAM' }, { label: 'CPU', cls: 'num' }, { label: 'Memory', cls: 'num' }, { label: 'Flags' }]);
  // Selection for bulk actions (DeepLook's mass-update bar).
  const selected = new Set();
  const all = el('input', { type: 'checkbox', 'aria-label': 'Select all VMs' });
  vg.wrap.querySelector('th').replaceChildren(all);
  const count = el('span', { class: 'hpsm-bulkbar__count' });
  const bulkButtons = ['start', 'stop', 'kill', 'destroy'].map((k) => {
    const b = el('button', { type: 'button', class: `dl-btn dl-btn--small${ACTIONS[k].danger ? ' dl-btn--danger' : ''}`, 'data-bulk': k }, icon(ACTIONS[k].icon), ACTIONS[k].label);
    b.addEventListener('click', async () => {
      const targets = (state.overview?.vms ?? []).filter((v) => selected.has(v.id) && allowed(v, k));
      for (const x of bulkButtons) x.disabled = true;
      try { await vmActions(targets, k); } finally { renderSelection(); }
      loadLeftovers();
    });
    return b;
  });
  const bulk = el('div', { class: 'hpsm-bulkbar', role: 'group', 'aria-label': 'Selected VMs', hidden: true }, count, ...bulkButtons,
    el('button', { type: 'button', class: 'dl-btn dl-btn--small', onclick: () => { selected.clear(); update(state.overview); } }, 'Clear selection'));
  const renderSelection = () => {
    const list = (state.overview?.vms ?? []).filter((v) => selected.has(v.id));
    bulk.hidden = !list.length;
    count.textContent = `${list.length} selected:`;
    for (const b of bulkButtons) {
      const n = list.filter((v) => allowed(v, b.dataset.bulk)).length;
      b.disabled = !n;
      b.lastChild.textContent = n && n < list.length ? `${ACTIONS[b.dataset.bulk].label} (${n})` : ACTIONS[b.dataset.bulk].label;
    }
    const total = state.overview?.vms.length ?? 0;
    all.checked = total > 0 && list.length === total;
    all.indeterminate = list.length > 0 && list.length < total;
  };
  all.addEventListener('change', () => {
    for (const v of state.overview?.vms ?? []) if (all.checked) selected.add(v.id); else selected.delete(v.id);
    update(state.overview);
  });
  vms.body.append(bulk, vg.wrap, vg.foot);

  // Leftovers: VM containers and disks that no VM owns, to prune by hand.
  const left = section('Leftovers', { flush: true });
  const lg = grid('Leftovers', [{ label: 'Kind' }, { label: 'ID' }, { label: 'Name' }, { label: 'Image' }, { label: 'State or size' },
    { label: 'Created' }, { label: 'Note' }, { label: 'Action' }]);
  left.body.append(lg.wrap, lg.foot);
  const loadLeftovers = async () => {
    let list;
    try { list = await api('/ui/api/leftovers'); } catch (e) { lg.foot.replaceChildren(el('span', { text: `Cannot list leftovers: ${e.message}` })); return; }
    left.title.textContent = `Leftovers (${list.length})`;
    lg.tbody.replaceChildren(...(list.length ? list.map((l) => {
      const what = l.kind === 'container' ? `container ${l.container || l.id} (${l.state})` : `the directory of VM ${l.name ? `${l.name} (${l.id})` : l.id}, ${fmtBytes(l.bytes)}`;
      const rm = el('button', { type: 'button', class: 'dl-btn dl-btn--small dl-btn--danger' }, icon('trash'), 'Remove');
      rm.addEventListener('click', async () => {
        const text = l.kind === 'container'
          ? `Remove ${what}? qfa has no metadata for it. Its VM directory, if any, is listed here afterwards.`
          : `Delete ${what}: disk overlay, firmware variables and snapshots? This cannot be undone.`;
        if (!(await confirmDialog('Remove leftover', text, 'Remove'))) return;
        rm.disabled = true;
        try {
          await api(`/ui/api/leftovers/${l.kind}/${encodeURIComponent(l.id)}/remove`, { method: 'POST', body: {} });
          message('info', `Removed ${what}.`);
        } catch (e) {
          message('error', `Remove ${what}: ${e.message}`);
        }
        loadLeftovers();
        refresh();
      });
      return el('tr', {},
        cell('Kind', l.kind === 'container' ? 'Container' : 'Disk'),
        cell('ID', l.id, 'mono'),
        cell('Name', l.container || l.name || '—'),
        cell('Image', l.image || '—'),
        cell('State or size', l.kind === 'container' ? status(l.state, TONES[l.state] ?? 'gray') : fmtBytes(l.bytes), l.kind === 'disk' ? 'num' : null),
        cell('Created', l.created_at ? fmtDateTime(l.created_at) : '—'),
        cell('Note', l.note || (l.kind === 'disk' ? 'no container: no VM uses it' : ''), 'wrap muted'),
        cell('Action', rm));
    }) : [emptyRow(lg, 'Nothing to prune: every VM container and disk belongs to a VM.')]));
    lg.foot.replaceChildren(el('span', { text: `${showing(list.length)} · checked every 15 s` }));
  };
  loadLeftovers();
  const leftTimer = setInterval(() => { if (!document.hidden) loadLeftovers(); }, 15000);

  const builds = section('Latest builds', { flush: true });
  const bg = buildGrid();
  builds.body.append(bg.wrap, bg.foot);

  box.append(head.root, host.root, vms.root, left.root, builds.root);

  const update = (o) => {
    if (!o) return;
    const h = o.host;
    const vmCPU = o.vms.reduce((s, v) => s + (v.stats?.cpu_percent || 0), 0);
    const vmMem = o.vms.reduce((s, v) => s + (v.stats?.mem_bytes || 0), 0);
    const memUsed = h.mem_total - h.mem_available;
    const row = (label, value, max, text) => [
      el('span', { class: 'dl-usage__label', text: `${label}:` }),
      el('meter', { min: 0, max: max || 1, value: value || 0, low: (max || 1) * 0.7, high: (max || 1) * 0.9, optimum: 0, 'aria-label': label }),
      el('span', { text }),
    ];
    usage.replaceChildren(
      ...row('CPU load', h.load1, h.cpus, `${h.load1.toFixed(2)} of ${h.cpus} CPUs (VMs: ${vmCPU.toFixed(0)}%)`),
      ...row('Memory', memUsed, h.mem_total, `${fmtBytes(memUsed)} of ${fmtBytes(h.mem_total)} (VMs: ${fmtBytes(vmMem)})`),
      ...row('Disk (QFA_ROOT)', h.disk_total - h.disk_free, h.disk_total, `${fmtBytes(h.disk_free)} free of ${fmtBytes(h.disk_total)}`
        + (o.system?.min_free_gib ? ` (qfa keeps ${o.system.min_free_gib} GiB free)` : '')),
      ...quotaRows(o.system, row),
    );
    const sys = o.system;
    const lastGC = sys?.last_gc;
    gcNote.textContent = [
      sys?.gc_age ? `Automatic: builds and bisections older than ${sys.gc_age}.` : 'Automatic cleanup is off.',
      lastGC ? `Last: ${fmtDateTime(lastGC.time)}, ${lastGC.removed.length} removed, ${fmtBytes(lastGC.bytes)} freed.` : '',
      sys?.default_ttl ? `New VMs expire after ${sys.default_ttl} (then ${sys.ttl_grace || 'no'} grace before deletion) unless pinned.` : '',
    ].filter(Boolean).join(' ');

    vms.title.textContent = `Virtual machines (${o.vms.length})`;
    for (const id of [...selected]) if (!o.vms.some((v) => v.id === id)) selected.delete(id);
    vg.tbody.replaceChildren(...(o.vms.length ? o.vms.map((v) => {
      const s = v.stats;
      const pick = el('input', { type: 'checkbox', checked: selected.has(v.id), 'aria-label': `Select ${v.name || v.id}` });
      pick.addEventListener('change', () => {
        if (pick.checked) selected.add(v.id); else selected.delete(v.id);
        pick.closest('tr').classList.toggle('is-selected', pick.checked);
        renderSelection();
      });
      return el('tr', { class: selected.has(v.id) ? 'is-selected' : null },
        cell('Select', pick, 'hpsm-grid-check'),
        cell('Name', el('a', { href: hashFor(`vm:${v.id}`), text: v.name || v.id })),
        cell('ID', v.id, 'mono'),
        cell('Image', v.image),
        cell('Status', status(vmState(v))),
        cell('vCPU', String(v.cpus), 'num'),
        cell('RAM', v.ram),
        cell('CPU', s ? `${s.cpu_percent.toFixed(0)}%` : '—', 'num'),
        cell('Memory', s ? fmtBytes(s.mem_bytes) : '—', 'num'),
        cell('Flags', vmFlags(v)));
    }) : [emptyRow(vg, 'No VMs. An agent creates them with vm_create.')]));
    vg.foot.replaceChildren(el('span', { text: showing(o.vms.length) }));
    renderSelection();

    fillBuilds(bg, o.builds.slice(0, 10), o.builds.length);
    bg.foot.append(el('a', { href: '#builds', text: 'All builds' }));
  };
  update(state.overview);
  return { key: 'home', update, cleanup: () => clearInterval(leftTimer) };
}

// The limits (system_status) as usage rows; a limit of 0 is "no limit".
function quotaRows(sys, row) {
  if (!sys) return [];
  // Without a limit there is nothing to fill: the meter's cell stays empty.
  const r = (label, n, max, text) => (max ? row(label, n, max, text)
    : [el('span', { class: 'dl-usage__label', text: `${label}:` }), el('span'), el('span', { text: `${text} (no limit)` })]);
  return [
    ...r('VMs', sys.vms, sys.max_vms, `${sys.vms}${sys.max_vms ? ` of ${sys.max_vms}` : ''} (${sys.running_vms} running)`),
    ...r('Running RAM', sys.running_ram_mib, sys.max_ram_mib, `${fmtBytes(sys.running_ram_mib * 2 ** 20)}${sys.max_ram_mib ? ` of ${fmtBytes(sys.max_ram_mib * 2 ** 20)}` : ''}`),
    ...r('Running vCPUs', sys.running_cpus, sys.max_cpus, `${sys.running_cpus}${sys.max_cpus ? ` of ${sys.max_cpus}` : ''}`),
    ...r('Builds', sys.builds_running, sys.max_builds, `${sys.builds_running} running${sys.max_builds ? ` of ${sys.max_builds}` : ''}, ${sys.builds_queued} queued`),
  ];
}

// cleanup previews a gc run, confirms it with the list, and runs it.
async function cleanup(btn) {
  btn.disabled = true;
  try {
    const plan = await api('/ui/api/gc');
    if (!plan.removed.length) {
      message('info', `Nothing to clean up: no build or bisection older than ${plan.older_than} that qfa can remove.`
        + (plan.orphan_vm_dirs?.length ? ` ${plan.orphan_vm_dirs.length} VM director(ies) without a VM are listed under Leftovers.` : ''));
      return;
    }
    const top = plan.removed.slice(0, 6).map((it) => `${it.kind} ${it.id} (${fmtBytes(it.bytes)})`).join(', ');
    const more = plan.removed.length > 6 ? ` and ${plan.removed.length - 6} more` : '';
    const text = `Remove ${plan.removed.length} item(s) older than ${plan.older_than}, freeing ${fmtBytes(plan.bytes)}: ${top}${more}? `
      + 'Builds a VM uses, running work and the latest build of each source tree are kept. This cannot be undone.';
    if (!(await confirmDialog('Clean up old builds', text, 'Remove'))) return;
    message('info', 'Cleaning up…');
    const done = await api('/ui/api/gc', { method: 'POST', body: {} });
    message(done.errors?.length ? 'error' : 'info', `Removed ${done.removed.length} item(s), freed ${fmtBytes(done.bytes)}.`
      + (done.errors?.length ? ` Errors: ${done.errors.join('; ')}` : ''));
    refresh();
  } catch (e) {
    message('error', `Clean up: ${e.message}`);
  } finally {
    btn.disabled = false;
  }
}

function buildGrid(wide) {
  return grid('Builds', [
    { label: 'Build' }, { label: 'Kind' }, { label: 'Name' }, { label: 'Status' }, { label: 'Started' }, { label: 'Duration', cls: 'num' },
    ...(wide ? [{ label: 'Kernel' }, { label: 'Source' }, { label: 'Error' }] : [])], { tall: wide });
}

function fillBuilds(g, builds, total, wide) {
  g.tbody.replaceChildren(...(builds.length ? builds.map((b) => el('tr', { class: b.state === 'failed' ? 'is-error' : null },
    cell('Build', b.build_id, 'mono'),
    cell('Kind', b.kind),
    cell('Name', b.name || b.preset || '—'),
    cell('Status', status(b.state, TONES[b.state] ?? 'blue')),
    cell('Started', b.started_at ? fmtDateTime(b.started_at) : '—'),
    cell('Duration', b.state === 'running' || b.state === 'queued' ? b.state : `${Math.round(b.duration_s)} s`, 'num'),
    ...(wide ? [cell('Kernel', b.kernel_build || '—', 'mono'), cell('Source', b.src, 'mono muted'), cell('Error', b.error || '', 'wrap')] : []),
  )) : [emptyRow(g, 'No builds yet.')]));
  g.foot.replaceChildren(el('span', { text: showing(builds.length, total) }));
}

function buildsPage(box) {
  const head = pageHead('Builds', 'Kernels, Linux modules and Windows drivers built by the agents (build_linux_kernel, build_linux_module, build_windows_driver).');
  const s = section('All builds', { flush: true });
  const g = buildGrid(true);
  s.body.append(g.wrap, g.foot);
  box.append(head.root, s.root);
  const update = (o) => { if (o) { s.title.textContent = `All builds (${o.builds.length})`; fillBuilds(g, o.builds, o.builds.length, true); } };
  update(state.overview);
  return { key: 'builds', update };
}

// ------------------------------------------------------------------ agent activity

// Rows of the call grids: one per call, and a details row under it that the
// tool button expands.
const expanded = new Set();
function callGrid(caption, showVM) {
  return grid(caption, [
    { label: 'Time' }, { label: 'Tool' }, ...(showVM ? [{ label: 'VM' }] : []), { label: 'Session' }, { label: 'Status' }, { label: 'Duration', cls: 'num' }], { tall: true });
}

function callRows(c, showVM, fresh) {
  const ui = c.tool.startsWith('ui:');
  const open = expanded.has(c.id);
  const btn = el('button', { type: 'button', class: `dl-expand${ui ? ' is-ui' : ''}`, 'aria-expanded': String(open) },
    el('span', { class: 'hpsm-tree__toggle', 'aria-hidden': 'true', text: open ? '−' : '+' }), el('span', { text: c.tool }));
  const tone = c.state === 'running' ? 'blue' : c.state === 'error' ? 'red' : 'green';
  const row = el('tr', { 'data-call': c.id, class: [c.state === 'error' ? 'is-error' : '', fresh ? 'is-new' : ''].join(' ').trim() || null },
    cell('Time', el('time', { dateTime: c.time, text: fmtTime(c.time) })),
    cell('Tool', btn),
    showVM ? cell('VM', c.vm_id ? el('a', { href: hashFor(`vm:${c.vm_id}`), text: c.vm_id }) : '—', 'mono') : null,
    cell('Session', c.session || '—', 'mono muted'),
    cell('Status', status(c.state === 'running' ? 'running' : c.state, tone)),
    cell('Duration', c.state === 'running' ? '…' : fmtDur(c.duration_ms), 'num'));
  const parts = [];
  if (c.args && Object.keys(c.args).length) parts.push(el('span', { class: 'dl-detail__label', text: 'Arguments' }), el('pre', { class: 'dl-code', text: pretty(c.args) }));
  if (c.error) parts.push(el('span', { class: 'dl-detail__label', text: 'Error' }), el('pre', { class: 'dl-code', text: c.error }));
  if (c.output) parts.push(el('span', { class: 'dl-detail__label', text: 'Result' }), el('pre', { class: 'dl-code', text: pretty(c.output) }));
  if (!parts.length) parts.push(el('span', { class: 'dl-detail__label', text: c.state === 'running' ? 'Still running.' : 'No arguments or result.' }));
  const detail = el('tr', { class: 'dl-detail-row', hidden: !open },
    el('td', { colSpan: showVM ? 6 : 5 }, el('div', { class: 'dl-detail' }, parts)));
  btn.addEventListener('click', () => {
    const now = detail.hidden;
    detail.hidden = !now;
    btn.setAttribute('aria-expanded', String(now));
    btn.firstChild.textContent = now ? '−' : '+';
    if (now) expanded.add(c.id); else expanded.delete(c.id);
  });
  return [row, detail];
}

// Keeps a call grid in step with the live calls: newest on top.
function liveCalls(g, showVM, filter, footNote) {
  const render = () => {
    const list = [...calls.values()].filter(filter).reverse();
    g.tbody.replaceChildren(...(list.length ? list.flatMap((c) => callRows(c, showVM, false)) : [emptyRow(g, 'No tool calls yet.')]));
    g.foot.replaceChildren(el('span', { text: `${showing(list.length)}${footNote ? ` · ${footNote}` : ''}` }));
  };
  const onCall = (c) => {
    if (!filter(c)) return;
    const old = g.tbody.querySelector(`tr[data-call="${c.id}"]`);
    const [row, detail] = callRows(c, showVM, !old);
    if (old) {
      old.nextElementSibling?.remove();
      old.replaceWith(row, detail);
      return;
    }
    g.tbody.querySelector('.hpsm-grid__empty')?.remove();
    g.tbody.prepend(row, detail);
    while (g.tbody.children.length > MAX_CALLS * 2) g.tbody.lastElementChild.remove();
    const n = g.tbody.querySelectorAll('tr[data-call]').length;
    g.foot.replaceChildren(el('span', { text: `${showing(n)}${footNote ? ` · ${footNote}` : ''}` }));
  };
  return { render, onCall };
}

function activityPage(box) {
  const head = pageHead('Agent activity', 'Every MCP tool call, live, as agents make them; the UI\'s own actions appear as ui:<action>. Expand a call for its arguments and result.');
  const tool = el('input', { class: 'dl-field', type: 'search', placeholder: 'tool name…', id: 'f-tool' });
  const vm = el('select', { class: 'dl-field', id: 'f-vm' });
  const errors = el('input', { type: 'checkbox', id: 'f-err' });
  const fillVMs = () => {
    const cur = vm.value;
    vm.replaceChildren(el('option', { value: '', text: 'All' }), ...(state.overview?.vms ?? []).map((v) => el('option', { value: v.id, text: `${v.name || v.id} (${v.id})` })));
    vm.value = [...vm.options].some((o) => o.value === cur) ? cur : '';
  };
  fillVMs();
  const filters = el('form', { class: 'dl-toolbar', role: 'search', 'aria-label': 'Filter calls' },
    el('label', { for: 'f-tool' }, 'Tool:', tool),
    el('label', { for: 'f-vm' }, 'VM:', vm),
    el('label', { for: 'f-err' }, errors, 'Errors only'));
  filters.addEventListener('submit', (e) => e.preventDefault());

  const s = section('Tool calls', { flush: true });
  const g = callGrid('Tool calls', true);
  s.body.append(g.wrap, g.foot);
  box.append(head.root, filters, s.root);

  const filter = (c) => (!tool.value || c.tool.includes(tool.value.trim()))
    && (!vm.value || c.vm_id === vm.value) && (!errors.checked || c.state === 'error');
  const live = liveCalls(g, true, filter, `the last ${MAX_CALLS} kept in memory`);
  for (const f of [tool, vm, errors]) f.addEventListener('input', live.render);
  live.render();
  return { key: 'activity', onCall: live.onCall, update: fillVMs, rerender: live.render };
}

// ------------------------------------------------------------------ VM page

function vmPage(box, id) {
  const base = `/ui/api/vms/${encodeURIComponent(id)}`;
  const cleanups = [];
  const v0 = vmByID(id);
  const head = pageHead(`VM ${v0?.name || id}`, '');

  // toolbar
  const action = (name, label, img, danger) => el('button', {
    type: 'button', class: `hpsm-toolbar__action${danger ? ' hpsm-toolbar__action--danger' : ''}`, 'data-action': name,
  }, icon(img), label);
  const buttons = Object.fromEntries(Object.entries(ACTIONS).map(([k, a]) => [k, action(k, a.label, a.icon, a.danger)]));
  const { start, stop, kill, pause, resume, reset, destroy } = buttons;
  const shot = el('a', { class: 'hpsm-toolbar__action', href: `${base}/screen`, target: '_blank', rel: 'noopener' }, icon('picture'), 'Screenshot');
  const timeline = el('a', { class: 'hpsm-toolbar__action', href: `${base}/timeline`, target: '_blank', rel: 'noopener',
    title: 'The session as a report: agent tool calls and VM events in order (also ?format=md or json)' }, icon('history'), 'Timeline');
  const pin = el('button', { type: 'button', class: 'hpsm-toolbar__action', 'aria-pressed': 'false',
    title: 'A pinned VM never expires' }, icon('pin'), 'Keep');
  const extend = el('button', { type: 'button', class: 'hpsm-toolbar__action', title: 'Push the expiry 24 hours later' }, icon('history'), '+24 h');
  const lease = async (body, what) => {
    pin.disabled = extend.disabled = true;
    try {
      await api(`${base}/action`, { method: 'POST', body });
      message('info', `${vmLabel(vmByID(id) || { id })}: ${what}.`);
      await refresh();
    } catch (e) {
      message('error', `${what}: ${e.message}`);
    } finally {
      pin.disabled = extend.disabled = false;
    }
  };
  pin.addEventListener('click', () => {
    const on = pin.getAttribute('aria-pressed') !== 'true';
    lease({ action: on ? 'pin' : 'unpin' }, on ? 'pinned, it never expires' : 'unpinned');
  });
  extend.addEventListener('click', () => {
    const v = vmByID(id);
    if (!v?.expires_at) return;
    const left = Math.max(0, (new Date(v.expires_at) - Date.now()) / 60000);
    lease({ action: 'ttl', ttl: `${Math.ceil(left) + 24 * 60}m` }, 'expiry pushed back 24 hours');
  });
  const info = el('span', { class: 'hpsm-toolbar__info' });
  const toolbar = el('div', { class: 'hpsm-toolbar', role: 'group', 'aria-label': 'VM actions' },
    start, stop, kill, el('span', { class: 'hpsm-toolbar__divider' }), pause, resume, reset,
    el('span', { class: 'hpsm-toolbar__divider' }), shot, timeline, el('span', { class: 'hpsm-toolbar__divider' }), pin, extend,
    el('span', { class: 'hpsm-toolbar__divider' }), destroy, info);
  let pending = false;
  const setButtons = (v) => {
    for (const [k, b] of Object.entries(buttons)) b.disabled = pending || !allowed(v, k);
    start.title = v.rr ? 'Record/replay VMs cannot be restarted: create a new one.' : '';
  };
  for (const [k, b] of Object.entries(buttons)) {
    b.addEventListener('click', async () => {
      const v = vmByID(id);
      if (!v) return;
      pending = true;
      setButtons(v);
      try {
        await vmActions([v], k);
      } finally {
        pending = false;
        const nv = vmByID(id);
        if (nv) setButtons(nv);
      }
    });
  }

  // summary line, and the notice shown while the VM is stopped
  const summary = el('div', { class: 'dl-summary' });
  const noticeText = el('span', { class: 'hpsm-msg__text' });
  const notice = el('div', { class: 'hpsm-msg hpsm-msg--warning dl-notice', role: 'status', hidden: true },
    el('span', { class: 'hpsm-msg__icon', 'aria-hidden': 'true', text: '!' }), noticeText);

  // display
  const disp = section('Display', { flush: true });
  const dstate = el('span', { class: 'dl-sandbox-console__state' });
  const viewOnly = el('input', { type: 'checkbox', checked: true, id: 'view-only' });
  const cad = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, icon('keyboard'), 'Ctrl+Alt+Del');
  const dmsg = el('div', { class: 'dl-sandbox-console__message' });
  const screen = el('div', { class: 'dl-sandbox-console__screen' });
  disp.body.append(el('div', { class: 'dl-sandbox-console' },
    el('div', { class: 'dl-sandbox-console__bar' }, dstate,
      el('div', { class: 'dl-sandbox-console__actions' }, el('label', { for: 'view-only' }, viewOnly, 'View only'), cad)),
    dmsg, screen));

  // serial console + events
  const ser = section('Serial console', { flush: true });
  const pre = el('pre', { class: 'dl-serial', tabIndex: 0, 'aria-label': 'Serial console output' });
  const input = el('input', { class: 'dl-field', name: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: 'Type a line; Enter sends it', 'aria-label': 'Serial input' });
  const ctrlc = el('button', { type: 'button', class: 'dl-btn' }, 'Ctrl-C');
  const sendBtn = el('button', { class: 'dl-btn dl-btn--primary' }, 'Send');
  const form = el('form', { class: 'dl-serial-input' }, input, sendBtn, ctrlc);
  ser.body.append(pre, form);

  const evs = section('Events', { flush: true });
  const eg = grid('Events', [{ label: 'Time' }, { label: 'Type' }, { label: 'Source' }, { label: 'Detail' }], { tall: true });
  evs.body.append(eg.wrap, eg.foot);

  const act = section('Agent activity on this VM', { flush: true });
  const ag = callGrid('Tool calls on this VM', false);
  act.body.append(ag.wrap, ag.foot);

  box.append(head.root, toolbar, summary, notice, disp.root, el('div', { class: 'dl-columns' }, ser.root, evs.root), act.root);

  const update = (o) => {
    const v = o ? o.vms.find((x) => x.id === id) : v0;
    if (!v) return;
    head.h.textContent = `VM ${v.name || v.id}`;
    head.s.textContent = [v.id, v.image, v.profile ? `profile ${v.profile}` : null, v.kernel_build ? `kernel ${v.kernel_build}` : null,
      v.fork_of ? `fork of ${v.fork_of}` : null, v.replay_of ? `replay of ${v.replay_of}` : null].filter(Boolean).join(' · ');
    const st = vmState(v);
    setButtons(v);
    setLive(v);
    pin.setAttribute('aria-pressed', String(Boolean(v.pinned)));
    extend.hidden = v.pinned || !v.expires_at;
    info.textContent = o ? `Updated ${fmtTime(o.time)}` : '';
    const s = v.stats;
    const item = (label, value) => el('span', {}, el('span', { class: 'dl-summary__label', text: `${label}: ` }), value);
    summary.replaceChildren(
      item('Status', st === 'stopped' ? status(`stopped (container ${v.container_state})`, 'gray') : status(st)),
      item('vCPU', String(v.cpus)),
      item('RAM', v.ram),
      item('CPU', s ? `${s.cpu_percent.toFixed(0)}%` : '—'),
      item('Memory', s ? `${fmtBytes(s.mem_bytes)} of ${fmtBytes(s.mem_limit)}` : '—'),
      item('Network', v.network === 'none' ? 'none' : v.network || '—'),
      item('Expires', fmtExpiry(v)),
      ...(v.rr || v.fork_of || v.debugging || v.kd ? [item('Flags', vmFlags(v))] : []),
    );
  };
  // serial console
  const MAX = 200_000;
  const openSerial = () => {
    pre.textContent = '';
    let es;
    let closed = false;
    let retry;
    // A booting or shutting-down guest sends hundreds of chunks a second:
    // they are buffered and written once per frame, with the length kept in
    // a counter, so the page lays the console out once per frame instead of
    // once per chunk (which froze it for tens of seconds).
    let pending = [];
    let pendingLen = 0;
    let shownLen = 0;
    let frame = 0;
    const flush = () => {
      frame = 0;
      if (closed || !pending.length) return;
      let text = pending.join('');
      pending = [];
      pendingLen = 0;
      if (text.length > MAX) text = text.slice(-MAX);
      const stick = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 8;
      pre.append(text);
      shownLen += text.length;
      if (shownLen > MAX) {
        pre.textContent = pre.textContent.slice(-Math.floor(MAX * 0.8));
        shownLen = pre.textContent.length;
      }
      if (stick) pre.scrollTop = pre.scrollHeight;
    };
    const queue = (text) => {
      pending.push(text);
      pendingLen += text.length;
      if (pendingLen > 4 * MAX) { // a hidden tab gets no frames: keep the tail only
        pending = [pending.join('').slice(-MAX)];
        pendingLen = MAX;
      }
      if (!frame) frame = requestAnimationFrame(flush);
    };
    const open = () => {
    es = new EventSource(`${base}/serial`);
    // The browser does not retry an EventSource that got an HTTP error (a
    // console not attached yet, a server restart): retry while still live.
    es.addEventListener('error', () => {
      if (closed || es.readyState !== EventSource.CLOSED) return;
      retry = setTimeout(() => { if (!closed) open(); }, 3000);
    });
    es.addEventListener('output', (ev) => {
      const { text } = JSON.parse(ev.data);
      if (text) queue(text);
    });
    es.addEventListener('closed', () => queue('\n[serial connection closed]\n'));
    };
    open();
    return () => { closed = true; clearTimeout(retry); cancelAnimationFrame(frame); es.close(); };
  };

  // Display and serial console run only while the VM's container runs; a
  // stopped VM gets a notice instead, and they come back when it runs again.
  let stopLive = null;
  let shown = null; // 'live' | 'stopped' | 'starting'
  const setLive = (v) => {
    const mode = vmStopped(v) ? 'stopped' : vmStarting(v) ? 'starting' : 'live';
    if (mode !== 'live' && shown !== mode) {
      stopLive?.();
      stopLive = null;
      shown = mode;
      const label = mode === 'stopped' ? 'VM stopped' : 'VM starting';
      noticeText.textContent = mode === 'starting'
        ? 'VM starting: its container runs and qfa is connecting to QEMU. The display and the serial console open as soon as it answers.'
        : v.rr
          ? `VM stopped: its container is ${v.container_state}. A record/replay VM cannot be restarted; Destroy removes it.`
          : `VM stopped: its container is ${v.container_state}. The display and the serial console are off until it runs again: Start boots it from its disk; Destroy removes it.`;
      notice.className = `hpsm-msg ${mode === 'starting' ? 'hpsm-msg--info' : 'hpsm-msg--warning'} dl-notice`;
      notice.hidden = false;
      dstate.textContent = label;
      dstate.className = `dl-sandbox-console__state${mode === 'stopped' ? ' dl-sandbox-console__state--closed' : ''}`;
      dmsg.textContent = '';
      screen.replaceChildren(el('p', { text: label }));
      pre.textContent = mode === 'stopped' ? '[VM stopped: the serial console is off]' : '[VM starting: the serial console opens when QEMU is up]';
      for (const c of [viewOnly, cad, input, sendBtn, ctrlc]) c.disabled = true;
      shot.removeAttribute('href');
      shot.setAttribute('aria-disabled', 'true');
    } else if (mode === 'live' && shown !== 'live') {
      shown = 'live';
      notice.hidden = true;
      for (const c of [viewOnly, cad, input, sendBtn, ctrlc]) c.disabled = false;
      shot.href = `${base}/screen`;
      shot.removeAttribute('aria-disabled');
      const stops = [openDisplay(v, { screen, dstate, dmsg, viewOnly, cad }), openSerial()];
      stopLive = () => stops.forEach((f) => f());
    }
  };
  cleanups.push(() => stopLive?.());
  update(state.overview);
  const send = (text) => api(`${base}/serial`, { method: 'POST', body: { text } }).catch((e) => message('error', `Serial: ${e.message}`));
  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    send(`${input.value}\n`);
    input.value = '';
  });
  ctrlc.addEventListener('click', () => send('\u0003'));

  // events
  let nEvents = 0;
  eg.tbody.append(emptyRow(eg, 'No events yet.'));
  const ees = new EventSource(`${base}/events`);
  ees.addEventListener('events', (ev) => {
    const list = JSON.parse(ev.data) ?? [];
    if (list.length) eg.tbody.querySelector('.hpsm-grid__empty')?.remove();
    for (const e of list) {
      const crash = e.class === 'crash';
      eg.tbody.prepend(el('tr', { class: crash ? 'is-crash' : null },
        cell('Time', el('time', { dateTime: e.time, text: fmtTime(e.time) })),
        cell('Type', crash ? status(e.type, 'red') : e.type),
        cell('Source', e.source),
        cell('Detail', e.detail || '', 'wrap')));
      nEvents++;
    }
    while (eg.tbody.children.length > 300) eg.tbody.lastElementChild.remove();
    eg.foot.replaceChildren(el('span', { text: showing(Math.min(nEvents, 300), nEvents) }));
  });
  cleanups.push(() => ees.close());

  // this VM's tool calls
  const live = liveCalls(ag, false, (c) => c.vm_id === id);
  live.render();

  return { key: `vm:${id}`, update, onCall: live.onCall, rerender: live.render, cleanup: () => cleanups.forEach((f) => f()) };
}

// The display: noVNC over the VM's VNC WebSocket when it has one; otherwise
// a screenshot refreshed every few seconds.
function openDisplay(v, { screen, dstate, dmsg, viewOnly, cad }) {
  let stopped = false;
  const listeners = new AbortController();
  const setState = (text, cls) => {
    dstate.textContent = text;
    dstate.className = `dl-sandbox-console__state${cls ? ` dl-sandbox-console__state--${cls}` : ''}`;
  };

  if (v.rr) {
    setState('No display');
    screen.replaceChildren(el('p', { text: 'Record/replay VMs have no display (serial only).' }));
    viewOnly.disabled = cad.disabled = true;
    return () => {};
  }

  if (!v.display) {
    setState('Screenshots');
    viewOnly.disabled = cad.disabled = true;
    dmsg.textContent = 'Screenshots every 3 s: this VM was created before the live display existed (new VMs get noVNC).';
    const img = el('img', { alt: `Screen of ${v.name || v.id}` });
    screen.replaceChildren(img);
    let url;
    const tick = async () => {
      if (stopped) return;
      try {
        const r = await fetch(`/ui/api/vms/${encodeURIComponent(v.id)}/screen`, { cache: 'no-store' });
        if (r.ok) {
          const next = URL.createObjectURL(await r.blob());
          img.src = next;
          if (url) URL.revokeObjectURL(url);
          url = next;
        }
      } catch { /* retried */ }
      if (!stopped) setTimeout(tick, document.hidden ? 10000 : 3000);
    };
    tick();
    return () => { stopped = true; if (url) URL.revokeObjectURL(url); };
  }

  let rfb;
  const target = el('div');
  screen.replaceChildren(target);
  const connect = async () => {
    setState('Connecting');
    try {
      const { default: RFB } = await import('/ui/novnc/core/rfb.js');
      if (stopped) return;
      const proto = location.protocol === 'https:' ? 'wss' : 'ws';
      rfb = new RFB(target, `${proto}://${location.host}/ui/vnc/${encodeURIComponent(v.id)}`, { shared: true, wsProtocols: ['binary'] });
      rfb.scaleViewport = true;
      rfb.viewOnly = viewOnly.checked;
      rfb.background = '#000';
      rfb.addEventListener('connect', () => {
        setState('Connected', 'connected');
        dmsg.textContent = viewOnly.checked ? 'Live display (noVNC). Untick "View only" to type and click.' : '';
      });
      rfb.addEventListener('disconnect', (e) => {
        rfb = null; // already disconnected: cleanup must not disconnect it again
        if (stopped) return;
        setState(e.detail.clean ? 'Disconnected' : 'Connection lost', e.detail.clean ? 'closed' : 'error');
        dmsg.textContent = 'Reconnecting in 3 s…';
        setTimeout(() => { if (!stopped) connect(); }, 3000);
      });
    } catch (e) {
      setState('Error', 'error');
      dmsg.textContent = `noVNC unavailable: ${e.message}`;
    }
  };
  viewOnly.addEventListener('change', () => {
    if (rfb) rfb.viewOnly = viewOnly.checked;
    dmsg.textContent = viewOnly.checked ? 'Live display (noVNC). Untick "View only" to type and click.' : '';
  }, { signal: listeners.signal });
  cad.addEventListener('click', () => rfb?.sendCtrlAltDel(), { signal: listeners.signal });
  connect();
  return () => { stopped = true; listeners.abort(); rfb?.disconnect(); };
}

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

// ------------------------------------------------------------------ live calls

function openActivity() {
  const es = new EventSource('/ui/api/activity');
  es.addEventListener('backlog', (ev) => {
    calls.clear();
    for (const c of JSON.parse(ev.data) ?? []) calls.set(c.id, c);
    state.page?.rerender?.();
  });
  es.addEventListener('call', (ev) => {
    const c = JSON.parse(ev.data);
    calls.delete(c.id);
    calls.set(c.id, c);
    while (calls.size > MAX_CALLS) calls.delete(calls.keys().next().value);
    state.page?.onCall?.(c);
  });
}

// ------------------------------------------------------------------ start

$('#goto').addEventListener('submit', (e) => {
  e.preventDefault();
  const q = $('#goto-input').value.trim().toLowerCase();
  if (!q) return;
  const vms = state.overview?.vms ?? [];
  const v = vms.find((x) => x.id === q || (x.name || '').toLowerCase() === q)
    ?? vms.find((x) => x.id.startsWith(q) || (x.name || '').toLowerCase().includes(q));
  if (!v) { message('warning', `No VM matches "${q}".`); return; }
  $('#goto-input').value = '';
  location.hash = hashFor(`vm:${v.id}`);
});
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    $('#goto-input').focus();
  }
});
$('#menu-toggle').addEventListener('click', () => {
  const open = !$('#sidebar').classList.contains('is-open');
  $('#sidebar').classList.toggle('is-open', open);
  $('#backdrop').classList.toggle('is-open', open);
  $('#menu-toggle').setAttribute('aria-expanded', String(open));
  if (open) $('#tree a, #tree button')?.focus();
});
$('#backdrop').addEventListener('click', () => $('#menu-toggle').click());
window.addEventListener('hashchange', route);

// Theme: follows the system unless the user pinned the other scheme. Two
// states: the toggle flips what is rendered; flipping back to the system's
// scheme removes the override instead of pinning it.
const SCHEME_KEY = 'qfa.color-scheme';
const schemeMeta = $('meta[name="color-scheme"]');
const systemDark = matchMedia('(prefers-color-scheme: dark)');
const storedScheme = () => { try { return localStorage.getItem(SCHEME_KEY); } catch { return null; } };
const applyScheme = (stored) => { schemeMeta.content = stored ?? 'light dark'; };
$('#theme-toggle').addEventListener('click', () => {
  const system = systemDark.matches ? 'dark' : 'light';
  const rendered = ['light', 'dark'].includes(schemeMeta.content) ? schemeMeta.content : system;
  const target = rendered === 'dark' ? 'light' : 'dark';
  const stored = target === system ? null : target;
  try {
    if (stored) localStorage.setItem(SCHEME_KEY, stored);
    else localStorage.removeItem(SCHEME_KEY);
  } catch { /* still applied for this page */ }
  applyScheme(stored);
});
window.addEventListener('storage', (e) => { if (e.key === SCHEME_KEY) applyScheme(e.newValue); });

openActivity();
refresh();
setInterval(() => { if (!document.hidden) refresh(); }, 3000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
