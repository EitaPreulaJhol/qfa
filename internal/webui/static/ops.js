// Operations, as in Proxmox's web UI: the task log (Tasks page), backups (a
// VM's Backup tab, Storage → Backups) and usage graphs (a VM's Graphs tab,
// the host's on the Tasks page). Everything goes through the MCP tools.

import { el, icon, fmtBytes, fmtDateTime, fmtDur, status, message, pageHead, grid, cell, emptyRow, showing, confirmDialog, promptDialog } from './kit.js';
import { tabs, callTool } from './tools.js';
import { row, text, num, select } from './manage.js';

const btn = (img, txt, props = {}) => el('button', { type: 'button', class: 'dl-btn dl-btn--small', ...props }, img ? icon(img) : null, txt);
const SVG = 'http://www.w3.org/2000/svg';
const svg = (tag, attrs = {}) => {
  const e = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) e.setAttribute(k, v);
  return e;
};

// ------------------------------------------------------------------ tasks

const TASK_TONES = { queued: 'blue', running: 'blue', cancelling: 'orange', done: 'green', failed: 'red', cancelled: 'gray' };
const taskState = (t) => {
  const st = status(t.state, TASK_TONES[t.state] ?? 'gray');
  if (t.ended || t.state === 'queued') return st;
  const pct = Math.round((t.progress ?? 0) * 100);
  return el('span', { class: 'dl-task-progress' }, st,
    el('progress', { max: 100, value: pct, 'aria-label': `${t.title}: ${pct}%` }), el('span', { class: 'muted', text: `${pct}%` }));
};
const taskDur = (t) => fmtDur((t.ended ? new Date(t.ended) : new Date()) - new Date(t.started));

// taskLog shows a task's whole log in a dialog, following it while it runs.
export async function taskLog(id) {
  const pre = el('pre', { class: 'dl-tasklog', tabIndex: 0 });
  const head = el('p', { class: 'dl-note' });
  const close = el('button', { type: 'button', class: 'dl-btn', text: 'Close' });
  const dlg = el('dialog', { class: 'hpsm-modal__box hpsm-modal__box--wide', 'aria-label': 'Task log' },
    el('h1', { class: 'hpsm-modal__head', text: 'Task log' }),
    el('div', { class: 'hpsm-modal__body hpsm-modal__body--stack' }, head, pre),
    el('div', { class: 'hpsm-modal__actions' }, close));
  let timer = null;
  const load = async () => {
    let t;
    try { t = await callTool('task_info', { task_id: id }); } catch (e) { pre.textContent = e.message; return; }
    head.replaceChildren(...[el('strong', { text: t.title }), ' · ', taskState(t), ` · started ${fmtDateTime(t.started)} · ${taskDur(t)}`,
      t.error ? el('span', { class: 'dl-error-text', text: ` · ${t.error}` }) : null].filter((x) => x != null));
    const atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 4;
    pre.textContent = (t.log ?? []).join('\n');
    if (atEnd) pre.scrollTop = pre.scrollHeight;
    if (!t.ended) timer = setTimeout(load, 1500);
  };
  close.addEventListener('click', () => dlg.close());
  dlg.addEventListener('close', () => { clearTimeout(timer); dlg.remove(); });
  document.body.append(dlg);
  dlg.showModal();
  await load();
}

function taskRows(g, list, { showVM = true, after } = {}) {
  g.tbody.replaceChildren(...(list.length ? list.map((t) => {
    const log = btn('history', 'Log');
    log.addEventListener('click', () => taskLog(t.id));
    const stop = t.ended ? null : btn('stop', 'Stop', { class: 'dl-btn dl-btn--small dl-btn--danger' });
    stop?.addEventListener('click', async () => {
      if (!(await confirmDialog('Stop task', `Stop "${t.title}"? What it made so far is removed.`, 'Stop task'))) return;
      try { await callTool('task_cancel', { task_id: t.id }); message('info', `Stopping "${t.title}"…`); } catch (e) { message('error', e.message); }
      after?.();
    });
    const last = t.error || t.log?.[t.log.length - 1] || '';
    return el('tr', {},
      cell('Started', fmtDateTime(t.started)),
      cell('Duration', taskDur(t), 'num'),
      showVM ? cell('VM', t.vm ? el('a', { href: `#vm=${encodeURIComponent(t.vm)}`, text: t.vm }) : '—', 'mono') : null,
      cell('Task', t.title),
      cell('State', taskState(t)),
      cell('Last', last.replace(/^\d\d:\d\d:\d\d /, ''), `wrap muted${t.error ? ' dl-error-text' : ''}`),
      cell('Actions', el('span', { class: 'dl-actions' }, log, stop)));
  }) : [emptyRow(g, 'No tasks.')]));
  g.foot.replaceChildren(el('span', { text: showing(list.length) }));
}

const taskColumns = (showVM = true) => [{ label: 'Started' }, { label: 'Duration', cls: 'num' }, showVM ? { label: 'VM' } : null,
  { label: 'Task' }, { label: 'State' }, { label: 'Last log line' }, { label: 'Actions' }].filter(Boolean);

// tasksPage: the task log and the host's graphs.
export function tasksPage(box0) {
  const head = pageHead('Tasks', 'qfa\'s long operations — backups, restores, image copies, clones — with their logs; and the host\'s usage over time.');
  const g = grid('Tasks', taskColumns(), { tall: true });
  const only = el('input', { type: 'checkbox', id: 'tasks-running' });
  const refreshBtn = btn('refresh', 'Refresh');
  let sig = '';
  const load = async () => {
    let list;
    try { list = (await callTool('task_list', { running: only.checked, limit: 200 })).tasks ?? []; } catch (e) {
      g.tbody.replaceChildren(emptyRow(g, `Cannot list tasks: ${e.message}`));
      return;
    }
    taskRows(g, list, { after: load });
  };
  refreshBtn.addEventListener('click', load);
  only.addEventListener('change', load);
  const host = metricsPanel('host');
  const tb = tabs('tasks', [
    { id: 'tasks', label: 'Tasks', content: [el('div', { class: 'dl-panelbar' }, refreshBtn, el('label', { for: 'tasks-running', class: 'dl-check' }, only, 'Unfinished only')), g.wrap, g.foot], onShow: load },
    { id: 'host', label: 'Host graphs', pad: true, content: host.root, onShow: host.show },
  ]);
  box0.append(head.root, tb.root);
  return {
    key: 'tasks',
    // The overview (every 3 s) carries the latest tasks: reload on a change.
    update: (o) => {
      const s = JSON.stringify((o?.tasks ?? []).map((t) => [t.id, t.state, Math.round((t.progress ?? 0) * 50)]));
      if (s !== sig) { sig = s; load(); }
      host.tick();
    },
    cleanup: host.hide,
  };
}

// vmTasks: a VM's tasks, for its Backup tab.
function vmTasks(id) {
  const g = grid('Tasks', taskColumns(false));
  const load = async () => {
    try { taskRows(g, (await callTool('task_list', { vm_id: id, limit: 20 })).tasks ?? [], { showVM: false, after: load }); } catch (e) {
      g.tbody.replaceChildren(emptyRow(g, e.message));
    }
  };
  return { g, load };
}

// ------------------------------------------------------------------ backups

function backupRows(g, list, { showVM, after, go }) {
  const run = async (what, fn) => {
    try { await fn(); message('info', what); } catch (e) { message('error', `${what.replace(/\.$/, '')}: ${e.message}`); }
    after();
  };
  g.tbody.replaceChildren(...(list.length ? list.map((b) => {
    const vmName = b.vm_name || b.vm;
    const rest = btn('play', 'Restore…');
    rest.addEventListener('click', async () => {
      const name = await promptDialog('Restore backup', `Restore the backup of ${vmName} from ${fmtDateTime(b.created)} into a new VM named:`,
        { value: `${vmName}-restored`, ok: 'Restore', pattern: '[A-Za-z0-9][A-Za-z0-9._ \\-]{0,63}', hint: b.vm_exists ? `${vmName} stays as it is; the new VM gets its own MACs and serial numbers.` : `${vmName} is gone: the new VM gets its identity back (MACs, serial numbers).` });
      if (!name) return;
      run(`Restoring the backup of ${vmName}: see Tasks.`, async () => {
        const t = await callTool('backup_restore', { backup_id: b.id, name, same_identity: !b.vm_exists, pinned: true });
        taskLog(t.id);
      });
    });
    const del = btn('trash', 'Delete', { class: 'dl-btn dl-btn--small dl-btn--danger' });
    del.addEventListener('click', async () => {
      if (!(await confirmDialog('Delete backup', `Delete the backup of ${vmName} from ${fmtDateTime(b.created)} (${fmtBytes(b.bytes)})? This cannot be undone.`, 'Delete'))) return;
      run('Backup deleted.', () => callTool('backup_delete', { backup_id: b.id }));
    });
    return el('tr', {},
      cell('Time', fmtDateTime(b.created)),
      showVM ? cell('VM', b.vm_exists ? el('a', { href: `#vm=${encodeURIComponent(b.vm)}`, text: vmName }) : el('span', { class: 'muted', text: `${vmName} (destroyed)` })) : null,
      cell('Image', b.meta?.image || '—', 'mono'),
      cell('Mode', b.mode),
      cell('Size', fmtBytes(b.bytes), 'num'),
      cell('Disks', (b.disks ?? []).join(', '), 'mono muted'),
      cell('Note', [b.scheduled ? 'scheduled' : null, b.note && b.note !== 'scheduled' ? b.note : null].filter(Boolean).join(' · '), 'wrap muted'),
      cell('Actions', el('span', { class: 'dl-actions' }, rest, del)));
  }) : [emptyRow(g, showVM ? 'No backups.' : 'No backups of this VM yet.')]));
  g.foot.replaceChildren(el('span', { text: `${showing(list.length)}${list.length ? ` · ${fmtBytes(list.reduce((a, b) => a + b.bytes, 0))}` : ''}` }));
}

const backupColumns = (showVM) => [{ label: 'Time' }, showVM ? { label: 'VM' } : null, { label: 'Image' }, { label: 'Mode' }, { label: 'Size', cls: 'num' },
  { label: 'Disks' }, { label: 'Note' }, { label: 'Actions' }].filter(Boolean);

// backupsTab: Storage → Backups, of every VM (destroyed ones too).
export function backupsTab(go) {
  const g = grid('Backups', backupColumns(true));
  const r = btn('refresh', 'Refresh');
  const load = async () => {
    try { backupRows(g, (await callTool('backup_list', {})).backups ?? [], { showVM: true, after: load, go }); } catch (e) {
      g.tbody.replaceChildren(emptyRow(g, `Cannot list backups: ${e.message}`));
    }
  };
  r.addEventListener('click', load);
  return { content: [el('div', { class: 'dl-panelbar' }, r, el('span', { class: 'dl-note', text: 'In QFA_ROOT/backups. A VM\'s Backup tab makes and schedules them; a restore makes a new VM.' })), g.wrap, g.foot], load };
}

// vmBackupPanel: a VM's Backup tab: back up now, the schedule, its backups
// and tasks.
export function vmBackupPanel(id, vmByID, refresh) {
  const mode = select([['live', 'Live: the VM keeps running'], ['suspend', 'Suspend: paused while its disk files are copied'], ['stop', 'Stop: shut down, backed up, started again']]);
  const note = text({ placeholder: 'optional', maxLength: 1024 });
  const go = el('button', { type: 'submit', class: 'dl-btn dl-btn--primary' }, icon('disk'), 'Back up now');
  const now = el('form', { class: 'dl-form dl-form--compact' },
    row('Mode', mode, 'For a running VM. Live and suspend are crash-consistent (like a power cut); live copies the disks as they were at the start while the guest keeps working. Stop is clean but the guest shuts down.'),
    row('Note', note), el('div', { class: 'dl-form__actions' }, go));
  now.addEventListener('submit', async (e) => {
    e.preventDefault();
    go.disabled = true;
    try {
      const t = await callTool('backup_create', { vm_id: id, mode: mode.value, note: note.value });
      message('info', 'Backup started: see the task below.');
      note.value = '';
      taskLog(t.id);
    } catch (err) { message('error', `Backup: ${err.message}`); }
    go.disabled = false;
    loadAll();
  });

  const EVERY = [['', 'No schedule'], ['6h', 'Every 6 hours'], ['12h', 'Every 12 hours'], ['24h', 'Daily'], ['7d', 'Weekly']];
  const every = select(EVERY);
  const keep = num({ min: 1, max: 100, value: 7 });
  const smode = select([['live', 'Live'], ['suspend', 'Suspend'], ['stop', 'Stop']]);
  const last = el('span', { class: 'dl-form__hint' });
  const save = el('button', { type: 'submit', class: 'dl-btn' }, icon('history'), 'Save schedule');
  const sched = el('form', { class: 'dl-form dl-form--compact' }, row('Schedule', every), row('Keep', keep, 'Scheduled backups kept; older ones are deleted. Backups made by hand stay.'),
    row('Mode', smode), el('div', { class: 'dl-form__actions' }, save, last));
  sched.addEventListener('submit', async (e) => {
    e.preventDefault();
    save.disabled = true;
    try {
      await callTool('backup_schedule', every.value ? { vm_id: id, every: every.value, keep: Number(keep.value), mode: smode.value } : { vm_id: id, remove: true });
      message('info', every.value ? 'Backup schedule saved.' : 'Backup schedule removed.');
      await refresh();
    } catch (err) { message('error', `Schedule: ${err.message}`); }
    save.disabled = false;
  });

  const g = grid('Backups', backupColumns(false));
  const tasks = vmTasks(id);
  const loadBackups = async () => {
    try { backupRows(g, (await callTool('backup_list', { vm_id: id })).backups ?? [], { showVM: false, after: loadAll }); } catch (e) {
      g.tbody.replaceChildren(emptyRow(g, e.message));
    }
  };
  const loadAll = () => Promise.all([loadBackups(), tasks.load()]);
  const root = el('div', {},
    el('h2', { class: 'dl-subhead', text: 'Back up now' }), now,
    el('h2', { class: 'dl-subhead', text: 'Schedule' }), sched,
    el('h2', { class: 'dl-subhead', text: 'Backups' }), g.wrap, g.foot,
    el('h2', { class: 'dl-subhead', text: 'Tasks' }), tasks.g.wrap, tasks.g.foot);
  const load = () => {
    const v = vmByID(id);
    const s = v?.backup_schedule;
    // A schedule set by an agent may not be one of the menu's.
    if (s && !EVERY.some(([k]) => k === s.every)) every.append(el('option', { value: s.every, text: `Every ${s.every}` }));
    every.value = s?.every ?? '';
    if (s) { keep.value = s.keep; smode.value = s.mode || 'live'; }
    last.textContent = s?.last ? `Last scheduled backup: ${fmtDateTime(s.last)}` : '';
    loadAll();
  };
  return { root, load };
}

// ------------------------------------------------------------------ graphs

const RANGES = { hour: 3600, day: 86400, week: 7 * 86400 };
const fmtPct = (v) => `${v.toFixed(v < 10 ? 1 : 0)}%`;
const fmtRate = (v) => `${fmtBytes(v)}/s`;

// niceMax rounds a maximum up to 1, 2 or 5 × 10^n (bytes: powers of 1024
// times 1, 2, 4, 8…).
function niceMax(v, bytes) {
  if (!(v > 0)) return 1;
  if (bytes) {
    let n = 1;
    while (n < v) n *= 2;
    return n;
  }
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 5, 10].map((k) => k * p).find((x) => x >= v);
}

// lineChart: a time series chart (one or two series, one y axis), with a
// crosshair and tooltip, a legend for two series and a data table.
function lineChart({ title, series, fmt, bytes, floorMax = 0 }) {
  const W = 640, H = 170, L = 64, R = 12, T = 10, B = 24;
  const plot = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'dl-chart__svg', role: 'img', 'aria-label': title });
  const gridG = svg('g', { class: 'dl-chart__grid' });
  const lines = series.map((s, i) => svg('path', { class: `dl-chart__line dl-chart__s${i + 1}` }));
  const cross = svg('line', { class: 'dl-chart__cross', y1: T, y2: H - B, visibility: 'hidden' });
  const dots = series.map((s, i) => svg('circle', { r: 4, class: `dl-chart__dot dl-chart__s${i + 1}`, visibility: 'hidden' }));
  const hit = svg('rect', { x: L, y: T, width: W - L - R, height: H - T - B, class: 'dl-chart__hit' });
  plot.append(gridG, ...lines, cross, ...dots, hit);
  const tip = el('div', { class: 'dl-chart__tip', hidden: true, role: 'status' });
  const legend = series.length > 1 ? el('div', { class: 'dl-chart__legend' }) : null;
  const latest = el('span', { class: 'dl-chart__latest' });
  const table = el('table', { class: 'hpsm-grid dl-chart__table' });
  const data = el('details', { class: 'dl-chart__data' }, el('summary', { text: 'Data' }), table);
  const root = el('figure', { class: 'dl-chart' },
    el('figcaption', { class: 'dl-chart__head' }, el('span', { class: 'dl-chart__title', text: title }), latest),
    legend, el('div', { class: 'dl-chart__plot' }, plot, tip), data);
  let pts = [], x0 = 0, x1 = 1, ymax = 1, step = 10;
  const X = (t) => L + ((t - x0) / (x1 - x0)) * (W - L - R);
  const Y = (v) => H - B - (v / ymax) * (H - T - B);
  const fmtT = (t, span) => new Date(t * 1000).toLocaleString([], span > 86400 ? { weekday: 'short', hour: '2-digit', minute: '2-digit', hour12: false } : { hour: '2-digit', minute: '2-digit', hour12: false });

  const renderTable = () => {
    if (!data.open) return;
    table.replaceChildren(el('thead', {}, el('tr', {}, el('th', { text: 'Time' }), ...series.map((s) => el('th', { class: 'num', text: s.label })))),
      el('tbody', {}, ...pts.slice().reverse().map((p) => el('tr', {}, el('td', { text: fmtT(p.t, x1 - x0) }), ...series.map((s) => el('td', { class: 'num', text: fmt(p[s.key] ?? 0) }))))));
  };
  data.addEventListener('toggle', renderTable);

  const update = (points, stepS, span) => {
    pts = points;
    step = stepS;
    x1 = Date.now() / 1000;
    x0 = x1 - span;
    ymax = niceMax(Math.max(floorMax, ...pts.flatMap((p) => series.map((s) => p[s.key] ?? 0))), bytes);
    // grid: 0, ½, max; time ticks
    gridG.replaceChildren();
    for (const f of [0, 0.5, 1]) {
      const y = Y(ymax * f);
      gridG.append(svg('line', { x1: L, x2: W - R, y1: y, y2: y, class: f ? 'dl-chart__gridline' : 'dl-chart__axis' }));
      const t = svg('text', { x: L - 6, y: y + 4, 'text-anchor': 'end', class: 'dl-chart__label' });
      t.textContent = fmt(ymax * f);
      gridG.append(t);
    }
    for (let i = 0; i <= 4; i++) {
      const tt = x0 + (span * i) / 4;
      const t = svg('text', { x: X(tt), y: H - 6, 'text-anchor': i === 0 ? 'start' : i === 4 ? 'end' : 'middle', class: 'dl-chart__label' });
      t.textContent = i === 4 ? 'now' : fmtT(tt, span);
      gridG.append(t);
    }
    // lines, broken where samples are missing (the VM was off)
    series.forEach((s, i) => {
      let d = '', prev = null;
      for (const p of pts) {
        if (p.t < x0 - step) continue;
        d += `${prev == null || p.t - prev > step * 2.5 ? 'M' : 'L'}${X(p.t).toFixed(1)},${Y(p[s.key] ?? 0).toFixed(1)}`;
        prev = p.t;
      }
      lines[i].setAttribute('d', d);
    });
    const lp = pts[pts.length - 1];
    const cur = (s) => (lp ? fmt(lp[s.key] ?? 0) : '—');
    latest.textContent = series.length === 1 ? `now ${cur(series[0])}` : '';
    legend?.replaceChildren(...series.map((s, i) => el('span', { class: 'dl-chart__key' },
      el('span', { class: `dl-chart__swatch dl-chart__s${i + 1}`, 'aria-hidden': 'true' }), `${s.label}: ${cur(s)}`)));
    renderTable();
  };

  const hover = (e) => {
    if (!pts.length) return;
    const r = plot.getBoundingClientRect();
    const sx = ((e.clientX - r.left) / r.width) * W;
    const t = x0 + ((sx - L) / (W - L - R)) * (x1 - x0);
    let best = pts[0];
    for (const p of pts) if (Math.abs(p.t - t) < Math.abs(best.t - t)) best = p;
    if (Math.abs(best.t - t) > step * 3) { leave(); return; }
    const x = X(best.t);
    cross.setAttribute('x1', x); cross.setAttribute('x2', x); cross.setAttribute('visibility', 'visible');
    series.forEach((s, i) => { dots[i].setAttribute('cx', x); dots[i].setAttribute('cy', Y(best[s.key] ?? 0)); dots[i].setAttribute('visibility', 'visible'); });
    tip.replaceChildren(el('div', { class: 'dl-chart__tiptime', text: new Date(best.t * 1000).toLocaleString([], { hour12: false }) }),
      ...series.map((s, i) => el('div', {}, el('span', { class: `dl-chart__swatch dl-chart__s${i + 1}`, 'aria-hidden': 'true' }), `${s.label}: ${fmt(best[s.key] ?? 0)}`)));
    tip.hidden = false;
    const px = (x / W) * r.width;
    tip.style.insetInlineStart = `${Math.min(px + 12, r.width - tip.offsetWidth - 4)}px`;
  };
  const leave = () => { cross.setAttribute('visibility', 'hidden'); for (const d of dots) d.setAttribute('visibility', 'hidden'); tip.hidden = true; };
  hit.addEventListener('pointermove', hover);
  hit.addEventListener('pointerleave', leave);
  return { root, update };
}

// metricsPanel: the graphs of a VM (or "host") with a range selector,
// reloaded every 10 s while shown.
// network(): the VM's network mode; with none, the Network graph would only
// show the VM container's own few packets, so it says so instead.
export function metricsPanel(id, network = () => '') {
  const isHost = id === 'host';
  let netChart = null;
  const noNet = el('div', { class: 'dl-chart dl-chart--empty', hidden: true },
    el('strong', { text: 'Network' }), el('p', { class: 'dl-note', text: 'No network (mode none): the guest has no network card. The VM\'s Network tab changes the mode.' }));
  const range = select([['hour', 'Last hour'], ['day', 'Last day'], ['week', 'Last week']], { 'aria-label': 'Range' });
  const note = el('span', { class: 'dl-note', text: isHost ? 'CPU: % of all the host\'s CPUs.' : 'CPU: % of one CPU (200% = two busy). Network and disk: what the guest sends, receives, reads and writes. Sampled every 10 s while qfa runs.' });
  const charts = isHost ? [
    lineChart({ title: 'CPU', series: [{ key: 'cpu', label: 'CPU' }], fmt: fmtPct, floorMax: 100 }),
    lineChart({ title: 'Memory in use', series: [{ key: 'mem', label: 'Memory' }], fmt: fmtBytes, bytes: true }),
    lineChart({ title: 'Load (1 min)', series: [{ key: 'load', label: 'Load' }], fmt: (v) => v.toFixed(2), floorMax: 1 }),
  ] : [
    lineChart({ title: 'CPU', series: [{ key: 'cpu', label: 'CPU' }], fmt: fmtPct, floorMax: 100 }),
    lineChart({ title: 'Memory in use', series: [{ key: 'mem', label: 'Memory' }], fmt: fmtBytes, bytes: true }),
    netChart = lineChart({ title: 'Network', series: [{ key: 'net_rx', label: 'In' }, { key: 'net_tx', label: 'Out' }], fmt: fmtRate, bytes: true }),
    lineChart({ title: 'Disk', series: [{ key: 'disk_rd', label: 'Read' }, { key: 'disk_wr', label: 'Write' }], fmt: fmtRate, bytes: true }),
  ];
  const root = el('div', { class: 'dl-stack' },
    el('div', { class: 'dl-toolbar' }, range, note),
    el('div', { class: 'dl-charts' }, ...charts.map((c) => c.root), noNet));
  let shown = false, last = 0, busy = false;
  const load = async () => {
    if (busy) return;
    busy = true;
    try {
      const none = network() === 'none';
      if (netChart) { netChart.root.hidden = none; noNet.hidden = !none; }
      const r = await callTool('vm_metrics', { vm_id: id, range: range.value });
      for (const c of charts) c.update(r.points ?? [], r.step_seconds, RANGES[range.value]);
      last = Date.now();
    } catch (e) { message('error', `Graphs: ${e.message}`); }
    busy = false;
  };
  range.addEventListener('change', load);
  return {
    root,
    show: () => { shown = true; load(); },
    hide: () => { shown = false; },
    // tick: called every few seconds by the page; reloads every 10 s.
    tick: () => { if (shown && !document.hidden && root.isConnected && root.offsetParent && Date.now() - last > 10000) load(); },
  };
}
