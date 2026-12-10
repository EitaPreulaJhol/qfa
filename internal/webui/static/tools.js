// Tabs, and the MCP tools in the UI: forms built from each tool's input
// schema, the Tools page, and a VM's Debug, Snapshots and Tools tabs. Calls
// go through /ui/api/tools/<name>, i.e. the same handlers agents use; they
// show in the activity feed under session web-ui.

import { $, el, icon, api, fmtDur, fmtDateTime, fmtBytes, pretty, status, message, pageHead, grid, cell, emptyRow, showing, confirmDialog } from './kit.js';

// ------------------------------------------------------------------ tabs

// tabs builds a WAI-ARIA tab list over panels. An item gives its content
// now (content) or when first shown (render); onShow runs on every showing.
// The choice is remembered per store key for the session.
let tabSeq = 0;
export function tabs(store, items, { vertical } = {}) {
  items = items.filter(Boolean);
  const seq = ++tabSeq;
  const list = el('div', { class: 'dl-tabs__list', role: 'tablist', 'aria-orientation': vertical ? 'vertical' : null });
  const root = el('div', { class: `dl-tabs${vertical ? ' dl-tabs--vertical' : ''}` }, list);
  const panels = el('div', { class: 'dl-tabs__panels' });
  root.append(panels);
  const byID = new Map();
  let current = null;
  const select = (id, focus) => {
    const t = byID.get(id) ?? [...byID.values()].find((x) => !x.tab.hidden);
    if (!t) return;
    for (const x of byID.values()) {
      const on = x === t;
      x.tab.setAttribute('aria-selected', String(on));
      x.tab.tabIndex = on ? 0 : -1;
      x.panel.hidden = !on;
    }
    if (!t.ready) {
      t.ready = true;
      t.it.render?.(t.panel);
    }
    current = t.it.id;
    t.it.onShow?.();
    if (store) sessionStorage.setItem(`qfa.tab.${store}`, current);
    if (focus) t.tab.focus();
  };
  for (const it of items) {
    const tid = `tab-${seq}-${it.id}`;
    const pid = `tabpanel-${seq}-${it.id}`;
    const label = el('span', { text: it.label });
    const tab = el('button', { type: 'button', role: 'tab', id: tid, class: 'dl-tabs__tab', 'aria-controls': pid, 'aria-selected': 'false', tabIndex: -1 },
      it.icon ? icon(it.icon) : null, label);
    const panel = el('div', { role: 'tabpanel', id: pid, class: `dl-tabs__panel${it.pad ? ' dl-tabs__panel--pad' : ''}`, 'aria-labelledby': tid, hidden: true, tabIndex: 0 });
    if (it.content) panel.append(...[it.content].flat());
    list.append(tab);
    panels.append(panel);
    byID.set(it.id, { it, tab, panel, label, ready: Boolean(it.content) && !it.render });
    tab.addEventListener('click', () => select(it.id, false));
  }
  // Arrow keys move along the tabs and show them (automatic activation).
  list.addEventListener('keydown', (e) => {
    const [prev, next] = vertical ? ['ArrowUp', 'ArrowDown'] : ['ArrowLeft', 'ArrowRight'];
    const ids = [...byID.keys()].filter((id) => !byID.get(id).tab.hidden);
    let i = ids.indexOf(current);
    if (e.key === prev) i = (i - 1 + ids.length) % ids.length;
    else if (e.key === next) i = (i + 1) % ids.length;
    else if (e.key === 'Home') i = 0;
    else if (e.key === 'End') i = ids.length - 1;
    else return;
    e.preventDefault();
    select(ids[i], true);
  });
  const saved = store ? sessionStorage.getItem(`qfa.tab.${store}`) : null;
  select(byID.has(saved) ? saved : items[0]?.id);
  return {
    root,
    select,
    get current() { return current; },
    panel: (id) => byID.get(id)?.panel,
    setLabel: (id, text) => { const t = byID.get(id); if (t) t.label.textContent = text; },
    setHidden: (id, hidden) => {
      const t = byID.get(id);
      if (!t) return;
      t.tab.hidden = hidden;
      if (hidden && current === id) select(null);
    },
  };
}

// ------------------------------------------------------------------ the tool catalog

// Groups of tools, first match wins (so vm_replay is tracing, not lifecycle).
const GROUPS = [
  ['kd', 'Windows kd', /^(kd_|crash_report$)/],
  ['win', 'Windows', /^(win_|build_windows_driver$)/],
  ['gdb', 'gdb and memory', /^(dbg_|mem_|linux_dump$)/],
  ['snap', 'Snapshots', /^snapshot_/],
  ['trace', 'Tracing and replay', /^(trace_|cov_|vm_replay$|repro_|session_timeline$|fault_inject$|net_capture$)/],
  ['dev', 'Devices and QMP', /^(device_|qmp_)/],
  ['guest', 'Guest', /^(guest_|serial_|screen_capture$|events_wait$)/],
  ['backup', 'Backups and tasks', /^(backup_|task_|vm_metrics$)/],
  ['vm', 'VM lifecycle', /^(vm_|image_create_from_vm$)/],
  ['build', 'Builds and bisection', /^(build_|kernel_bisect$|bisect_)/],
  ['sys', 'System', /./],
];

let toolsP = null;
export const loadTools = () => (toolsP ??= api('/ui/api/tools').catch((e) => { toolsP = null; throw e; }));

function groupTools(list) {
  const groups = GROUPS.map(([id, label]) => ({ id, label, tools: [] }));
  for (const t of list) groups[GROUPS.findIndex(([, , re]) => re.test(t.name))].tools.push(t);
  return groups.filter((g) => g.tools.length);
}

const takesVM = (t) => Boolean(t.input_schema?.properties?.vm_id);

// callTool runs a tool and returns its structured result; a tool error
// (is_error) is thrown with the tool's text.
export async function callTool(name, args) {
  const res = await api(`/ui/api/tools/${encodeURIComponent(name)}`, { method: 'POST', body: args });
  if (res.is_error) throw new Error(res.text || `${name} failed`);
  return res.structured ?? (res.text ? { text: res.text } : {});
}

// ------------------------------------------------------------------ forms from input schemas

const schemaType = (p) => {
  let t = p?.type;
  if (Array.isArray(t)) t = t.find((x) => x !== 'null');
  return t ?? (p?.enum ? 'string' : 'object');
};
const firstSentence = (s = '') => {
  const m = s.match(/^.*?[.!?](\s|$)/s);
  return (m ? m[0] : s).trim();
};
// Fields named like these hold long text.
const LONG = /^(content|script|source|code|text|expr|commands?|program|args|body|files?)$/;

let fieldSeq = 0;
function field(name, p, required, fixedVM) {
  const t = schemaType(p);
  const id = `tf-${++fieldSeq}`;
  const desc = p.description ?? '';
  let input;
  let get;
  if (p.enum) {
    input = el('select', { class: 'dl-field', id, name },
      required ? null : el('option', { value: '', text: '(default)' }),
      ...p.enum.map((v) => el('option', { value: String(v), text: String(v) })));
    if (p.default != null) input.value = String(p.default);
    get = () => (input.value === '' ? undefined : t === 'integer' || t === 'number' ? Number(input.value) : input.value);
  } else if (t === 'boolean') {
    input = el('input', { type: 'checkbox', id, name, checked: p.default === true });
    get = () => (input.checked ? true : p.default === true ? false : undefined);
  } else if (t === 'integer' || t === 'number') {
    input = el('input', { class: 'dl-field dl-field--num', type: 'number', id, name, step: t === 'integer' ? 1 : 'any',
      min: p.minimum, max: p.maximum, placeholder: p.default != null ? String(p.default) : '' });
    get = () => (input.value === '' ? undefined : Number(input.value));
  } else if (t === 'array') {
    const it = schemaType(p.items);
    input = el('textarea', { class: 'dl-field dl-field--area', id, name, rows: 3, spellcheck: 'false', placeholder: 'one per line' });
    get = () => {
      const lines = input.value.split('\n').map((l) => l.trim()).filter(Boolean);
      if (!lines.length) return undefined;
      if (it === 'integer' || it === 'number') return lines.map(Number);
      if (it === 'object') return lines.map((l) => JSON.parse(l));
      return lines;
    };
  } else if (t === 'string') {
    const long = LONG.test(name) && name !== 'command';
    input = long
      ? el('textarea', { class: 'dl-field dl-field--area', id, name, rows: 4, spellcheck: 'false' })
      : el('input', { class: 'dl-field dl-field--wide', id, name, autocomplete: 'off', spellcheck: 'false',
        list: /(^|_)vm_id$/.test(name) ? 'qfa-vm-ids' : null, placeholder: p.default != null ? String(p.default) : '' });
    if (name === 'vm_id' && fixedVM) input.value = fixedVM;
    get = () => (input.value === '' ? undefined : input.value);
  } else {
    input = el('textarea', { class: 'dl-field dl-field--area', id, name, rows: 3, spellcheck: 'false', placeholder: 'JSON' });
    get = () => (input.value.trim() === '' ? undefined : JSON.parse(input.value));
  }
  input.required = required && t !== 'boolean';
  const label = el('label', { for: id, class: 'dl-form__label' }, el('span', { class: 'mono', text: name }), required ? el('span', { class: 'dl-form__req', text: ' *' }) : null);
  const hint = desc ? el('span', { class: 'dl-form__hint', text: desc }) : null;
  const row = t === 'boolean'
    ? el('div', { class: 'dl-form__row dl-form__row--check' }, el('span'), el('div', {}, el('label', { for: id }, input, ' ', el('span', { class: 'mono', text: name })), hint))
    : el('div', { class: 'dl-form__row' }, label, el('div', {}, input, hint));
  return { name, row, get, input };
}

// toolForm is a tool's form and the place its results go. vmID fixes the
// vm_id argument; fixed sets (and hides) other arguments.
export function toolForm(tool, { vmID, fixed = {}, onDone } = {}) {
  const schema = tool.input_schema ?? {};
  const required = new Set(schema.required ?? []);
  const fields = [];
  const form = el('form', { class: 'dl-form' });
  // Required arguments first, the rest in the schema's order.
  const props = Object.entries(schema.properties ?? {});
  props.sort(([a], [b]) => required.has(b) - required.has(a));
  for (const [name, p] of props) {
    if (name in fixed || (name === 'vm_id' && vmID)) continue;
    const f = field(name, p, required.has(name), vmID);
    fields.push(f);
    form.append(f.row);
  }
  if (!fields.length) form.append(el('p', { class: 'dl-note', text: 'No arguments.' }));
  const run = el('button', { class: `dl-btn dl-btn--primary${tool.destructive ? ' dl-btn--danger' : ''}` }, icon('start'), `Run ${tool.name}`);
  const clock = el('span', { class: 'dl-note', role: 'status' });
  form.append(el('div', { class: 'dl-form__actions' }, run, clock));
  const out = el('div', { class: 'dl-result' });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const args = { ...fixed };
    if (vmID && schema.properties?.vm_id) args.vm_id = vmID;
    try {
      for (const f of fields) {
        const v = f.get();
        if (v !== undefined) args[f.name] = v;
      }
    } catch (err) {
      message('error', `${tool.name}: an argument is not valid JSON (${err.message})`);
      return;
    }
    if (tool.destructive && !(await confirmDialog(`Run ${tool.name}`,
      `${tool.name} changes or deletes things that cannot be brought back. Run it with ${JSON.stringify(args)}?`, 'Run'))) return;
    run.disabled = true;
    const t0 = performance.now();
    clock.textContent = 'Running…';
    const tick = setInterval(() => { clock.textContent = `Running… ${fmtDur(Math.round(performance.now() - t0))}`; }, 1000);
    let res;
    try {
      res = await api(`/ui/api/tools/${encodeURIComponent(tool.name)}`, { method: 'POST', body: args });
    } catch (err) {
      res = { is_error: true, text: err.message };
    } finally {
      clearInterval(tick);
      run.disabled = false;
    }
    const ms = Math.round(performance.now() - t0);
    clock.textContent = '';
    out.replaceChildren(resultView(res, ms));
    onDone?.(res);
  });
  return el('div', { class: 'dl-toolform' }, form, out);
}

// resultView shows a tool result: the outcome, a tool's console output
// (kd, gdb) or text in a terminal-like block, images, and the full JSON.
function resultView(res, ms) {
  const st = res.structured;
  const head = el('div', { class: 'dl-result__head' }, status(res.is_error ? 'error' : 'ok', res.is_error ? 'red' : 'green'), el('span', { class: 'dl-note', text: fmtDur(ms) }));
  const parts = [head];
  if (res.is_error) {
    parts.push(el('pre', { class: 'dl-code dl-code--error', text: res.text || 'error' }));
    return el('div', {}, parts);
  }
  if (st && typeof st.message === 'string' && st.message) parts.push(el('p', { class: 'dl-result__msg', text: st.message }));
  const vms = [st?.vm, ...(Array.isArray(st?.vms) && st.vms.length <= 8 ? st.vms : [])].filter((v) => v?.id);
  if (vms.length && !st.vms?.[0]?.container_id) {
    parts.push(el('p', { class: 'dl-result__msg' }, ...vms.map((v) => el('a', { class: 'dl-btn dl-btn--small', href: `#vm=${encodeURIComponent(v.id)}` },
      icon('computer'), `Open VM ${v.name || v.id}`))));
  }
  const console = st && ['output', 'command_output', 'stdout', 'text', 'data'].map((k) => st[k]).find((v) => typeof v === 'string' && v);
  if (console) parts.push(el('pre', { class: 'dl-serial dl-serial--result', tabIndex: 0, text: console }));
  if (st?.stderr) parts.push(el('pre', { class: 'dl-code dl-code--error', text: st.stderr }));
  for (const im of res.images ?? []) parts.push(el('img', { class: 'dl-result__img', src: `data:${im.mime};base64,${im.data}`, alt: 'Tool image' }));
  if (st) {
    const d = el('details', { class: 'dl-result__json', open: !console && !res.images?.length },
      el('summary', { text: 'Result (JSON)' }), el('pre', { class: 'dl-code', text: pretty(st) }));
    parts.push(d);
  } else if (res.text) parts.push(el('pre', { class: 'dl-code', text: res.text }));
  return el('div', {}, parts);
}

// toolCard is a tool in a list: name and summary, the form when opened.
function toolCard(tool, opts) {
  const flags = [tool.read_only && 'read-only', tool.destructive && 'destructive'].filter(Boolean)
    .map((f) => el('span', { class: `dl-flag${f === 'destructive' ? ' dl-flag--danger' : ''}`, text: f }));
  const d = el('details', { class: 'dl-toolcard', 'data-tool': tool.name },
    el('summary', {}, el('span', { class: 'dl-toolcard__name mono', text: tool.name }), ...flags,
      el('span', { class: 'dl-toolcard__sum', text: firstSentence(tool.description) })));
  d.addEventListener('toggle', () => {
    if (!d.open || d.dataset.ready) return;
    d.dataset.ready = '1';
    d.append(el('div', { class: 'dl-toolcard__body' }, el('p', { class: 'dl-toolcard__desc', text: tool.description }), toolForm(tool, opts)));
  });
  return d;
}

// toolBrowser lists tools in tabs by group, with a filter over names and
// descriptions. opts.vmID: only tools that take a VM, for that VM.
function toolBrowser(list, store, opts = {}) {
  const groups = groupTools(list);
  const q = el('input', { class: 'dl-field', type: 'search', placeholder: 'name or description…', 'aria-label': 'Filter tools' });
  const bar = el('div', { class: 'dl-toolbar', role: 'search' }, el('label', {}, 'Filter:', q),
    el('span', { class: 'dl-note', text: `${list.length} tools. Calls show in Agent activity as session web-ui.` }));
  const cards = new Map(groups.map((g) => [g.id, g.tools.map((t) => toolCard(t, opts))]));
  const tb = tabs(store, groups.map((g) => ({ id: g.id, label: `${g.label} (${g.tools.length})`, content: el('div', { class: 'dl-toollist' }, cards.get(g.id)) })),
    { vertical: opts.vertical });
  q.addEventListener('input', () => {
    const s = q.value.trim().toLowerCase();
    for (const g of groups) {
      let n = 0;
      for (const [i, c] of cards.get(g.id).entries()) {
        const t = g.tools[i];
        const hit = !s || t.name.includes(s) || t.description.toLowerCase().includes(s);
        c.hidden = !hit;
        n += hit;
      }
      tb.setLabel(g.id, `${g.label} (${n})`);
      tb.setHidden(g.id, !n);
    }
  });
  const open = (name) => {
    const g = groups.find((x) => x.tools.some((t) => t.name === name));
    if (!g) return;
    q.value = '';
    q.dispatchEvent(new Event('input'));
    tb.select(g.id);
    const c = cards.get(g.id)[g.tools.findIndex((t) => t.name === name)];
    c.open = true;
    c.scrollIntoView({ block: 'start' });
    c.querySelector('input, select, textarea, button')?.focus();
  };
  return { root: el('div', {}, bar, tb.root), open };
}

// ------------------------------------------------------------------ Tools page

// openTool shows a tool's form on the Tools page.
export function openTool(name) {
  sessionStorage.setItem('qfa.open-tool', name);
  if (location.hash === '#tools') window.dispatchEvent(new Event('qfa:open-tool'));
  else location.hash = '#tools';
}

export function toolsPage(box) {
  const head = pageHead('Tools', 'Every MCP tool qfa offers agents, with a form for each. VM tools are also on each VM\'s page.');
  const body = el('div', {}, el('p', { class: 'dl-note', text: 'Loading tools…' }));
  box.append(head.root, body);
  let browser;
  const openPending = () => {
    const name = sessionStorage.getItem('qfa.open-tool');
    if (!name || !browser) return;
    sessionStorage.removeItem('qfa.open-tool');
    browser.open(name);
  };
  loadTools().then((list) => {
    browser = toolBrowser(list, 'tools');
    body.replaceChildren(browser.root);
    openPending();
  }).catch((e) => body.replaceChildren(el('p', { class: 'dl-note', text: `Cannot list the tools: ${e.message}` })));
  window.addEventListener('qfa:open-tool', openPending);
  return { key: 'tools', cleanup: () => window.removeEventListener('qfa:open-tool', openPending) };
}

// A VM's Tools tab: the tools that take a VM, for this one.
export function vmToolsPanel(id) {
  const box = el('div', {}, el('p', { class: 'dl-note', text: 'Loading tools…' }));
  loadTools().then((list) => box.replaceChildren(toolBrowser(list.filter(takesVM), 'vm-tools', { vmID: id, vertical: true }).root))
    .catch((e) => box.replaceChildren(el('p', { class: 'dl-note', text: `Cannot list the tools: ${e.message}` })));
  return box;
}

// ------------------------------------------------------------------ Debug tab

// The debuggers a VM's Debug tab drives: tool names and fixed arguments.
const ENGINES = {
  kd: {
    label: 'Windows kernel (kd)', attach: 'kd_attach', configure: 'kd_configure', fixed: {},
    prompt: 'kd>', command: 'kd_command', brk: 'kd_break', detach: 'kd_detach',
    go: (vm) => ['kd_command', { vm_id: vm, command: 'g', wait_s: 5 }],
    quick: [['Registers', 'r'], ['Stack', 'k'], ['Modules', 'lm'], ['Analyze', '!analyze -v']],
    state: (v) => v?.kd_state,
  },
  hv: {
    label: 'Windows hypervisor (kd)', attach: 'kd_attach', configure: 'kd_configure', fixed: { target: 'hypervisor' },
    prompt: 'kd>', command: 'kd_command', brk: 'kd_break', detach: 'kd_detach',
    go: (vm) => ['kd_command', { vm_id: vm, target: 'hypervisor', command: 'g', wait_s: 5 }],
    quick: [['Registers', 'r'], ['Stack', 'k'], ['Bytes at rip', 'db @rip L100']],
    state: (v) => v?.hv_kd_state,
    note: 'Needs kd_configure hypervisor=on first (on a VBS VM); attaching reboots the target and breaks in while the hypervisor starts.',
  },
  gdb: {
    label: 'gdb (gdbstub)', attach: 'dbg_attach', fixed: {},
    prompt: '(gdb)', command: 'dbg_command', brk: 'dbg_interrupt', detach: 'dbg_detach',
    go: (vm) => ['dbg_continue', { vm_id: vm, wait_s: 5 }], goLabel: 'continue',
    quick: [['Registers', 'info registers'], ['Backtrace', 'bt'], ['dmesg', 'lx-dmesg']],
    state: (v) => (v?.debugging ? 'attached' : ''),
  },
};

export function debugPanel(id, vmByID) {
  const pick = el('select', { class: 'dl-field', 'aria-label': 'Debugger' },
    ...Object.entries(ENGINES).map(([k, e]) => el('option', { value: k, text: e.label })));
  pick.value = sessionStorage.getItem('qfa.debug-engine') ?? (vmByID(id)?.image?.startsWith('windows') ? 'kd' : 'gdb');
  const state = el('span', { class: 'dl-debug__state' });
  const brk = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, icon('pause'), 'Break');
  const go = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, icon('play'), 'Go');
  const detach = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, icon('stop'), 'Detach');
  const clear = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, 'Clear');
  const quick = el('span', { class: 'dl-debug__quick' });
  const note = el('p', { class: 'dl-note' });
  const setup = el('div', { class: 'dl-debug__setup' });
  const log = el('pre', { class: 'dl-serial dl-debug__log', tabIndex: 0, 'aria-label': 'Debugger output', 'aria-live': 'off' });
  const cmd = el('input', { class: 'dl-field', autocomplete: 'off', spellcheck: 'false', placeholder: 'command; Enter runs it (↑/↓: history)', 'aria-label': 'Debugger command' });
  const wait = el('input', { class: 'dl-field dl-field--num', type: 'number', min: 1, max: 1800, value: 30, 'aria-label': 'Wait (s)', title: 'How long to wait for the prompt (s)' });
  const runBtn = el('button', { class: 'dl-btn dl-btn--primary' }, 'Run');
  const form = el('form', { class: 'dl-serial-input' }, cmd, el('label', { class: 'dl-note' }, 'wait ', wait, ' s'), runBtn);

  const eng = () => ENGINES[pick.value];
  const args = (extra) => ({ vm_id: id, ...eng().fixed, ...extra });
  const busyCtl = [brk, go, detach, runBtn, cmd];
  const append = (text) => {
    const stick = log.scrollTop + log.clientHeight >= log.scrollHeight - 8;
    log.append(text.endsWith('\n') ? text : `${text}\n`);
    if (log.textContent.length > 400_000) log.textContent = log.textContent.slice(-300_000);
    if (stick) log.scrollTop = log.scrollHeight;
  };
  const run = async (label, name, a) => {
    for (const c of busyCtl) c.disabled = true;
    append(`${eng().prompt} ${label}`);
    const t0 = performance.now();
    try {
      const r = await callTool(name, a);
      const text = [r.output, r.command_output, r.message, r.stop && `stopped: ${JSON.stringify(r.stop)}`].filter(Boolean).join('\n');
      append(text || pretty(r));
      if (r.state) append(`[${r.state} · ${fmtDur(Math.round(performance.now() - t0))}]`);
    } catch (e) {
      append(`[error] ${e.message}`);
    } finally {
      for (const c of busyCtl) c.disabled = false;
      cmd.focus();
    }
  };
  const history = [];
  let hpos = 0;
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const c = cmd.value.trim();
    if (!c) return;
    history.push(c);
    hpos = history.length;
    cmd.value = '';
    run(c, eng().command, args({ command: c, wait_s: Number(wait.value) || undefined }));
  });
  cmd.addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
    e.preventDefault();
    hpos = Math.max(0, Math.min(history.length, hpos + (e.key === 'ArrowUp' ? -1 : 1)));
    cmd.value = history[hpos] ?? '';
  });
  brk.addEventListener('click', () => run('(break)', eng().brk, args({})));
  go.addEventListener('click', () => { const [n, a] = eng().go(id); run(eng().goLabel ?? 'g', n, a); });
  detach.addEventListener('click', () => run('(detach)', eng().detach, args({})));
  clear.addEventListener('click', () => { log.textContent = ''; });

  // Attach and configure forms come from the tools' own schemas.
  const fillSetup = () => {
    const e = eng();
    sessionStorage.setItem('qfa.debug-engine', pick.value);
    note.textContent = e.note ?? '';
    note.hidden = !e.note;
    quick.replaceChildren(...e.quick.map(([label, c]) => {
      const b = el('button', { type: 'button', class: 'dl-btn dl-btn--small', title: c }, label);
      b.addEventListener('click', () => run(c, e.command, args({ command: c, wait_s: c.startsWith('!analyze') ? 1800 : Number(wait.value) || undefined })));
      busyCtl.push(b);
      return b;
    }));
    setup.replaceChildren(el('p', { class: 'dl-note', text: 'Loading…' }));
    loadTools().then((list) => {
      const t = (n) => list.find((x) => x.name === n);
      setup.replaceChildren(...[[e.attach, 'Attach…'], [e.configure, 'Configure the target…']].filter(([n]) => n && t(n)).map(([n, label]) => {
        const d = el('details', { class: 'dl-toolcard' }, el('summary', {}, el('span', { class: 'dl-toolcard__name', text: label }), el('span', { class: 'dl-toolcard__sum mono', text: n })));
        d.append(el('div', { class: 'dl-toolcard__body' }, toolForm(t(n), { vmID: id, fixed: n === e.attach ? e.fixed : {}, onDone: (res) => {
          const r = res.structured;
          append(`[${n}] ${res.is_error ? `error: ${res.text}` : [r?.message, r?.output].filter(Boolean).join('\n') || 'ok'}`);
        } })));
        return d;
      }));
    }).catch((err) => setup.replaceChildren(el('p', { class: 'dl-note', text: `Cannot list the tools: ${err.message}` })));
    update();
  };
  pick.addEventListener('change', fillSetup);

  const update = () => {
    const v = vmByID(id);
    const s = eng().state(v);
    state.replaceChildren(s ? status(s, s === 'broken' ? 'orange' : 'green') : status('not attached', 'gray'));
  };
  const root = el('div', { class: 'dl-debug' },
    el('div', { class: 'dl-toolbar' }, el('label', {}, 'Debugger:', pick), state,
      el('span', { class: 'dl-debug__buttons' }, brk, go, detach, quick, clear)),
    note, setup,
    el('div', { class: 'dl-sandbox-console' }, log, form));
  fillSetup();
  return { root, update };
}

// ------------------------------------------------------------------ Snapshots tab

export function snapshotsPanel(id) {
  const name = el('input', { class: 'dl-field', placeholder: 'name, e.g. before-load', pattern: '[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}', required: true, 'aria-label': 'Snapshot name' });
  const over = el('input', { type: 'checkbox', id: `snap-over-${id}` });
  const create = el('button', { class: 'dl-btn dl-btn--primary' }, icon('picture'), 'Create snapshot');
  const reload = el('button', { type: 'button', class: 'dl-btn' }, icon('refresh'), 'Refresh');
  const form = el('form', { class: 'dl-toolbar' }, el('label', {}, 'Name:', name), el('label', { for: over.id }, over, 'Overwrite'), create, reload);
  const g = grid('Snapshots', [{ label: 'Name' }, { label: 'Created' }, { label: 'Guest clock' }, { label: 'State size', cls: 'num' }, { label: 'Actions' }]);
  const act = async (what, fn) => {
    for (const b of form.querySelectorAll('button')) b.disabled = true;
    message('info', `${what}…`);
    try {
      await fn();
      message('info', `${what}: done.`);
    } catch (e) {
      message('error', `${what}: ${e.message}`);
    } finally {
      for (const b of form.querySelectorAll('button')) b.disabled = false;
      load();
    }
  };
  const load = async () => {
    let list;
    try {
      list = (await callTool('snapshot_list', { vm_id: id })).snapshots ?? [];
    } catch (e) {
      g.tbody.replaceChildren(emptyRow(g, `Cannot list snapshots: ${e.message}`));
      g.foot.replaceChildren();
      return;
    }
    g.tbody.replaceChildren(...(list.length ? list.map((s) => {
      const restore = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, icon('history'), 'Restore');
      const del = el('button', { type: 'button', class: 'dl-btn dl-btn--small dl-btn--danger' }, icon('trash'), 'Delete');
      restore.addEventListener('click', async () => {
        if (!(await confirmDialog('Restore snapshot', `Restore "${s.name}"? The VM goes back to that instant; what happened since is lost (unless saved in another snapshot).`, 'Restore'))) return;
        act(`Restore snapshot ${s.name}`, () => callTool('snapshot_restore', { vm_id: id, name: s.name }));
      });
      del.addEventListener('click', async () => {
        if (!(await confirmDialog('Delete snapshot', `Delete snapshot "${s.name}"? This cannot be undone.`, 'Delete'))) return;
        act(`Delete snapshot ${s.name}`, () => callTool('snapshot_delete', { vm_id: id, name: s.name }));
      });
      return el('tr', {},
        cell('Name', s.name, 'mono'),
        cell('Created', s.created ? fmtDateTime(s.created) : '—'),
        cell('Guest clock', s.guest_clock || '—', 'mono'),
        cell('State size', fmtBytes(s.vm_state_bytes), 'num'),
        cell('Actions', el('span', { class: 'dl-row-actions' }, restore, del)));
    }) : [emptyRow(g, 'No snapshots. Create one to come back to this instant later.')]));
    g.foot.replaceChildren(el('span', { text: showing(list.length) }));
  };
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const n = name.value.trim();
    act(`Snapshot ${n}`, () => callTool('snapshot_create', { vm_id: id, name: n, overwrite: over.checked || undefined }));
  });
  reload.addEventListener('click', load);
  return { root: el('div', {}, form, g.wrap, g.foot), load };
}

// Keeps the VM id suggestions of vm_id fields current.
export function updateVMList(vms) {
  let dl = $('#qfa-vm-ids');
  if (!dl) document.body.append(dl = el('datalist', { id: 'qfa-vm-ids' }));
  dl.replaceChildren(...vms.map((v) => el('option', { value: v.id, label: `${v.name || v.id} · ${v.image}` })));
}
