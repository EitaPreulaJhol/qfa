// qfa web UI. Plain modules, no build step. All server data goes into the
// DOM through textContent, never as HTML.

const $ = (sel, root = document) => root.querySelector(sel);
const el = (tag, props = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k.startsWith('data-') || k.startsWith('aria-')) e.setAttribute(k, v);
    else e[k] = v;
  }
  e.append(...kids.filter((k) => k != null));
  return e;
};

const fmtBytes = (n) => {
  if (!n) return '0';
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  const i = Math.min(Math.floor(Math.log2(n) / 10), u.length - 1);
  return `${(n / 2 ** (10 * i)).toFixed(i ? 1 : 0)} ${u[i]}`;
};
const fmtDur = (ms) => (ms < 1000 ? `${ms} ms` : ms < 60000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.floor(ms / 60000)}m${Math.round((ms % 60000) / 1000)}s`);
const fmtTime = (t) => new Date(t).toLocaleTimeString([], { hour12: false });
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

// ------------------------------------------------------------------ state

const state = {
  vms: [],
  selected: new URLSearchParams(location.hash.slice(1)).get('vm'),
  detail: null, // { id, cleanup() }
};

// ------------------------------------------------------------------ overview

async function refresh() {
  try {
    const o = await api('/ui/api/overview');
    $('#conn').textContent = `updated ${fmtTime(o.time)}`;
    $('#conn').classList.remove('down');
    state.vms = o.vms;
    renderHost(o.host, o.vms);
    renderVMList(o.vms);
    renderBuilds(o.builds);
    const sel = o.vms.find((v) => v.id === state.selected);
    if (!sel) select(o.vms[0]?.id ?? null);
    else if (state.detail?.id !== sel.id) select(sel.id);
    else state.detail.update(sel);
  } catch (e) {
    $('#conn').textContent = `server unreachable: ${e.message}`;
    $('#conn').classList.add('down');
  }
}

function meter(label, value, max, text) {
  const m = el('meter', { min: 0, max: max || 1, value: value || 0, low: (max || 1) * 0.7, high: (max || 1) * 0.9, optimum: 0 });
  return el('div', { class: 'meter' }, el('span', { text: `${label}: ${text}` }), m);
}

function renderHost(h, vms) {
  const vmCPU = vms.reduce((s, v) => s + (v.stats?.cpu_percent || 0), 0);
  const vmMem = vms.reduce((s, v) => s + (v.stats?.mem_bytes || 0), 0);
  const memUsed = h.mem_total - h.mem_available;
  $('#host').replaceChildren(
    meter('CPU load', h.load1, h.cpus, `${h.load1.toFixed(2)} / ${h.cpus} CPUs (VMs ${vmCPU.toFixed(0)}%)`),
    meter('Memory', memUsed, h.mem_total, `${fmtBytes(memUsed)} / ${fmtBytes(h.mem_total)} (VMs ${fmtBytes(vmMem)})`),
    meter('Disk (QFA_ROOT)', h.disk_total - h.disk_free, h.disk_total, `${fmtBytes(h.disk_free)} free of ${fmtBytes(h.disk_total)}`),
    el('div', { class: 'meter' }, el('span', { text: `${vms.length} VM${vms.length === 1 ? '' : 's'}` })),
  );
}

const vmState = (v) => v.qemu_state || v.container_state || 'unknown';
const badge = (text, cls = '') => el('span', { class: `badge ${cls}`, text });

function vmBadges(v) {
  const b = [badge(vmState(v), `state-${vmState(v)}`)];
  if (v.rr) b.push(badge(v.rr));
  if (v.fork_of) b.push(badge('fork'));
  if (v.debugging) b.push(badge('gdb'));
  if (v.kd) b.push(badge('kd'));
  return b;
}

function renderVMList(vms) {
  const list = $('#vm-list');
  if (!vms.length) {
    list.replaceChildren(el('li', { class: 'empty', text: 'No VMs. An agent creates them with vm_create.' }));
    return;
  }
  list.replaceChildren(...vms.map((v) => {
    const s = v.stats;
    const usage = s ? `${s.cpu_percent.toFixed(0)}% CPU · ${fmtBytes(s.mem_bytes)}` : '';
    const btn = el('button', { type: 'button', 'aria-current': String(v.id === state.selected) },
      el('span', { class: 'vm-name' }, el('span', { text: v.name || v.id }), ...vmBadges(v)),
      el('span', { class: 'vm-sub', text: `${v.id} · ${v.image}` }),
      usage && el('span', { class: 'vm-sub', text: usage }));
    btn.addEventListener('click', () => select(v.id));
    return el('li', {}, btn);
  }));
}

function renderBuilds(builds) {
  $('#build-list').replaceChildren(...builds.map((b) => el('li', { title: b.src },
    el('span', { class: `st-${b.state}`, text: b.state === 'succeeded' ? '✓' : b.state === 'failed' ? '✗' : '…' }),
    el('span', { text: `${b.build_id} ${b.kind}${b.preset ? ` ${b.preset}` : ''}${b.name ? ` ${b.name}` : ''}` }),
  )));
}

// ------------------------------------------------------------------ VM detail

function select(id) {
  if (id === state.selected && state.detail?.id === id) return;
  state.selected = id;
  history.replaceState(null, '', id ? `#vm=${id}` : '#');
  state.detail?.cleanup();
  state.detail = null;
  renderVMList(state.vms);
  renderActivityFilter();
  const box = $('#detail');
  const v = state.vms.find((x) => x.id === id);
  if (!v) {
    box.replaceChildren(el('p', { class: 'empty', text: 'Select a VM.' }));
    return;
  }
  box.replaceChildren($('#detail-tpl').content.cloneNode(true));
  state.detail = openDetail(box, v);
}

function openDetail(box, v) {
  const id = v.id;
  const cleanups = [];
  const base = `/ui/api/vms/${encodeURIComponent(id)}`;

  // header + actions
  const update = (nv) => {
    if (!nv) return;
    const title = $('.vm-title', box);
    title.replaceChildren(el('span', { text: nv.name || nv.id }), ...vmBadges(nv));
    const parts = [nv.id, nv.image, `${nv.cpus} vCPU`, nv.ram, nv.network === 'none' ? 'no network' : null,
      nv.kernel_build ? `kernel ${nv.kernel_build}` : null, nv.fork_of ? `fork of ${nv.fork_of}` : null,
      nv.replay_of ? `replay of ${nv.replay_of}` : null];
    $('.vm-meta', box).textContent = parts.filter(Boolean).join(' · ');
    const st = vmState(nv);
    $('[data-action="pause"]', box).disabled = st !== 'running';
    $('[data-action="resume"]', box).disabled = st !== 'paused' && st !== 'guest-panicked';
  };
  update(v);
  $('[data-screenshot]', box).href = `${base}/screen`;
  for (const b of box.querySelectorAll('[data-action]')) {
    b.addEventListener('click', async () => {
      const action = b.dataset.action;
      if (action === 'destroy' && !(await confirmDialog(`Destroy VM ${v.name || id} (${id})? Its disk overlay and snapshots are deleted.`))) return;
      b.disabled = true;
      try {
        await api(`${base}/action`, { method: 'POST', body: { action } });
      } catch (e) {
        alert(`${action}: ${e.message}`);
      } finally {
        b.disabled = false;
        refresh();
      }
    });
  }

  // display
  cleanups.push(openDisplay(box, v));

  // serial console
  const pre = $('[data-console]', box);
  const MAX = 200_000;
  const es = new EventSource(`${base}/serial`);
  es.addEventListener('output', (ev) => {
    const { text } = JSON.parse(ev.data);
    if (!text) return;
    const stick = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 8;
    pre.append(text);
    if (pre.textContent.length > MAX) pre.textContent = pre.textContent.slice(-MAX * 0.8);
    if (stick) pre.scrollTop = pre.scrollHeight;
  });
  es.addEventListener('closed', () => pre.append('\n[serial connection closed]\n'));
  cleanups.push(() => es.close());
  const send = (text) => api(`${base}/serial`, { method: 'POST', body: { text } }).catch((e) => alert(`serial: ${e.message}`));
  $('[data-console-form]', box).addEventListener('submit', (ev) => {
    ev.preventDefault();
    const input = ev.target.elements.text;
    send(`${input.value}\n`);
    input.value = '';
  });
  $('[data-ctrlc]', box).addEventListener('click', () => send('\u0003'));

  // events
  const evList = $('[data-events]', box);
  const ees = new EventSource(`${base}/events`);
  ees.addEventListener('events', (ev) => {
    for (const e of JSON.parse(ev.data)) {
      evList.prepend(el('li', { class: `cls-${e.class}`, title: e.detail || '' },
        el('time', { text: fmtTime(e.time) }), ' ',
        el('span', { class: 'ev-type', text: e.type }), ' ',
        el('span', { class: 'small', text: `${e.source}${e.detail ? `: ${e.detail}` : ''}` })));
    }
    while (evList.children.length > 300) evList.lastChild.remove();
  });
  cleanups.push(() => ees.close());

  return { id, update, cleanup: () => cleanups.forEach((f) => f()) };
}

// The display: noVNC over the VM's VNC WebSocket when it has one; otherwise
// a screenshot refreshed every few seconds.
function openDisplay(box, v) {
  const screen = $('[data-screen]', box);
  const note = $('[data-display-note]', box);
  const viewOnly = $('[data-viewonly]', box);
  const cad = $('[data-cad]', box);
  let stopped = false;

  if (v.rr) {
    screen.replaceChildren(el('p', { class: 'note', text: 'Record/replay VMs have no display (serial only).' }));
    viewOnly.disabled = cad.disabled = true;
    return () => {};
  }

  if (!v.display) {
    viewOnly.disabled = cad.disabled = true;
    note.textContent = 'Screenshots every 3 s: this VM was created before the live display existed (new VMs get noVNC).';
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
    try {
      const { default: RFB } = await import('/ui/novnc/core/rfb.js');
      if (stopped) return;
      const proto = location.protocol === 'https:' ? 'wss' : 'ws';
      rfb = new RFB(target, `${proto}://${location.host}/ui/vnc/${encodeURIComponent(v.id)}`, { shared: true, wsProtocols: ['binary'] });
      rfb.scaleViewport = true;
      rfb.viewOnly = viewOnly.checked;
      rfb.background = '#000';
      rfb.addEventListener('connect', () => { note.textContent = 'Live (noVNC). Untick "view only" to type and click.'; });
      rfb.addEventListener('disconnect', (e) => {
        if (stopped) return;
        note.textContent = e.detail.clean ? 'Display disconnected; reconnecting…' : 'Display connection lost; reconnecting…';
        setTimeout(() => { if (!stopped) connect(); }, 3000);
      });
    } catch (e) {
      note.textContent = `noVNC unavailable: ${e.message}`;
    }
  };
  viewOnly.addEventListener('change', () => { if (rfb) rfb.viewOnly = viewOnly.checked; });
  cad.addEventListener('click', () => rfb?.sendCtrlAltDel());
  connect();
  return () => { stopped = true; rfb?.disconnect(); };
}

// A destructive confirmation: Cancel has the focus; Esc closes without a
// choice (returnValue '').
function confirmDialog(text) {
  const d = $('#confirm');
  $('#confirm-text').textContent = text;
  d.returnValue = '';
  d.showModal();
  return new Promise((resolve) => d.addEventListener('close', () => {
    resolve(d.returnValue === 'ok');
    d.returnValue = '';
  }, { once: true }));
}

// ------------------------------------------------------------------ activity

const calls = new Map(); // id -> li

function renderCall(c) {
  const ui = c.tool.startsWith('ui:');
  const dur = c.state === 'running' ? 'running…' : fmtDur(c.duration_ms);
  const summary = el('summary', {},
    el('time', { text: fmtTime(c.time), dateTime: c.time }),
    el('span', { class: 'tool' }, el('span', { text: c.tool }), c.vm_id ? el('span', { class: 'vmref', text: ` ${c.vm_id}` }) : null),
    el('span', { class: 'dur', text: c.state === 'error' ? `✗ ${dur}` : dur }));
  const body = [];
  if (c.session) body.push(el('div', { class: 'small', text: `session ${c.session}` }));
  if (c.args && Object.keys(c.args).length) body.push(el('div', { class: 'small', text: 'arguments' }), el('pre', { text: pretty(c.args) }));
  if (c.error) body.push(el('div', { class: 'small', text: 'error' }), el('pre', { text: c.error }));
  if (c.output) body.push(el('div', { class: 'small', text: 'result' }), el('pre', { text: pretty(c.output) }));
  const li = el('li', { class: `st-${c.state}${ui ? ' ui-call' : ''}`, 'data-vm': c.vm_id || '' });
  const old = calls.get(c.id);
  const det = el('details', { open: old?.querySelector('details')?.open || false }, summary, ...body);
  li.append(det);
  return li;
}

function addCall(c, fresh) {
  const li = renderCall(c);
  const old = calls.get(c.id);
  if (old) old.replaceWith(li);
  else {
    $('#activity').prepend(li);
    if (fresh) li.classList.add('new');
  }
  calls.set(c.id, li);
  applyFilter(li);
  const list = $('#activity');
  while (list.children.length > 400) {
    const last = list.lastElementChild;
    for (const [k, v] of calls) if (v === last) calls.delete(k);
    last.remove();
  }
}

function applyFilter(li) {
  const only = $('#act-filter').checked && state.selected;
  li.hidden = Boolean(only && li.dataset.vm !== state.selected);
}
function renderActivityFilter() { for (const li of $('#activity').children) applyFilter(li); }

function openActivity() {
  const es = new EventSource('/ui/api/activity');
  es.addEventListener('backlog', (ev) => {
    $('#activity').replaceChildren();
    calls.clear();
    for (const c of JSON.parse(ev.data) ?? []) addCall(c, false);
  });
  es.addEventListener('call', (ev) => addCall(JSON.parse(ev.data), true));
  $('#act-filter').addEventListener('change', renderActivityFilter);
}

// ------------------------------------------------------------------ start

openActivity();
refresh();
setInterval(() => { if (!document.hidden) refresh(); }, 3000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
