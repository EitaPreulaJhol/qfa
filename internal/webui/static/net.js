// A VM's network from the host and its first boot, as in Proxmox's web UI:
// forwarded ports (in the Network tab), the Firewall and Cloud-Init tabs,
// and the Network page (every VM's addresses, ports and firewall).
// Everything goes through the MCP tools.

import { el, icon, status, message, pageHead, section, grid, cell, emptyRow, showing, confirmDialog } from './kit.js';
import { callTool } from './tools.js';
import { row, check, text, num, select, box } from './manage.js';
import { whileStopped } from './admin.js';

const btn = (img, txt, props = {}) => el('button', { type: 'button', class: 'dl-btn dl-btn--small', ...props }, img ? icon(img) : null, txt);
const hint = (t) => el('p', { class: 'dl-form__hint', text: t });

// ------------------------------------------------------------------ forwarded ports

const BINDS = [['127.0.0.1', '127.0.0.1: this host only'], ['0.0.0.0', '0.0.0.0: every interface (the network reaches it)']];

export function vmPortsPanel(id, vmByID, refresh) {
  const g = grid('Forwarded ports', [{ label: 'Host address' }, { label: 'Host port', cls: 'num' }, { label: 'Guest port', cls: 'num' }, { label: 'Protocol' }, { label: 'Comment' }, { label: 'Actions' }]);
  const f = {
    host: num({ min: 1, max: 65535, required: true, placeholder: 'e.g. 2222', 'aria-label': 'Host port' }),
    guest: num({ min: 1, max: 65535, placeholder: 'e.g. 22', 'aria-label': 'Guest port' }),
    proto: select([['tcp', 'TCP'], ['udp', 'UDP']], { 'aria-label': 'Protocol' }),
    bind: select(BINDS, { 'aria-label': 'Host address' }),
    comment: text({ class: 'dl-field', placeholder: 'what it is for', maxLength: 200, 'aria-label': 'Comment' }),
  };
  const add = el('button', { class: 'dl-btn' }, icon('start'), 'Forward');
  const form = el('form', { class: 'dl-toolbar' }, el('span', { text: 'Host port' }), f.host, el('span', { text: '→ guest port' }), f.guest, f.proto, f.bind, f.comment, add);
  const note = hint('');
  const current = () => (vmByID(id)?.ports ?? []).map((p) => ({ ...p }));
  const save = async (ports, what) => {
    const v = vmByID(id);
    for (const b of [add, ...g.tbody.querySelectorAll('button')]) b.disabled = true;
    try {
      const done = await whileStopped(v, what, () => callTool('vm_ports', { vm_id: id, ports }));
      if (done) message('info', `${what}: done.`);
    } catch (e) { message('error', `${what}: ${e.message}`); }
    await refresh();
    load();
  };
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const host = Number(f.host.value);
    const p = { host_port: host, guest_port: Number(f.guest.value) || host, proto: f.proto.value, bind: f.bind.value, comment: f.comment.value };
    save([...current(), p], `Forward ${p.bind}:${p.host_port} to guest port ${p.guest_port}/${p.proto}`).then(() => { form.reset(); });
  });
  const load = () => {
    const v = vmByID(id);
    const ports = v?.ports ?? [];
    const off = v?.network === 'none';
    add.disabled = off;
    note.textContent = off ? 'The VM has no network: choose nat or isolated above to forward ports.'
      : 'Docker publishes these on the host; the VM\'s container forwards them to the guest. Changing them restarts the VM. The Firewall tab filters what comes in.';
    g.tbody.replaceChildren(...(ports.length ? ports.map((p, i) => {
      const del = btn('trash', 'Remove', { class: 'dl-btn dl-btn--small dl-btn--danger' });
      del.addEventListener('click', () => save(current().filter((_, j) => j !== i), `Stop forwarding port ${p.host_port}`));
      return el('tr', {},
        cell('Host address', p.bind, 'mono'), cell('Host port', String(p.host_port), 'num'), cell('Guest port', String(p.guest_port), 'num'),
        cell('Protocol', p.proto.toUpperCase()), cell('Comment', p.comment || '', 'wrap muted'), cell('Actions', del));
    }) : [emptyRow(g, 'No forwarded ports.')]));
    g.foot.replaceChildren(el('span', { text: showing(ports.length) }));
  };
  const root = el('div', {}, el('h2', { class: 'dl-subhead', text: 'Forwarded ports' }), note, g.wrap, g.foot, form);
  return { root, load };
}

// ------------------------------------------------------------------ firewall

const DIRS = [['in', 'In (to the guest)'], ['out', 'Out (from the guest)']];
const ACTIONS = [['accept', 'Accept'], ['drop', 'Drop'], ['reject', 'Reject']];
const PROTOS = [['', 'Any'], ['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP (ping)']];

export function vmFirewallPanel(id, vmByID) {
  const f = {
    enabled: box(false),
    in: select([['drop', 'Drop: only what a rule accepts'], ['accept', 'Accept: all but what a rule blocks']]),
    out: select([['accept', 'Accept: all but what a rule blocks'], ['drop', 'Drop: only what a rule accepts']]),
  };
  const state = el('span');
  const saveBtn = el('button', { class: 'dl-btn dl-btn--primary' }, icon('disk'), 'Save firewall');
  const revert = btn('refresh', 'Revert');
  let rules = [];
  let dirty = false;
  const g = grid('Rules', [{ label: '#', cls: 'num' }, { label: 'Direction' }, { label: 'Action' }, { label: 'Protocol' }, { label: 'Port' }, { label: 'Remote address' }, { label: 'Comment' }, { label: 'Actions' }]);
  const r = {
    dir: select(DIRS, { 'aria-label': 'Direction' }),
    action: select(ACTIONS, { 'aria-label': 'Action' }),
    proto: select(PROTOS, { 'aria-label': 'Protocol' }),
    port: text({ class: 'dl-field dl-field--num', placeholder: 'port or 80-90', pattern: '\\d{1,5}([-:]\\d{1,5})?', 'aria-label': 'Port' }),
    cidr: text({ class: 'dl-field', placeholder: 'any, or 203.0.113.0/24', 'aria-label': 'Remote address or network' }),
    comment: text({ class: 'dl-field', placeholder: 'comment', maxLength: 200, 'aria-label': 'Comment' }),
  };
  const addBtn = el('button', { class: 'dl-btn' }, icon('start'), 'Add rule');
  const addForm = el('form', { class: 'dl-toolbar' }, r.dir, r.action, r.proto, r.port, r.cidr, r.comment, addBtn);
  const syncPort = () => { r.port.disabled = !['tcp', 'udp'].includes(r.proto.value); if (r.port.disabled) r.port.value = ''; };
  r.proto.addEventListener('change', syncPort);
  syncPort();
  const markDirty = () => { dirty = true; state.replaceChildren(status('not saved', 'orange')); };

  const renderRules = () => {
    g.tbody.replaceChildren(...(rules.length ? rules.map((x, i) => {
      const up = btn(null, '↑', { disabled: i === 0, 'aria-label': `Move rule ${i + 1} up`, title: 'Move up' });
      const down = btn(null, '↓', { disabled: i === rules.length - 1, 'aria-label': `Move rule ${i + 1} down`, title: 'Move down' });
      const del = btn('trash', 'Delete', { class: 'dl-btn dl-btn--small dl-btn--danger' });
      up.addEventListener('click', () => { [rules[i - 1], rules[i]] = [rules[i], rules[i - 1]]; markDirty(); renderRules(); });
      down.addEventListener('click', () => { [rules[i + 1], rules[i]] = [rules[i], rules[i + 1]]; markDirty(); renderRules(); });
      del.addEventListener('click', () => { rules.splice(i, 1); markDirty(); renderRules(); });
      return el('tr', {},
        cell('#', String(i + 1), 'num'), cell('Direction', x.dir === 'in' ? 'in' : 'out'),
        cell('Action', status(x.action, x.action === 'accept' ? 'green' : 'red')),
        cell('Protocol', x.proto ? x.proto.toUpperCase() : 'any'), cell('Port', x.port || 'any', 'mono'),
        cell('Remote address', x.cidr || 'any', 'mono'), cell('Comment', x.comment || '', 'wrap muted'),
        cell('Actions', el('span', { class: 'dl-actions' }, up, down, del)));
    }) : [emptyRow(g, 'No rules: the policies decide.')]));
    g.foot.replaceChildren(el('span', { text: `${showing(rules.length)} · the first matching rule decides; replies to allowed traffic always pass` }));
  };
  addForm.addEventListener('submit', (e) => {
    e.preventDefault();
    rules.push({ dir: r.dir.value, action: r.action.value, proto: r.proto.value, port: r.port.value.trim(), cidr: r.cidr.value.trim(), comment: r.comment.value.trim() });
    r.port.value = ''; r.cidr.value = ''; r.comment.value = '';
    markDirty();
    renderRules();
  });
  for (const x of [f.enabled, f.in, f.out]) x.addEventListener('change', markDirty);

  const show = (st) => {
    f.enabled.checked = st.enabled;
    f.in.value = st.in || 'drop';
    f.out.value = st.out || 'accept';
    rules = (st.rules ?? []).map((x) => ({ ...x }));
    dirty = false;
    state.replaceChildren(st.error ? status(`not applied: ${st.error}`, 'red')
      : st.applied ? status(st.enabled ? 'on, applied' : 'off', st.enabled ? 'green' : 'gray')
        : status(st.note || (st.enabled ? 'on' : 'off'), 'gray'));
    renderRules();
  };
  const load = async () => {
    if (dirty) return;
    try { show(await callTool('vm_firewall', { vm_id: id })); } catch (e) { state.replaceChildren(status(e.message, 'red')); }
  };
  revert.addEventListener('click', () => { dirty = false; load(); });
  const form = el('form', { class: 'dl-form dl-form--compact' },
    check('Firewall on', f.enabled, 'Off: nothing is filtered.'),
    row('Incoming', f.in, 'Traffic to the guest (forwarded ports, other containers) that no rule matches.'),
    row('Outgoing', f.out, 'Traffic from the guest that no rule matches. Dropped outgoing traffic is refused at once, so the guest does not hang.'),
    el('div', { class: 'dl-form__row' }, el('span', { class: 'dl-form__label', text: 'State' }), el('div', {}, state)));
  const save = async (e) => {
    e?.preventDefault();
    const v = vmByID(id);
    if (v?.network === 'none') { message('error', 'The VM has no network.'); return; }
    if (f.enabled.checked && f.in.value === 'drop' && !rules.some((x) => x.dir === 'in' && x.action === 'accept')
      && (v?.ports ?? []).length && !(await confirmDialog('Firewall', 'Incoming traffic is dropped and no rule accepts any: the forwarded ports stop working. Save anyway?', 'Save'))) return;
    saveBtn.disabled = true;
    try {
      show(await callTool('vm_firewall', { vm_id: id, enabled: f.enabled.checked, in: f.in.value, out: f.out.value, rules }));
      message('info', 'Firewall saved.');
    } catch (err) { message('error', `Firewall: ${err.message}`); }
    saveBtn.disabled = false;
  };
  form.addEventListener('submit', save);
  saveBtn.addEventListener('click', save);
  const root = el('div', {},
    el('h2', { class: 'dl-subhead', text: 'Firewall' }), form,
    el('h2', { class: 'dl-subhead', text: 'Rules' }), g.wrap, g.foot, addForm,
    el('div', { class: 'dl-toolbar' }, saveBtn, revert, el('span', { class: 'dl-form__hint', text: 'Rules apply at once, also while the VM runs.' })));
  renderRules();
  return { root, load };
}

// ------------------------------------------------------------------ cloud-init

const lines = (s) => s.split('\n').map((x) => x.trim()).filter(Boolean);

export function vmCloudInitPanel(id, vmByID, refresh) {
  const f = {
    user: text({ class: 'dl-field dl-field--mid', pattern: '[a-z_][a-z0-9_\\-]{0,31}', placeholder: 'e.g. dev' }),
    password: el('input', { class: 'dl-field dl-field--mid', type: 'password', autocomplete: 'new-password', maxLength: 128 }),
    keys: el('textarea', { class: 'dl-field dl-field--wide', rows: 3, spellcheck: false, placeholder: 'ssh-ed25519 AAAA… one per line' }),
    hostname: text({ class: 'dl-field dl-field--mid', pattern: '[A-Za-z0-9]([A-Za-z0-9\\-]{0,61}[A-Za-z0-9])?', placeholder: 'default: the VM\'s name' }),
    packages: text({ placeholder: 'e.g. build-essential git' }),
    runcmd: el('textarea', { class: 'dl-field dl-field--wide', rows: 3, spellcheck: false, placeholder: 'one shell command per line, run as root' }),
    agent: box(true),
    userData: el('textarea', { class: 'dl-field dl-field--wide', rows: 8, spellcheck: false, placeholder: '#cloud-config\n…' }),
  };
  const stateLine = el('p', { class: 'dl-form__hint' });
  const save = el('button', { class: 'dl-btn dl-btn--primary' }, icon('disk'), 'Save');
  const remove = btn('trash', 'Remove cloud-init', { class: 'dl-btn dl-btn--danger' });
  const form = el('form', { class: 'dl-form dl-form--compact' },
    row('User', f.user, 'Created with sudo (no password needed for sudo).'),
    row('Password', f.password, 'For the console and SSH. Empty: SSH keys only (kept as it is when the user has one).'),
    row('SSH keys', f.keys),
    row('Hostname', f.hostname),
    row('Packages', f.packages, 'Installed on first boot: the VM needs a network (nat).'),
    row('Commands', f.runcmd),
    check('Guest agent', f.agent, 'Install and start qemu-guest-agent: guest_exec, the guest\'s addresses, clean shutdown.'),
    el('div', { class: 'dl-form__row' }, el('span'), el('details', {}, el('summary', { text: 'Custom user-data (replaces the fields above)' }), f.userData)),
    el('div', { class: 'dl-form__actions' }, save, remove));
  let had = null;
  const load = () => {
    const v = vmByID(id);
    if (!v) return;
    const c = v.cloud_init;
    had = c ?? null;
    f.user.value = c?.user ?? '';
    f.password.value = '';
    f.password.placeholder = c?.password ? '(unchanged)' : '';
    f.keys.value = (c?.ssh_keys ?? []).join('\n');
    f.hostname.value = c?.hostname ?? '';
    f.packages.value = (c?.packages ?? []).join(' ');
    f.runcmd.value = (c?.runcmd ?? []).join('\n');
    f.agent.checked = c?.agent !== false;
    f.userData.value = c?.user_data ?? '';
    remove.disabled = !c;
    const linux = (v.os || 'linux') === 'linux';
    save.disabled = !linux || v.stealth;
    stateLine.textContent = !linux ? 'cloud-init is for Linux cloud images (Storage → Images → Import from URL).'
      : v.stealth ? 'Not on a stealth VM: the seed is a virtio disk.'
        : c ? 'Configured: cloud-init in the guest applies it at boot (again whenever it changes). Saving restarts a running VM.'
          : 'For Linux cloud images (Storage → Images → Import from URL): the guest\'s cloud-init reads a seed disk qfa attaches.';
  };
  const run = async (what, args) => {
    const v = vmByID(id);
    save.disabled = remove.disabled = true;
    try {
      const done = await whileStopped(v, what, () => callTool('vm_cloudinit', { vm_id: id, ...args }));
      if (done) message('info', `${what}: done.`);
    } catch (e) { message('error', `${what}: ${e.message}`); }
    await refresh();
    load();
  };
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const pkgs = f.packages.value.split(/[\s,]+/).filter(Boolean);
    const config = {
      user: f.user.value.trim() || undefined, password: f.password.value || had?.password || undefined,
      ssh_keys: lines(f.keys.value), hostname: f.hostname.value.trim() || undefined, packages: pkgs, runcmd: lines(f.runcmd.value),
      agent: f.agent.checked, user_data: f.userData.value.trim() ? f.userData.value : undefined,
    };
    run('Configure cloud-init', { config });
  });
  remove.addEventListener('click', async () => {
    if (await confirmDialog('Cloud-init', 'Remove the VM\'s cloud-init seed? What it did in the guest stays.', 'Remove')) run('Remove cloud-init', { remove: true });
  });
  const root = el('div', {}, el('h2', { class: 'dl-subhead', text: 'Cloud-Init' }), stateLine, form);
  return { root, load };
}

// ------------------------------------------------------------------ Network page

export function networkPage(box0) {
  const head = pageHead('Network', 'Every VM\'s network from the host: its mode, addresses, forwarded ports and firewall. A VM\'s Network and Firewall tabs change them.');
  const g = grid('VM networks', [{ label: 'VM' }, { label: 'State' }, { label: 'Mode' }, { label: 'Container address' }, { label: 'Guest addresses' },
    { label: 'MAC' }, { label: 'Forwarded ports' }, { label: 'Firewall' }], { tall: true });
  const r = btn('refresh', 'Refresh');
  const load = async () => {
    r.disabled = true;
    let vms;
    try { vms = (await callTool('network_status', {})).vms ?? []; } catch (e) {
      g.tbody.replaceChildren(emptyRow(g, `Cannot read the network: ${e.message}`));
      r.disabled = false;
      return;
    }
    g.tbody.replaceChildren(...(vms.length ? vms.map((v) => {
      const nics = v.nics ?? [];
      const ips = nics.flatMap((n) => n.ips ?? []);
      const fw = v.firewall ?? {};
      const fwState = v.mode === 'none' ? '—'
        : fw.error ? status(`error: ${fw.error}`, 'red')
          : fw.enabled ? status(`on · in ${fw.in}, out ${fw.out} · ${fw.rules} rule${fw.rules === 1 ? '' : 's'}${fw.applied || v.state !== 'running' ? '' : ` · ${fw.note || 'not applied'}`}`, fw.applied || v.state !== 'running' ? 'green' : 'orange')
            : status('off', 'gray');
      return el('tr', {},
        cell('VM', el('a', { href: `#vm=${encodeURIComponent(v.id)}`, text: v.name || v.id })),
        cell('State', status(v.state)),
        cell('Mode', v.mode),
        cell('Container address', v.container_ip || '—', 'mono'),
        cell('Guest addresses', ips.length ? ips.join(', ') : (v.state === 'running' && v.mode !== 'none' ? (v.guest_agent ? 'none yet' : 'no guest agent') : '—'), 'mono wrap'),
        cell('MAC', nics.map((n) => n.mac).join(', ') || '—', 'mono'),
        cell('Forwarded ports', (v.ports ?? []).map((p) => `${p.bind}:${p.host_port} → ${p.guest_port}/${p.proto}`).join(', ') || '—', 'mono wrap'),
        cell('Firewall', fwState));
    }) : [emptyRow(g, 'No VMs.')]));
    g.foot.replaceChildren(el('span', { text: showing(vms.length) }));
    r.disabled = false;
  };
  r.addEventListener('click', load);
  const s = section('VM networks', { flush: true });
  s.body.append(el('div', { class: 'dl-panelbar' }, r,
    el('span', { class: 'dl-note', text: 'Guest addresses come from the guest agent. Modes: none (no network), nat (outbound access), isolated (internet only: no host, no local networks).' })), g.wrap, g.foot);
  box0.append(head.root, s.root);
  load();
  let last = Date.now();
  return { key: 'network', update: () => { if (Date.now() - last > 15000 && !document.hidden) { last = Date.now(); load(); } } };
}

// ------------------------------------------------------------------ a VM's permissions

// vmAccessPanel: who may use the VM (access control on), as Proxmox's
// VM → Permissions: its owner and the users it is shared with.
export function vmAccessPanel(id, vmByID, me) {
  const g = grid('Permissions', [{ label: 'User' }, { label: 'Role on this VM' }, { label: 'Actions' }]);
  const user = text({ class: 'dl-field dl-field--mid', required: true, pattern: '[a-z][a-z0-9._\\-]{0,31}', placeholder: 'user name', 'aria-label': 'User to share with', autocapitalize: 'none' });
  const role = select([['operator', 'operator: uses it'], ['viewer', 'viewer: looks only']], { 'aria-label': 'Role on this VM' });
  const add = el('button', { class: 'dl-btn' }, icon('start'), 'Share');
  const form = el('form', { class: 'dl-toolbar' }, el('span', { text: 'Share with' }), user, role, add);
  const owner = text({ class: 'dl-field dl-field--mid', pattern: '[a-z][a-z0-9._\\-]{0,31}', 'aria-label': 'Owner', autocapitalize: 'none' });
  const give = el('button', { class: 'dl-btn' }, 'Give');
  const ownerForm = el('form', { class: 'dl-toolbar' }, el('span', { text: 'Owner' }), owner, give);
  const note = hint('');
  const call = async (args, done) => {
    try { await callTool('vm_access', { vm_id: id, ...args }); message('info', done); } catch (e) { message('error', e.message); }
    load();
  };
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const u = user.value.trim();
    call({ shares: { [u]: role.value } }, `Shared with ${u} (${role.value}).`).then(() => { user.value = ''; });
  });
  ownerForm.addEventListener('submit', (e) => {
    e.preventDefault();
    call({ owner: owner.value.trim() }, owner.value.trim() ? `The VM is ${owner.value.trim()}'s.` : 'The VM has no owner.');
  });
  const load = async () => {
    let a;
    try { a = await callTool('vm_access', { vm_id: id }); } catch (e) {
      g.tbody.replaceChildren(emptyRow(g, e.message));
      form.hidden = ownerForm.hidden = true;
      return;
    }
    const mine = me.role === 'admin' || a.owner === me.user;
    form.hidden = !mine;
    ownerForm.hidden = me.role !== 'admin';
    owner.value = a.owner ?? '';
    const rows = [el('tr', {}, cell('User', el('strong', { text: a.owner || '(none)' })), cell('Role on this VM', status('owner', 'blue')), cell('Actions', ''))];
    for (const [u, r] of Object.entries(a.shares ?? {}).sort()) {
      const un = btn('trash', 'Unshare', { disabled: !mine });
      un.addEventListener('click', () => call({ shares: { [u]: '' } }, `${u} no longer has the VM.`));
      rows.push(el('tr', {}, cell('User', u), cell('Role on this VM', status(r, r === 'operator' ? 'green' : 'gray')), cell('Actions', un)));
    }
    g.tbody.replaceChildren(...rows);
    note.textContent = 'A VM belongs to the user who made it. Operators and viewers see and use only their VMs and those shared with them (a share gives at most the user\'s own role); admins, and users set to every VM, all of them.';
  };
  return { root: el('div', {}, note, g.wrap, form, ownerForm), load };
}
