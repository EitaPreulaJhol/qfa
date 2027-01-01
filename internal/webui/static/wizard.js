// The New VM wizard: one step at a
// time (General, OS, System, Hardware, Network, Cloud-Init, Confirm), with
// the common settings only unless Advanced is checked. A VM comes from an
// image, from an installation ISO (installed, saved as an image, then a VM
// made from it) or, in advanced mode, from a setup profile. Everything ends
// in one vm_create call, shown on the Confirm step.

import { el, icon, fmtBytes, status, message, pageHead, grid, cell, emptyRow, showing, confirmDialog } from './kit.js';
import { callTool } from './tools.js';

let seq = 0;
const nid = (p) => `${p}-${++seq}`;
const ADV_KEY = 'qfa.wizard.advanced';

// ------------------------------------------------------------------ fields

function row(label, input, hint, { adv } = {}) {
  if (!input.id) input.id = nid('wz');
  const r = el('div', { class: `dl-form__row${adv ? ' wz-adv' : ''}` },
    el('label', { for: input.id, class: 'dl-form__label', text: label }),
    el('div', {}, input, hint ? el('span', { class: 'dl-form__hint', text: hint }) : null));
  return r;
}
function check(label, input, hint, { adv } = {}) {
  if (!input.id) input.id = nid('wz');
  return el('div', { class: `dl-form__row dl-form__row--check${adv ? ' wz-adv' : ''}` }, el('span'),
    el('div', {}, el('label', { for: input.id }, input, ' ', label), hint ? el('span', { class: 'dl-form__hint', text: hint }) : null));
}
const text = (props = {}) => el('input', { class: 'dl-field dl-field--mid', autocomplete: 'off', spellcheck: 'false', ...props });
const num = (props = {}) => el('input', { class: 'dl-field dl-field--num', type: 'number', step: 1, ...props });
const select = (options, props = {}) => el('select', { class: 'dl-field', ...props },
  ...options.map(([value, label]) => el('option', { value, text: label ?? value })));
const fill = (sel, options) => sel.replaceChildren(...options.map(([value, label]) => el('option', { value, text: label ?? value })));
const box = (on) => el('input', { type: 'checkbox', checked: Boolean(on) });
const area = (props = {}) => el('textarea', { class: 'dl-field dl-field--wide', rows: 3, spellcheck: 'false', ...props });
const hint = (t, props = {}) => el('p', { class: 'dl-form__hint', text: t, ...props });
const radio = (name, value, label, desc, { adv } = {}) => {
  const input = el('input', { type: 'radio', name, value, id: nid('wz') });
  return { input, root: el('label', { class: `wz-choice${adv ? ' wz-adv' : ''}`, for: input.id }, input,
    el('span', {}, el('strong', { text: label }), el('span', { class: 'dl-form__hint', text: desc }))) };
};
const lines = (s) => s.split('\n').map((x) => x.trim()).filter(Boolean);

const NETWORKS = [
  ['none', 'None: no network at all'],
  ['isolated', 'Isolated: internet only (no host, no local networks)'],
  ['nat', 'NAT: full outbound access, the host\'s network included'],
];

// free: what the host's limits leave (from the overview's system status).
function free(sys) {
  const s = sys ?? {};
  return {
    ramGiB: s.max_ram_mib ? Math.max(0, Math.floor((s.max_ram_mib - (s.running_ram_mib ?? 0)) / 1024)) : null,
    cpus: s.max_cpus ? Math.max(0, s.max_cpus - (s.running_cpus ?? 0)) : null,
    diskGiB: s.disk_free_bytes != null ? Math.max(0, Math.floor(s.disk_free_bytes / 2 ** 30) - (s.min_free_gib ?? 0)) : null,
  };
}
const fit = (want, have, floor = 1) => (have == null ? want : Math.max(Math.min(want, have), floor));

// ------------------------------------------------------------------ page

export function newVMPage(root, { overview, go }) {
  const head = pageHead('New VM: all options', 'Step by step: what the VM is made from, then its hardware, network and first boot. The Confirm step shows everything before anything is created. Advanced shows the rarer settings.');
  const wz = wizard(overview, go);
  root.append(head.root, wz.root);
  wz.load();
  return { key: 'new', update: (o) => wz.setSystem(o?.system), cleanup: wz.cleanup };
}

function wizard(overview, go) {
  let sys = overview()?.system;
  let images = [];
  let isos = [];
  let cpus = [];
  let profiles = [];
  let builds = [];
  let isoTimer = 0;
  let ports = []; // [{host_port, guest_port}]

  // ---------------------------------------------------------------- General
  const g = {
    name: text({ placeholder: 'e.g. web-test', maxLength: 64 }),
    ttl: select([]),
    profile: select([]),
  };
  const src = {
    image: radio('wz-source', 'image', 'From an image', 'A ready disk (vm_list_images): the VM boots it at once.'),
    iso: radio('wz-source', 'iso', 'Install from an ISO', 'Installs an operating system from an installation ISO, saves the disk as an image, then makes the VM from it.'),
    profile: radio('wz-source', 'profile', 'A setup profile', 'A standard setup (vm_profiles): image, kernel, network, debugger VM and a clean snapshot, in one go.', { adv: true }),
  };
  src.image.input.checked = true;
  const source = () => [src.image, src.iso, src.profile].find((r) => r.input.checked)?.input.value ?? 'image';
  const profRow = row('Profile', g.profile, null);
  const profDesc = hint('');
  const general = el('div', { class: 'dl-form dl-form--compact' },
    row('Name', g.name, 'A label for people; the VM also gets a short id.'),
    el('div', { class: 'dl-form__row' }, el('span', { class: 'dl-form__label', text: 'Made from' }),
      el('div', { class: 'wz-choices', role: 'radiogroup', 'aria-label': 'Made from' }, src.image.root, src.iso.root, src.profile.root)),
    profRow, el('div', { class: 'dl-form__row' }, el('span'), profDesc),
    row('Lifetime', g.ttl, 'An expired VM is stopped, then destroyed. It can be extended later.'));

  // ---------------------------------------------------------------- OS
  const o = {
    image: select([]),
    // ISO install
    os: select([['windows', 'Windows: unattended install'], ['linux', 'Linux: install through the display'], ['other', 'Other: install through the display']]),
    imageName: text({ pattern: '[a-z0-9][a-z0-9._\\-]{0,62}', placeholder: 'e.g. ubuntu-24.04', title: 'lowercase letters, digits, . _ -' }),
    password: text({ type: 'password', placeholder: 'admin', autocomplete: 'new-password' }),
    user: text({ placeholder: 'Docker' }),
    agent: box(true),
    debug: box(false),
    debuggers: box(false),
    target: box(true),
  };
  const imgInfo = el('div', { class: 'wz-info' });
  const imageBlock = el('div', { class: 'dl-form dl-form--compact' }, row('Image', o.image), el('div', { class: 'dl-form__row' }, el('span'), imgInfo));

  // the ISO store
  const file = el('input', { type: 'file', accept: '.iso,application/x-iso9660-image', 'aria-label': 'ISO file' });
  const upload = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, icon('start'), 'Upload');
  const progress = el('progress', { max: 1, value: 0, hidden: true });
  const isoURL = text({ type: 'url', placeholder: 'https://…/something.iso', 'aria-label': 'ISO URL' });
  const fetchBtn = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, icon('refresh'), 'Download');
  const ig = grid('Installation ISOs', [{ label: 'Use' }, { label: 'Name' }, { label: 'Detected' }, { label: 'Size', cls: 'num' }, { label: 'Actions' }]);
  let isoPick = '';
  const isoNotes = el('div');
  const winRows = [
    row('Admin password', o.password, 'The local administrator\'s (default admin).'),
    row('Admin user', o.user, null, { adv: true }),
    check('Guest tools and agent (guest_exec, files, clean shutdown)', o.agent),
    check('Debugging: test signing, kernel debugging on COM2, kernel dumps, no updates', o.debug, null, { adv: true }),
    check('Debugging Tools for Windows (kd.exe): the image can be a debugger VM (needs network)', o.debuggers, null, { adv: true }),
  ];
  const isoForm = el('div', { class: 'dl-form dl-form--compact' }, isoNotes,
    row('Install', o.os, 'Detected from the ISO.'),
    row('Image name', o.imageName, 'The installed disk is saved as this image; more VMs can be made from it.'),
    ...winRows,
    check('Then create the VM from the image (and remove the install VM)', o.target, 'Off: only the image is made.'));
  const isoBlock = el('div', {},
    el('div', { class: 'dl-toolbar' }, el('label', {}, 'Upload an ISO: ', file), upload, progress, el('label', {}, 'or download one: ', isoURL), fetchBtn),
    ig.wrap, ig.foot, isoForm);
  const osStep = el('div', {}, imageBlock, isoBlock);

  // ---------------------------------------------------------------- System
  const s = {
    stealth: box(false),
    cpu: select([['', 'host']]),
    secure: select([['', 'default (Windows: on, Linux: off)'], ['true', 'on'], ['false', 'off']]),
    vbs: box(false),
    nohv: box(false),
    kernel: select([['', "the image's own kernel"]]),
    qemu: select([['', "qfa's QEMU"]]),
  };
  const sysDefaults = hint('Machine: q35 with UEFI, the host\'s CPU, virtio disk and network. Advanced shows the CPU profile, kernel and QEMU choices.', { class: 'dl-form__hint wz-basic' });
  const stealthRows = [row('CPU profile', s.cpu, 'The real processor the guest sees; stealth VMs default to one at the host\'s clock.', { adv: true }),
    row('Secure Boot', s.secure, 'OEM and Microsoft keys enrolled.', { adv: true })];
  const sysWin = [check('VBS: let Windows run its hypervisor (Secure Kernel, HVCI)', s.vbs, 'The guest is slower.', { adv: true }),
    check('No Hyper-V enlightenments (needed for a KDNET target)', s.nohv, null, { adv: true })];
  const sysLin = [row('Kernel', s.kernel, 'Boot a kernel built by build_linux_kernel instead of the image\'s.', { adv: true })];
  const stealthRow = check('Stealth: hide that the guest is a VM', s.stealth, 'A real CPU, an OEM machine of its era, no virtio ids. For malware analysis and anti-VM checks.');
  const systemStep = el('div', { class: 'dl-form dl-form--compact' }, sysDefaults,
    stealthRow,
    ...stealthRows, ...sysWin, ...sysLin,
    row('QEMU build', s.qemu, 'Run the VM on a build_qemu build.', { adv: true }));

  // ---------------------------------------------------------------- Hardware
  const h = {
    cpus: num({ min: 1, max: 64, required: true }),
    ram: num({ min: 1, max: 512, required: true }),
    disk: num({ min: 1, max: 4096 }),
  };
  const freeHint = hint('');
  const diskHint = hint('');
  const diskHintRow = el('div', { class: 'dl-form__row' }, el('span'), diskHint);
  const hwStep = el('div', { class: 'dl-form dl-form--compact' }, freeHint,
    row('vCPUs', h.cpus),
    row('Memory (GiB)', h.ram),
    row('Disk (GiB)', h.disk), diskHintRow);

  // ---------------------------------------------------------------- Network
  const n = {
    mode: select(NETWORKS),
    installNet: select(NETWORKS),
    firewall: box(false),
    host: num({ min: 1, max: 65535, placeholder: 'host', 'aria-label': 'Host port' }),
    guest: num({ min: 1, max: 65535, placeholder: 'guest', 'aria-label': 'Guest port' }),
  };
  const addPort = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, icon('start'), 'Add');
  const portList = el('ul', { class: 'wz-ports' });
  const renderPorts = () => portList.replaceChildren(...ports.map((p, i) => {
    const del = el('button', { type: 'button', class: 'dl-btn dl-btn--small', 'aria-label': `Remove port ${p.host_port}` }, icon('trash'), 'Remove');
    del.addEventListener('click', () => { ports.splice(i, 1); renderPorts(); });
    return el('li', {}, el('span', { class: 'mono', text: `127.0.0.1:${p.host_port} → guest ${p.guest_port}/tcp` }), ' ', del);
  }));
  addPort.addEventListener('click', () => {
    const hp = Number(n.host.value);
    const gp = Number(n.guest.value) || hp;
    if (!hp) { n.host.focus(); return; }
    if (ports.some((p) => p.host_port === hp)) { message('warning', `Host port ${hp} is already in the list.`); return; }
    ports.push({ host_port: hp, guest_port: gp });
    n.host.value = '';
    n.guest.value = '';
    renderPorts();
  });
  const netRows = [
    check('Firewall: block incoming traffic (rules can open ports later, in the VM\'s Firewall tab)', n.firewall),
    el('div', { class: 'dl-form__row' }, el('span', { class: 'dl-form__label', text: 'Forwarded ports' }),
      el('div', {}, el('span', { class: 'dl-toolbar wz-inline' }, n.host, el('span', { text: '→' }), n.guest, addPort), portList,
        el('span', { class: 'dl-form__hint', text: 'This host\'s port to the guest\'s, e.g. 2222 → 22 for SSH. Only this host reaches them; the Network tab changes that.' }))),
  ];
  const installNetRow = row('Network during the install', n.installNet, 'Windows needs one for the debugging tools.', { adv: true });
  const netStep = el('div', { class: 'dl-form dl-form--compact' }, row('Network', n.mode), ...netRows, installNetRow);

  // ---------------------------------------------------------------- Cloud-Init
  const c = {
    on: box(true),
    user: text({ value: 'qfa', pattern: '[a-z_][a-z0-9_\\-]{0,31}' }),
    password: text({ type: 'password', autocomplete: 'new-password', maxLength: 128 }),
    keys: area({ placeholder: 'ssh-ed25519 AAAA… one per line' }),
    hostname: text({ placeholder: 'default: the VM\'s name' }),
    packages: text({ placeholder: 'e.g. curl git build-essential' }),
    runcmd: area({ placeholder: 'one shell command per line, run as root' }),
    agent: box(true),
  };
  const ciRows = [
    row('User', c.user, 'Created with sudo.'),
    row('Password', c.password, 'For the console and SSH. Empty: SSH keys only.'),
    row('SSH keys', c.keys),
    row('Hostname', c.hostname, null, { adv: true }),
    row('Packages', c.packages, 'Installed on the first boot (needs a network).', { adv: true }),
    row('Commands', c.runcmd, null, { adv: true }),
    check('Install the guest agent (guest_exec, the guest\'s addresses)', c.agent, null, { adv: true }),
  ];
  const ciNote = hint('');
  const ciStep = el('div', { class: 'dl-form dl-form--compact' },
    check('Configure the first boot with cloud-init', c.on, null), ciNote, ...ciRows);

  // ---------------------------------------------------------------- Confirm
  const summary = el('dl', { class: 'wz-summary' });
  const callView = el('pre', { class: 'wz-call mono' });
  const confirmStep = el('div', {}, summary,
    el('details', { class: 'wz-adv' }, el('summary', { text: 'As an MCP call (vm_create)' }), callView),
    hint('', { class: 'dl-form__hint wz-after' }));

  // ---------------------------------------------------------------- steps
  const STEPS = [
    { id: 'general', label: 'General', body: general },
    { id: 'os', label: 'OS', body: osStep },
    { id: 'system', label: 'System', body: systemStep },
    { id: 'hardware', label: 'Hardware', body: hwStep },
    { id: 'network', label: 'Network', body: netStep },
    { id: 'cloudinit', label: 'Cloud-Init', body: ciStep },
    { id: 'confirm', label: 'Confirm', body: confirmStep },
  ];
  const list = el('div', { class: 'dl-tabs__list wz-steps', role: 'tablist', 'aria-label': 'Steps' });
  const panels = el('div', { class: 'dl-tabs__panels' });
  for (const st of STEPS) {
    st.tab = el('button', { type: 'button', role: 'tab', class: 'dl-tabs__tab', id: nid('wzt'), 'aria-selected': 'false' }, el('span', { text: st.label }));
    st.panel = el('div', { role: 'tabpanel', class: 'dl-tabs__panel dl-tabs__panel--pad wz-panel', 'aria-labelledby': st.tab.id, hidden: true }, st.body);
    st.tab.addEventListener('click', () => show(st.id));
    list.append(st.tab);
    panels.append(st.panel);
  }
  const adv = el('input', { type: 'checkbox', id: nid('wz') });
  try { adv.checked = localStorage.getItem(ADV_KEY) === '1'; } catch { /* default off */ }
  const back = el('button', { type: 'button', class: 'dl-btn' }, 'Back');
  const next = el('button', { type: 'button', class: 'dl-btn dl-btn--primary' }, 'Next');
  const finish = el('button', { type: 'button', class: 'dl-btn dl-btn--primary' }, icon('start'), 'Create');
  const foot = el('div', { class: 'wz-foot' },
    el('label', { for: adv.id, class: 'wz-advanced' }, adv, ' Advanced'),
    el('span', { class: 'wz-foot__spacer' }), back, next, finish);
  const root = el('div', { class: 'dl-tabs wz' }, list, panels, foot);
  root.classList.toggle('is-advanced', adv.checked);

  let current = 'general';
  let reached = 0; // the furthest step index visited
  const visible = () => STEPS.filter((st) => !st.tab.hidden);
  const idx = (id) => visible().findIndex((st) => st.id === id);

  const img = () => images.find((i) => i.name === o.image.value);
  const iso = () => isos.find((i) => i.name === isoPick);
  const prof = () => profiles.find((p) => p.name === g.profile.value);
  const isWin = () => (source() === 'iso' ? o.os.value === 'windows' : source() === 'profile' ? prof()?.os === 'windows' : img()?.os === 'windows');
  // Cloud-init: for cloud images; after an ISO install (advanced), when the
  // installed system has cloud-init (Ubuntu Server does, Debian's netinst not).
  const cloud = () => (source() === 'image' ? img()?.os === 'linux' && img()?.cloud_init && !s.stealth.checked
    : source() === 'iso' && o.os.value === 'linux' && o.target.checked && adv.checked);

  // What this host's runtime cannot do is not offered (macOS: no VM
  // container, so no isolated network, firewall, stealth nor Windows).
  const hostRT = () => sys?.host_runtime ?? { firewall: true, stealth: true, windows: true };
  const setNetworks = () => {
    const ok = hostRT().networks;
    if (!ok) return;
    for (const x of [n.mode, n.installNet]) {
      for (const op of x.options) op.hidden = op.disabled = !ok.includes(op.value);
      if (!ok.includes(x.value)) x.value = ok.includes('nat') ? 'nat' : ok[0];
    }
  };

  // sync shows what applies to the current choices.
  const sync = () => {
    const sr = source();
    const step = (id, on) => { STEPS.find((x) => x.id === id).tab.hidden = !on; };
    step('os', sr !== 'profile');
    step('system', sr === 'image');
    step('hardware', sr !== 'profile');
    step('network', sr !== 'profile');
    step('cloudinit', cloud());
    profRow.hidden = sr !== 'profile';
    profDesc.parentElement.hidden = sr !== 'profile';
    profDesc.textContent = prof()?.description ?? '';
    imageBlock.hidden = sr !== 'image';
    isoBlock.hidden = sr !== 'iso';
    isoForm.hidden = !iso();
    const win = isWin();
    for (const r of winRows) r.hidden = !win;
    for (const r of sysWin) r.hidden = !win;
    for (const r of sysLin) r.hidden = win;
    const im = img();
    if (im?.stealth) { s.stealth.checked = true; s.stealth.disabled = true; } else s.stealth.disabled = false;
    for (const r of stealthRows) r.hidden = !s.stealth.checked;
    const rt = hostRT();
    setNetworks();
    stealthRow.hidden = !rt.stealth;
    const off = n.mode.value === 'none';
    // After an install, ports and the firewall are the final VM's.
    for (const r of netRows) r.hidden = off || (sr === 'iso' && !o.target.checked);
    if (!rt.firewall) { netRows[0].hidden = true; n.firewall.checked = false; }
    ciNote.textContent = sr === 'iso'
      ? 'For the VM made after the install. The installed system needs cloud-init (Ubuntu Server has it; Debian\'s netinst does not): it then creates the user, installs the keys and runs what is asked at its first boot.'
      : 'The image is a cloud image: its first boot creates the user, installs the keys and runs what is asked.';
    installNetRow.hidden = sr !== 'iso';
    for (const r of ciRows) r.hidden = !c.on.checked;
    imgInfo.replaceChildren(...(im ? [
      el('span', { text: `${im.os === 'windows' ? 'Windows' : im.os === 'linux' ? 'Linux' : im.os}${im.stealth ? ', stealth only' : ''}${im.cloud_init ? ', cloud image (cloud-init)' : ''}${im.virtual_size_bytes ? `, ${fmtBytes(im.virtual_size_bytes)} disk` : ''}.` }),
      im.description ? el('span', { class: 'dl-form__hint', text: ` ${im.description}` }) : null] : []));
    finish.replaceChildren(icon('start'), sr === 'iso' ? 'Start the install' : 'Create');
    const fr = free(sys);
    freeHint.textContent = `Free under qfa's limits: ${[fr.cpus != null ? `${fr.cpus} vCPUs` : null, fr.ramGiB != null ? `${fr.ramGiB} GiB memory` : null, fr.diskGiB != null ? `${fr.diskGiB} GiB disk` : null].filter(Boolean).join(', ') || 'no limits set'}.`
      + (sr === 'iso' ? ' An install needs its disk while it runs, and about as much again for the image.' : '');
    diskHint.textContent = sr === 'iso' ? 'A blank disk for the install.' : im?.virtual_size_bytes ? `Default: the image's, ${Math.ceil(im.virtual_size_bytes / 2 ** 30)} GiB. Larger: the guest grows into it (cloud images do so by themselves).` : '';
    renderSteps();
  };

  // defaults fills the hardware from the image or the ISO and what is free.
  const defaults = () => {
    const fr = free(sys);
    const sr = source();
    if (sr === 'iso' && iso()) {
      const sg = iso().suggest ?? {};
      h.ram.value = String(parseInt(sg.ram, 10) || 4);
      h.cpus.value = String(sg.cpus || 2);
      h.disk.value = String(sg.disk_gib || 32);
      n.installNet.value = sg.network || 'isolated';
      c.on.checked = false;
      return;
    }
    c.on.checked = true;
    const im = img();
    const win = im?.os === 'windows';
    const stealth = s.stealth.checked;
    h.ram.value = stealth ? '' : String(fit(win ? 6 : 2, fr.ramGiB));
    h.ram.placeholder = stealth ? 'the machine\'s (8 or 16)' : '';
    h.ram.required = !stealth;
    h.cpus.value = stealth ? '' : String(fit(win ? 4 : 2, fr.cpus));
    h.cpus.placeholder = stealth ? 'the CPU profile\'s' : '';
    h.cpus.required = !stealth;
    h.disk.value = '';
    h.disk.placeholder = im?.virtual_size_bytes ? String(Math.ceil(im.virtual_size_bytes / 2 ** 30)) : '';
    if (stealth) s.cpu.value = cpus.find((x) => x.stealth_default)?.name ?? '';
  };

  const renderSteps = () => {
    const vis = visible();
    vis.forEach((st, i) => {
      const on = st.id === current;
      st.tab.setAttribute('aria-selected', String(on));
      st.tab.disabled = i > reached && !on;
      st.panel.hidden = !on;
    });
    for (const st of STEPS) if (st.tab.hidden) st.panel.hidden = true;
    const i = idx(current);
    back.disabled = i <= 0;
    next.hidden = i >= vis.length - 1;
    finish.hidden = i < vis.length - 1;
  };

  // warn shows a step's problem, replacing the previous one.
  let lastWarn = null;
  const warn = (t) => { lastWarn?.remove(); lastWarn = message('warning', t); };
  const clearWarn = () => { lastWarn?.remove(); lastWarn = null; };
  // valid checks the shown fields of a step, reporting the first problem.
  const valid = (id) => {
    const st = STEPS.find((x) => x.id === id);
    if (id === 'general' && source() === 'profile' && !g.profile.value) { warn('Choose a profile.'); return false; }
    if (id === 'os' && source() === 'image' && !img()) { warn('Choose an image (Storage → Images can import one).'); return false; }
    if (id === 'os' && source() === 'iso') {
      if (!iso()) { warn('Choose an ISO: upload one or download it.'); return false; }
      if (!o.imageName.value.trim()) { o.imageName.focus(); warn('Name the image the install becomes.'); return false; }
      if (images.some((i) => i.name === o.imageName.value.trim())) { o.imageName.focus(); warn(`An image ${o.imageName.value.trim()} exists: choose another name.`); return false; }
    }
    if (id === 'cloudinit' && c.on.checked && !c.password.value && !lines(c.keys.value).length) {
      warn('Give the user a password or an SSH key, or the console and SSH cannot sign in.');
      return false;
    }
    for (const f of st.panel.querySelectorAll('input, select, textarea')) {
      if (f.closest('[hidden]') || (!adv.checked && f.closest('.wz-adv')) || !f.willValidate) continue;
      if (!f.checkValidity()) { f.reportValidity(); return false; }
    }
    return true;
  };
  const show = (id) => {
    const target = idx(id);
    const from = idx(current);
    // Going forward checks every step on the way.
    for (let i = from; i < target; i++) {
      const st = visible()[i];
      if (!valid(st.id)) { current = st.id; renderSteps(); return; }
    }
    clearWarn();
    current = id;
    reached = Math.max(reached, target);
    if (id === 'confirm') renderConfirm();
    renderSteps();
  };
  back.addEventListener('click', () => { const v = visible(); show(v[Math.max(0, idx(current) - 1)].id); });
  next.addEventListener('click', () => { const v = visible(); show(v[Math.min(v.length - 1, idx(current) + 1)].id); });
  adv.addEventListener('change', () => {
    root.classList.toggle('is-advanced', adv.checked);
    try { localStorage.setItem(ADV_KEY, adv.checked ? '1' : '0'); } catch { /* this page only */ }
    sync();
  });
  // Changing what the VM is made from starts the later steps over.
  const restart = () => { reached = Math.min(reached, idx(current)); sync(); };
  for (const r of [src.image, src.iso, src.profile]) r.input.addEventListener('change', () => { defaults(); restart(); });
  o.image.addEventListener('change', () => { defaults(); restart(); });
  s.stealth.addEventListener('change', () => { defaults(); sync(); });
  for (const x of [g.profile, o.os, n.mode, c.on, o.target]) x.addEventListener('change', sync);

  // ---------------------------------------------------------------- the call
  const ciArgs = () => (cloud() && c.on.checked ? {
    user: c.user.value.trim() || undefined, password: c.password.value || undefined, ssh_keys: lines(c.keys.value),
    ...(adv.checked ? { hostname: c.hostname.value.trim() || undefined, packages: c.packages.value.split(/[\s,]+/).filter(Boolean), runcmd: lines(c.runcmd.value), agent: c.agent.checked } : {}),
  } : undefined);
  const ttlArgs = () => (g.ttl.value === 'keep' ? { pinned: true } : g.ttl.value ? { ttl: g.ttl.value } : {});
  const args = () => {
    const sr = source();
    const name = g.name.value.trim() || undefined;
    if (sr === 'profile') return { profile: g.profile.value, name, ...ttlArgs() };
    const hw = { ram: h.ram.value ? `${h.ram.value}G` : undefined, cpus: Number(h.cpus.value) || undefined, disk_gib: Number(h.disk.value) || undefined };
    const net = n.mode.value;
    const extras = net === 'none' ? {} : {
      ports: ports.length ? ports : undefined,
      firewall: n.firewall.checked ? { enabled: true } : undefined,
    };
    if (sr === 'iso') {
      const win = o.os.value === 'windows';
      const image = o.imageName.value.trim();
      return {
        iso: isoPick, name: `install-${image}`, ...hw, network: n.installNet.value, ttl: '24h',
        install: { os: o.os.value, ...(win ? { agent: o.agent.checked, debug: o.debug.checked, debuggers: o.debuggers.checked, user: o.user.value.trim() || undefined } : {}) },
        password: win ? o.password.value || undefined : undefined,
        deploy: {
          image, auto: true,
          target: o.target.checked ? { name: name ?? image, network: net, ram: hw.ram, cpus: hw.cpus, ...extras, cloud_init: ciArgs(), ...ttlArgs() } : undefined,
        },
      };
    }
    const im = img();
    const a = { image: im.name, name, ...hw, network: net, ...extras, ...ttlArgs() };
    if (adv.checked) a.qemu_build = s.qemu.value || undefined;
    if (s.stealth.checked) {
      a.stealth = true;
      if (adv.checked) {
        a.cpu = s.cpu.value || undefined;
        if (s.secure.value) a.secure_boot = s.secure.value === 'true';
      }
    }
    if (adv.checked && im.os === 'windows') { a.vbs = s.vbs.checked || undefined; a.no_hyperv = s.nohv.checked || undefined; }
    if (adv.checked && im.os !== 'windows') a.kernel = s.kernel.value || undefined;
    a.cloud_init = ciArgs();
    return a;
  };
  const renderConfirm = () => {
    const a = args();
    const sr = source();
    const items = [];
    const add = (k, v) => { if (v != null && v !== '' && !(Array.isArray(v) && !v.length)) items.push(el('dt', { text: k }), el('dd', { text: String(v) })); };
    add('Name', g.name.value.trim() || '(none: the id only)');
    if (sr === 'profile') add('Profile', a.profile);
    if (sr === 'image') add('Image', a.image);
    if (sr === 'iso') {
      add('ISO', `${a.iso} (${o.os.value} install)`);
      add('Saved as image', a.deploy.image);
      add('Then', a.deploy.target ? 'a VM is made from the image; the install VM is removed' : 'only the image is kept');
    }
    if (sr !== 'profile') {
      add('vCPUs', a.cpus ?? 'the CPU profile\'s');
      add('Memory', a.ram ?? 'the machine\'s');
      add('Disk', a.disk_gib ? `${a.disk_gib} GiB` : 'the image\'s size');
      add('Network', sr === 'iso' ? `${n.mode.value} (install: ${a.network})` : a.network);
      const t = sr === 'iso' ? a.deploy.target ?? {} : a;
      if (t.firewall) add('Firewall', 'on: incoming traffic blocked');
      if (t.ports) add('Forwarded ports', t.ports.map((p) => `${p.host_port} → ${p.guest_port}`).join(', '));
    }
    const ci = sr === 'iso' ? a.deploy?.target?.cloud_init : a.cloud_init;
    if (a.stealth) add('Stealth', `yes${a.cpu ? `, CPU ${a.cpu}` : ''}`);
    if (a.vbs) add('VBS', 'yes');
    if (a.no_hyperv) add('Hyper-V enlightenments', 'off');
    if (a.kernel) add('Kernel', a.kernel);
    if (a.qemu_build) add('QEMU build', a.qemu_build);
    if (ci) {
      add('Cloud-init user', `${ci.user}${ci.password ? ', with a password' : ''}${ci.ssh_keys.length ? `, ${ci.ssh_keys.length} SSH key(s)` : ''}`);
      add('Packages', ci.packages?.join(' '));
      add('Commands', ci.runcmd?.length ? `${ci.runcmd.length}` : '');
    }
    add('Lifetime', g.ttl.selectedOptions[0]?.textContent);
    summary.replaceChildren(...items);
    const shown = JSON.parse(JSON.stringify(a));
    if (shown.password) shown.password = '…';
    if (shown.cloud_init?.password) shown.cloud_init.password = '…';
    if (shown.deploy?.target?.cloud_init?.password) shown.deploy.target.cloud_init.password = '…';
    callView.textContent = JSON.stringify(shown, null, 2);
    confirmStep.querySelector('.wz-after').textContent = sr === 'iso'
      ? (o.os.value === 'windows' ? 'Windows installs unattended in 20 to 60 minutes; the install VM\'s page follows it.' : 'The install VM boots the ISO: install through its display, then power the guest off.')
      : 'The VM starts once created; its page opens.';
  };
  finish.addEventListener('click', async () => {
    for (const st of visible().slice(0, -1)) if (!valid(st.id)) { show(st.id); return; }
    const a = args();
    finish.disabled = true;
    back.disabled = true;
    message('info', source() === 'iso' ? `Starting the install of ${a.iso}…` : 'Creating the VM… (a Windows or stealth VM takes up to a minute; a profile until its setup is ready)');
    try {
      const r = await callTool('vm_create', a);
      if (!r.vm) { // a profile, still at work
        message('info', `Setting up profile ${a.profile}: its task has the result.`);
        go('tasks');
        return;
      }
      message('info', `VM ${r.vm.name || r.vm.id} (${r.vm.id}) created.`);
      go(`vm:${r.vm.id}`);
    } catch (e) {
      message('error', `Create VM: ${e.message}`);
    } finally {
      finish.disabled = false;
      back.disabled = false;
    }
  });

  // ---------------------------------------------------------------- the ISO store
  const chooseISO = (it) => {
    isoPick = it.name;
    const sg = it.suggest ?? {};
    o.os.value = sg.install?.os || it.os || 'other';
    o.imageName.value = sg.name ?? '';
    o.agent.checked = sg.install?.agent ?? true;
    o.debug.checked = Boolean(sg.install?.debug);
    o.debuggers.checked = Boolean(sg.install?.debuggers);
    isoNotes.replaceChildren(...(sg.notes?.length ? [el('ul', { class: 'dl-form__hint' }, ...sg.notes.map((x) => el('li', { text: x })))] : []));
    if (!g.name.value) g.name.placeholder = sg.name ?? '';
    defaults();
    renderISOs();
    restart();
  };
  const renderISOs = () => {
    ig.tbody.replaceChildren(...(isos.length ? isos.map((it) => {
      const pick = el('input', { type: 'radio', name: 'wz-iso', value: it.name, 'aria-label': `Use ${it.name}`, disabled: Boolean(it.download), checked: isoPick === it.name });
      pick.addEventListener('change', () => chooseISO(it));
      const del = el('button', { type: 'button', class: 'dl-btn dl-btn--small dl-btn--danger' }, icon('trash'), 'Delete');
      del.addEventListener('click', async () => {
        if (!(await confirmDialog('Delete ISO', `Delete ${it.name} from qfa's ISO store?`, 'Delete'))) return;
        try { await callTool('iso_delete', { name: it.name }); if (isoPick === it.name) isoPick = ''; } catch (e) { message('error', `Delete ISO: ${e.message}`); }
        loadISOs();
      });
      const d = it.download;
      const detected = d
        ? (d.error ? status(`download failed: ${d.error}`, 'red') : status(`downloading ${d.total ? Math.floor((100 * d.bytes) / d.total) : '…'}%`, 'blue'))
        : status(it.distro || it.os, it.os === 'windows' ? 'blue' : it.os === 'linux' ? 'green' : 'gray');
      return el('tr', { class: isoPick === it.name ? 'is-selected' : null },
        cell('Use', pick), cell('Name', [el('span', { class: 'mono', text: it.name }), it.owner ? el('span', { class: 'dl-note', text: ` · ${it.owner}`, title: `Owner: ${it.owner}` }) : null]), cell('Detected', detected),
        cell('Size', fmtBytes(d ? d.bytes : it.size_bytes), 'num'), cell('Actions', del));
    }) : [emptyRow(ig, 'No ISOs yet: upload one or download it from a URL.')]));
    ig.foot.replaceChildren(el('span', { text: showing(isos.length) }));
    sync();
  };
  const loadISOs = async () => {
    clearTimeout(isoTimer);
    try { isos = (await callTool('iso_list', {})).isos ?? []; } catch (e) {
      ig.tbody.replaceChildren(emptyRow(ig, `Cannot list ISOs: ${e.message}`));
      return;
    }
    if (isoPick && !iso()) isoPick = '';
    renderISOs();
    if (isos.some((i) => i.download && !i.download.done)) isoTimer = setTimeout(loadISOs, 2000);
  };
  upload.addEventListener('click', () => {
    const fl = file.files?.[0];
    if (!fl) { message('warning', 'Choose an ISO file first.'); return; }
    const name = fl.name.replace(/[^A-Za-z0-9._+-]/g, '_');
    // XMLHttpRequest: fetch has no upload progress.
    const x = new XMLHttpRequest();
    x.open('PUT', `/ui/api/isos/${encodeURIComponent(name)}`);
    x.upload.addEventListener('progress', (e) => { if (e.lengthComputable) progress.value = e.loaded / e.total; });
    x.addEventListener('loadend', async () => {
      progress.hidden = true;
      upload.disabled = false;
      if (x.status !== 200) { message('error', `Upload ${name}: ${x.responseText.trim() || x.statusText || 'failed'}`); return; }
      message('info', `${name} uploaded.`);
      await loadISOs();
      const it = isos.find((i) => i.name === name);
      if (it) chooseISO(it);
    });
    progress.hidden = false;
    progress.value = 0;
    upload.disabled = true;
    message('info', `Uploading ${name} (${fmtBytes(fl.size)})…`);
    x.send(fl);
  });
  fetchBtn.addEventListener('click', async () => {
    const u = isoURL.value.trim();
    if (!u) return;
    try {
      await callTool('iso_fetch', { url: u });
      message('info', 'Download started: the ISO appears in the list when done.');
      isoURL.value = '';
    } catch (e) { message('error', `Download: ${e.message}`); }
    loadISOs();
  });

  // ---------------------------------------------------------------- loading
  const setSystem = (x) => {
    sys = x ?? sys;
    const def = sys?.default_ttl;
    if (!g.ttl.options.length) {
      const d = def?.replace(/h0m0s$/, 'h').replace(/m0s$/, 'm');
      fill(g.ttl, [['', `Default${d ? ` (${d})` : ''}`], ['4h', '4 hours'], ['24h', '1 day'], ['3d', '3 days'], ['7d', '1 week'], ['keep', 'Never expires (keep)']]);
    }
    sync();
  };
  const load = async () => {
    setSystem(sys);
    try {
      const [im, cp, pr, bl] = await Promise.all([
        callTool('vm_list_images', {}), callTool('vm_cpu_profiles', {}), callTool('vm_profiles', {}), callTool('build_list', {}),
      ]);
      images = im.images ?? [];
      cpus = (cp.profiles ?? []).filter((x) => x.runs_here);
      profiles = pr.profiles ?? [];
      builds = (bl.builds ?? []).filter((b) => b.state === 'succeeded');
    } catch (e) {
      message('error', `New VM: ${e.message}`);
      return;
    }
    fill(o.image, images.map((i) => [i.name, `${i.name} (${i.os}${i.stealth ? ', stealth' : ''}${i.cloud_init ? ', cloud' : ''})`]));
    fill(g.profile, [['', '(choose)'], ...profiles.map((p) => [p.name, `${p.name}: ${p.image ?? ''}`])]);
    fill(s.cpu, [['', 'host'], ...cpus.map((x) => [x.name, `${x.name}: ${x.brand.replace(/\s+/g, ' ')} (${x.topology}${x.matches_host_clock ? ', host clock' : ''})`])]);
    fill(s.kernel, [['', "the image's own kernel"], ...builds.filter((b) => b.kind === 'kernel').map((b) => [b.build_id, `${b.build_id}: ${b.kernel_release ?? ''} ${b.preset ?? ''}`])]);
    fill(s.qemu, [['', "qfa's QEMU"], ...builds.filter((b) => b.kind === 'qemu').map((b) => [b.build_id, `${b.build_id}: ${b.name ?? b.src ?? ''}`])]);
    // The Storage page's "New VM" names the image.
    const want = sessionStorage.getItem('qfa.new.image');
    sessionStorage.removeItem('qfa.new.image');
    const pick = images.find((i) => i.name === want) ?? images[0];
    if (pick) o.image.value = pick.name;
    const wantSource = sessionStorage.getItem('qfa.new.source');
    sessionStorage.removeItem('qfa.new.source');
    if (!images.length || wantSource === 'iso') src.iso.input.checked = true;
    defaults();
    sync();
    loadISOs();
  };

  return { root, load, setSystem, cleanup: () => clearTimeout(isoTimer) };
}
