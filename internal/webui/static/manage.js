// Managing VMs from the UI: the New VM page (from an image, or a one-click
// deploy from an installation ISO, with every field filled in from the
// image or the ISO and from what the host has left), and a VM's Network and
// hardware tab. Everything goes through the MCP tools (callTool), as an
// agent's calls would.

import { el, icon, fmtBytes, status, message, pageHead, grid, cell, emptyRow, showing, confirmDialog } from './kit.js';
import { tabs, callTool } from './tools.js';

let seq = 0;
const nid = (p) => `${p}-${++seq}`;

// row: a labelled form row (the dl-form layout of tool forms).
function row(label, input, hint) {
  if (!input.id) input.id = nid('mf');
  return el('div', { class: 'dl-form__row' },
    el('label', { for: input.id, class: 'dl-form__label', text: label }),
    el('div', {}, input, hint ? el('span', { class: 'dl-form__hint', text: hint }) : null));
}
function check(label, input, hint) {
  if (!input.id) input.id = nid('mf');
  return el('div', { class: 'dl-form__row dl-form__row--check' }, el('span'),
    el('div', {}, el('label', { for: input.id }, input, ' ', label), hint ? el('span', { class: 'dl-form__hint', text: hint }) : null));
}
const text = (props = {}) => el('input', { class: 'dl-field dl-field--wide', autocomplete: 'off', spellcheck: 'false', ...props });
const num = (props = {}) => el('input', { class: 'dl-field dl-field--num', type: 'number', step: 1, ...props });
const select = (options, props = {}) => el('select', { class: 'dl-field', ...props },
  ...options.map(([value, label]) => el('option', { value, text: label ?? value })));
const box = (on) => el('input', { type: 'checkbox', checked: Boolean(on) });
const fill = (sel, options) => sel.replaceChildren(...options.map(([value, label]) => el('option', { value, text: label ?? value })));
const notes = (list) => el('ul', { class: 'dl-form__hint' }, ...(list ?? []).map((n) => el('li', { text: n })));

const NETWORKS = [
  ['none', 'none: no network at all'],
  ['isolated', 'isolated: internet only (no host, no local networks)'],
  ['nat', 'nat: unfiltered outbound access'],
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
const freeLine = (f) => [f.ramGiB != null ? `${f.ramGiB} GiB RAM` : null, f.cpus != null ? `${f.cpus} vCPUs` : null,
  f.diskGiB != null ? `${f.diskGiB} GiB disk` : null].filter(Boolean).join(', ');

// ------------------------------------------------------------------ New VM page

export function newVMPage(root, { overview, go }) {
  const head = pageHead('New VM', 'Create a VM from an image, or deploy one from an installation ISO in one click. Fields are filled in from the image or the ISO and from what the host has left; change any of them.');
  const imgTab = imageForm(overview, go);
  const isoTab = isoForm(overview, go);
  const tb = tabs('new', [
    { id: 'image', label: 'From an image', pad: true, content: imgTab.root, onShow: imgTab.load },
    { id: 'iso', label: 'Deploy from an ISO', pad: true, content: isoTab.root, onShow: isoTab.load },
  ]);
  root.append(head.root, tb.root);
  return {
    key: 'new',
    update: (o) => { imgTab.setSystem(o?.system); isoTab.setSystem(o?.system); },
    cleanup: () => isoTab.cleanup(),
  };
}

function imageForm(overview, go) {
  let sys = overview()?.system;
  let images = [];
  let cpus = [];
  let profiles = [];
  let builds = [];
  const f = {
    profile: select([['', '(none: set everything below)']]),
    image: select([]),
    name: text({ placeholder: 'free-form label' }),
    ram: text({ placeholder: '4G', pattern: '[0-9]+[MGmg]' }),
    cpus: num({ min: 1, max: 64 }),
    disk: num({ min: 1, placeholder: 'image size' }),
    network: select(NETWORKS),
    stealth: box(false),
    cpu: select([['', 'host']]),
    secure: select([['', 'default (Windows: on, Linux: off)'], ['true', 'on'], ['false', 'off']]),
    vbs: box(false),
    nohv: box(false),
    kernel: select([['', "the image's own kernel"]]),
    qemu: select([['', "qfa's QEMU"]]),
    ttl: text({ placeholder: 'default (system status)', value: '' }),
    pinned: box(false),
  };
  const imgHint = el('span', { class: 'dl-form__hint' });
  const freeHint = el('p', { class: 'dl-form__hint' });
  const winRows = [check('VBS: expose VT-x so Windows can run its hypervisor (Secure Kernel, HVCI)', f.vbs),
    check('No Hyper-V enlightenments (needed for a KDNET target)', f.nohv)];
  const linRows = [row('Kernel build', f.kernel, 'Boot a kernel built by build_linux_kernel instead of the image\'s.')];
  const stealthRows = [row('CPU profile', f.cpu, 'The real processor the guest sees (vm_cpu_profiles); stealth VMs default to one at the host\'s clock.'),
    row('Secure Boot', f.secure, 'Stealth VMs: OEM and Microsoft keys enrolled; enforced by default for Windows.')];
  const submit = el('button', { class: 'dl-btn dl-btn--primary' }, icon('start'), 'Create VM');
  const form = el('form', { class: 'dl-form' },
    freeHint,
    row('Setup profile', f.profile, 'A standard setup (vm_profiles): image, kernel, network, debugger VM and a clean snapshot, built in one call. Name and lifetime below still apply.'),
    el('div', { class: 'dl-form__row' }, el('label', { for: (f.image.id = nid('mf')), class: 'dl-form__label', text: 'Image' }), el('div', {}, f.image, imgHint)),
    row('Name', f.name),
    row('RAM', f.ram, 'e.g. 4G'),
    row('vCPUs', f.cpus),
    row('Disk (GiB)', f.disk, 'Default: the image\'s size (stealth VMs: their disk model\'s).'),
    row('Network', f.network),
    check('Stealth: hide that the guest is a VM (real CPU, OEM machine, no virtio IDs)', f.stealth),
    ...stealthRows, ...winRows, ...linRows,
    row('QEMU build', f.qemu, 'A build_qemu build to run the VM on.'),
    row('Lifetime', f.ttl, 'e.g. 4h or 3d; none: never expires.'),
    check('Keep: never expires', f.pinned),
    el('div', { class: 'dl-form__row' }, el('span'), el('div', {}, submit)));

  const current = () => images.find((i) => i.name === f.image.value);
  const sync = (fromImage) => {
    const img = current();
    const prof = profiles.find((p) => p.name === f.profile.value);
    const win = (prof?.os ?? img?.os) === 'windows';
    for (const r of winRows) r.hidden = !win;
    for (const r of linRows) r.hidden = win;
    for (const c of [f.image, f.ram, f.cpus, f.disk, f.network, f.stealth, f.cpu, f.secure, f.vbs, f.nohv, f.kernel, f.qemu]) c.disabled = Boolean(prof);
    // A stealth image makes stealth VMs only.
    if (img?.stealth) { f.stealth.checked = true; f.stealth.disabled = true; }
    for (const r of stealthRows) r.hidden = !f.stealth.checked;
    imgHint.textContent = prof ? prof.description ?? '' : img ? `${img.os}${img.stealth ? ', stealth' : ''}${img.virtual_size_bytes ? `, ${fmtBytes(img.virtual_size_bytes)} disk` : ''}. ${img.description ?? ''}` : '';
    if (fromImage && img) {
      const fr = free(sys);
      const stealth = f.stealth.checked;
      // Stealth VMs get their machine's RAM unless given (8 GB, 16 for workstations).
      f.ram.value = stealth ? '' : `${fit(win ? 6 : 2, fr.ramGiB, 1)}G`;
      f.ram.placeholder = stealth ? 'the machine\'s (8G or 16G)' : '4G';
      f.cpus.value = stealth ? '' : String(fit(win ? 4 : 2, fr.cpus));
      f.cpus.placeholder = stealth ? 'the CPU profile\'s' : '2';
      f.disk.placeholder = img.virtual_size_bytes ? `${Math.ceil(img.virtual_size_bytes / 2 ** 30)} (the image's)` : '';
      const auto = cpus.find((c) => c.stealth_default);
      f.cpu.value = stealth && auto ? auto.name : '';
    }
  };
  const setSystem = (s) => {
    sys = s ?? sys;
    const fr = free(sys);
    freeHint.textContent = `Free under qfa's limits: ${freeLine(fr) || 'no limits set'}.`;
  };
  let loaded = false;
  const load = async () => {
    setSystem(sys);
    if (loaded) return;
    loaded = true;
    try {
      const [im, cp, pr, bl] = await Promise.all([
        callTool('vm_list_images', {}), callTool('vm_cpu_profiles', {}), callTool('vm_profiles', {}), callTool('build_list', {}),
      ]);
      images = im.images ?? [];
      cpus = (cp.profiles ?? []).filter((c) => c.runs_here);
      profiles = pr.profiles ?? [];
      builds = (bl.builds ?? []).filter((b) => b.state === 'succeeded');
    } catch (e) {
      loaded = false;
      message('error', `New VM: ${e.message}`);
      return;
    }
    fill(f.image, images.map((i) => [i.name, `${i.name} (${i.os}${i.stealth ? ', stealth' : ''})`]));
    fill(f.profile, [['', '(none: set everything below)'], ...profiles.map((p) => [p.name, `${p.name}: ${p.image ?? ''}`])]);
    fill(f.cpu, [['', 'host'], ...cpus.map((c) => [c.name, `${c.name}: ${c.brand.replace(/\s+/g, ' ')} (${c.topology}${c.matches_host_clock ? ', host clock' : ''}${c.stealth_default ? ', stealth default' : ''})`])]);
    fill(f.kernel, [['', "the image's own kernel"], ...builds.filter((b) => b.kind === 'kernel').map((b) => [b.build_id, `${b.build_id}: ${b.kernel_release ?? ''} ${b.preset ?? ''} (${(b.src ?? '').split('/').pop()})`])]);
    fill(f.qemu, [['', "qfa's QEMU"], ...builds.filter((b) => b.kind === 'qemu').map((b) => [b.build_id, `${b.build_id}: ${b.name ?? b.src ?? ''}`])]);
    // A Windows image first when there is one: the common case.
    const pick = images.find((i) => i.name === 'windows-11-dbg') ?? images[0];
    if (pick) f.image.value = pick.name;
    f.network.value = 'none';
    sync(true);
  };
  f.image.addEventListener('change', () => sync(true));
  f.profile.addEventListener('change', () => sync(false));
  f.stealth.addEventListener('change', () => sync(true));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const prof = f.profile.value;
    const a = { name: f.name.value.trim() || undefined, ttl: f.ttl.value.trim() || undefined, pinned: f.pinned.checked || undefined };
    if (prof) a.profile = prof;
    else {
      Object.assign(a, {
        image: f.image.value, ram: f.ram.value.trim() || undefined, cpus: Number(f.cpus.value) || undefined,
        disk_gib: Number(f.disk.value) || undefined, network: f.network.value, stealth: f.stealth.checked || undefined,
        qemu_build: f.qemu.value || undefined,
      });
      const win = current()?.os === 'windows';
      if (f.stealth.checked) {
        a.cpu = f.cpu.value || undefined;
        if (f.secure.value) a.secure_boot = f.secure.value === 'true';
      }
      if (win) { a.vbs = f.vbs.checked || undefined; a.no_hyperv = f.nohv.checked || undefined; } else a.kernel = f.kernel.value || undefined;
    }
    submit.disabled = true;
    message('info', `Creating a VM${prof ? ` (profile ${prof})` : ` of ${a.image}`}… (a stealth or Windows VM takes up to a minute; a profile until its setup is ready)`);
    try {
      const r = await callTool('vm_create', a);
      message('info', `VM ${r.vm.name || r.vm.id} (${r.vm.id}) created.`);
      go(`vm:${r.vm.id}`);
    } catch (e) {
      message('error', `Create VM: ${e.message}`);
    } finally {
      submit.disabled = false;
    }
  });
  return { root: form, load, setSystem };
}

// ------------------------------------------------------------------ ISO deploy

function isoForm(overview, go) {
  let sys = overview()?.system;
  let isos = [];
  let timer = 0;
  // the store
  const file = el('input', { type: 'file', accept: '.iso,application/x-iso9660-image', 'aria-label': 'ISO file' });
  const upload = el('button', { type: 'button', class: 'dl-btn' }, icon('start'), 'Upload');
  const progress = el('progress', { max: 1, value: 0, hidden: true });
  const url = text({ type: 'url', placeholder: 'https://…/something.iso', 'aria-label': 'ISO URL' });
  const fetchBtn = el('button', { type: 'button', class: 'dl-btn' }, icon('refresh'), 'Download');
  const store = el('div', { class: 'dl-toolbar' },
    el('label', {}, 'Upload an ISO:', file), upload, progress,
    el('label', {}, 'or download one:', url), fetchBtn);
  const g = grid('Installation ISOs', [{ label: 'Use' }, { label: 'Name' }, { label: 'Detected' }, { label: 'Label' }, { label: 'Size', cls: 'num' }, { label: 'Actions' }]);

  // the deploy
  const f = {
    image: text({ required: true, pattern: '[a-z0-9][a-z0-9._-]{0,62}', placeholder: 'name of the image the install becomes' }),
    os: select([['windows', 'Windows: unattended install'], ['linux', 'Linux: install through the display'], ['other', 'other: install through the display']]),
    ram: text({ pattern: '[0-9]+[MGmg]' }),
    cpus: num({ min: 1, max: 64 }),
    disk: num({ min: 8 }),
    network: select(NETWORKS),
    agent: box(true),
    debug: box(false),
    debuggers: box(false),
    user: text({ placeholder: 'Docker' }),
    password: text({ type: 'password', placeholder: 'admin', autocomplete: 'new-password' }),
    target: box(true),
    vmName: text({ placeholder: 'free-form label' }),
    vmNet: select(NETWORKS),
    ttl: text({ placeholder: 'default (system status)' }),
    pinned: box(false),
  };
  const chosen = el('p', { class: 'dl-form__hint' });
  const isoNotes = el('div');
  const winRows = [
    check('Virtio guest tools and the guest agent (guest_exec, guest_file_*, kd_dump)', f.agent),
    check('Debugging: test signing, kernel debugging on COM2 (kd_attach), kernel dumps, no updates or sleep', f.debug),
    check('Debugging Tools for Windows (kd.exe): the image can be a kd debugger VM (needs network)', f.debuggers),
    row('Admin user', f.user), row('Password', f.password)];
  const targetRows = [row('VM name', f.vmName), row('VM network', f.vmNet), row('Lifetime', f.ttl, 'e.g. 4h or 3d; none: never expires.'), check('Keep: never expires', f.pinned)];
  const deployBtn = el('button', { class: 'dl-btn dl-btn--primary', disabled: true }, icon('start'), 'Deploy');
  const form = el('form', { class: 'dl-form' },
    chosen, isoNotes,
    row('Image name', f.image, 'The installed disk is saved as this image (vm_list_images); VMs are made from it.'),
    row('Install', f.os),
    row('RAM', f.ram), row('vCPUs', f.cpus), row('Disk (GiB)', f.disk), row('Install network', f.network),
    ...winRows,
    check('Then create a VM from the image (and remove the install VM)', f.target),
    ...targetRows,
    el('div', { class: 'dl-form__row' }, el('span'), el('div', {}, deployBtn)));
  form.hidden = true;

  const selected = () => isos.find((i) => i.name === form.dataset.iso);
  const syncOS = () => {
    const win = f.os.value === 'windows';
    for (const r of winRows) r.hidden = !win;
    for (const r of targetRows) r.hidden = !f.target.checked;
  };
  // choose fills the deploy form from the ISO's detection and suggestion.
  const choose = (iso) => {
    form.dataset.iso = iso.name;
    form.hidden = false;
    deployBtn.disabled = false;
    const s = iso.suggest;
    chosen.textContent = `${iso.name}: ${iso.distro || iso.os}${iso.label ? `, label ${iso.label}` : ''}, ${fmtBytes(iso.size_bytes)}.`;
    isoNotes.replaceChildren(notes(s.notes));
    f.image.value = s.name;
    f.os.value = s.install?.os || iso.os;
    f.ram.value = s.ram;
    f.cpus.value = String(s.cpus);
    f.disk.value = String(s.disk_gib);
    f.network.value = s.network;
    f.agent.checked = Boolean(s.install?.agent);
    f.debug.checked = Boolean(s.install?.debug);
    f.debuggers.checked = Boolean(s.install?.debuggers);
    f.vmName.value = s.name;
    f.vmNet.value = 'none';
    syncOS();
    for (const b of g.tbody.querySelectorAll('input[type=radio]')) b.checked = b.value === iso.name;
  };
  const render = () => {
    g.tbody.replaceChildren(...(isos.length ? isos.map((iso) => {
      const pick = el('input', { type: 'radio', name: 'iso-pick', value: iso.name, 'aria-label': `Use ${iso.name}`, disabled: Boolean(iso.download) });
      pick.checked = form.dataset.iso === iso.name;
      pick.addEventListener('change', () => choose(iso));
      const del = el('button', { type: 'button', class: 'dl-btn dl-btn--small dl-btn--danger' }, icon('trash'), 'Delete');
      del.addEventListener('click', async () => {
        if (!(await confirmDialog('Delete ISO', `Delete ${iso.name} from qfa's ISO store?`, 'Delete'))) return;
        try {
          await callTool('iso_delete', { name: iso.name });
          if (form.dataset.iso === iso.name) { form.hidden = true; delete form.dataset.iso; }
        } catch (e) { message('error', `Delete ISO: ${e.message}`); }
        load();
      });
      const d = iso.download;
      const detected = d
        ? (d.error ? status(`download failed: ${d.error}`, 'red') : status(`downloading ${d.total ? Math.floor((100 * d.bytes) / d.total) : '…'}%`, 'blue'))
        : status(iso.distro || iso.os, iso.os === 'windows' ? 'blue' : iso.os === 'linux' ? 'green' : 'gray');
      return el('tr', {},
        cell('Use', pick),
        cell('Name', iso.name, 'mono'),
        cell('Detected', detected),
        cell('Label', iso.label || '—', 'mono'),
        cell('Size', fmtBytes(d ? d.bytes : iso.size_bytes), 'num'),
        cell('Actions', del));
    }) : [emptyRow(g, 'No ISOs yet: upload one or download it from a URL.')]));
    g.foot.replaceChildren(el('span', { text: showing(isos.length) }));
  };
  const load = async () => {
    clearTimeout(timer);
    try {
      isos = (await callTool('iso_list', {})).isos ?? [];
    } catch (e) {
      g.tbody.replaceChildren(emptyRow(g, `Cannot list ISOs: ${e.message}`));
      return;
    }
    render();
    const cur = selected();
    if (!form.hidden && !cur) form.hidden = true;
    if (isos.some((i) => i.download && !i.download.done)) timer = setTimeout(load, 2000);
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
      await load();
      const iso = isos.find((i) => i.name === name);
      if (iso) choose(iso);
    });
    progress.hidden = false;
    progress.value = 0;
    upload.disabled = true;
    message('info', `Uploading ${name} (${fmtBytes(fl.size)})…`);
    x.send(fl);
  });
  fetchBtn.addEventListener('click', async () => {
    const u = url.value.trim();
    if (!u) return;
    try {
      await callTool('iso_fetch', { url: u });
      message('info', 'Download started: the ISO appears in the list when done.');
      url.value = '';
    } catch (e) { message('error', `Download: ${e.message}`); }
    load();
  });
  f.os.addEventListener('change', syncOS);
  f.target.addEventListener('change', syncOS);
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const iso = selected();
    if (!iso) return;
    const win = f.os.value === 'windows';
    const image = f.image.value.trim();
    const a = {
      iso: iso.name, name: `install-${image}`, ram: f.ram.value.trim() || undefined, cpus: Number(f.cpus.value) || undefined,
      disk_gib: Number(f.disk.value) || undefined, network: f.network.value, ttl: '24h',
      install: { os: f.os.value, ...(win ? { agent: f.agent.checked, debug: f.debug.checked, debuggers: f.debuggers.checked, user: f.user.value.trim() || undefined } : {}) },
      password: win ? f.password.value || undefined : undefined,
      deploy: {
        image, auto: true,
        target: f.target.checked ? {
          name: f.vmName.value.trim() || undefined, network: f.vmNet.value, ram: f.ram.value.trim() || undefined,
          cpus: Number(f.cpus.value) || undefined, ttl: f.ttl.value.trim() || undefined, pinned: f.pinned.checked || undefined,
        } : undefined,
      },
    };
    deployBtn.disabled = true;
    try {
      const r = await callTool('vm_create', a);
      message('info', win
        ? `Installing ${iso.name} in VM ${r.vm.id}: unattended, 20-60 minutes. When Windows powers off, the image ${image} is saved${f.target.checked ? ' and a VM created from it' : ''}.`
        : `VM ${r.vm.id} boots ${iso.name}: install it through the display, then power the guest off (or use Finish deploy): the image ${image} is saved${f.target.checked ? ' and a VM created from it' : ''}.`);
      go(`vm:${r.vm.id}`);
    } catch (e) {
      message('error', `Deploy: ${e.message}`);
    } finally {
      deployBtn.disabled = false;
    }
  });
  const freeHint = el('p', { class: 'dl-form__hint' });
  const setSystem = (s) => {
    sys = s ?? sys;
    freeHint.textContent = `Free under qfa's limits: ${freeLine(free(sys)) || 'no limits set'}. An install needs its disk's size while it runs, and about as much again for the image.`;
  };
  setSystem(sys);
  return { root: el('div', {}, store, freeHint, g.wrap, g.foot, form), load, setSystem, cleanup: () => clearTimeout(timer) };
}

// ------------------------------------------------------------------ a VM's network and hardware

// vmNetPanel is a VM's network (mode, NICs, link, guest addresses,
// capture) and hardware (RAM, vCPUs), changed through vm_reconfigure: at
// once when the VM is stopped; a running one is stopped, changed and
// started again after a confirmation.
export function vmNetPanel(id, vmByID, refresh) {
  const reload = el('button', { type: 'button', class: 'dl-btn' }, icon('refresh'), 'Refresh');
  const g = grid('Network cards', [{ label: 'NIC' }, { label: 'MAC' }, { label: 'Model' }, { label: 'Link' }, { label: 'Guest interface' }, { label: 'Addresses' }, { label: 'Actions' }]);
  const note = el('p', { class: 'dl-form__hint' });
  // capture
  const capStart = el('button', { type: 'button', class: 'dl-btn' }, icon('start'), 'Start capture');
  const capStop = el('button', { type: 'button', class: 'dl-btn' }, icon('stop'), 'Stop and summarize');
  const capOut = el('pre', { class: 'dl-serial', hidden: true, tabIndex: 0, 'aria-label': 'Capture summary' });
  // hardware
  const f = { network: select(NETWORKS), ram: text({ pattern: '[0-9]+[MGmg]' }), cpus: num({ min: 1, max: 64 }) };
  const apply = el('button', { class: 'dl-btn dl-btn--primary' }, icon('refresh'), 'Apply');
  const hw = el('form', { class: 'dl-form' },
    row('Network', f.network), row('RAM', f.ram), row('vCPUs', f.cpus),
    el('div', { class: 'dl-form__row' }, el('span'), el('div', {}, apply,
      el('span', { class: 'dl-form__hint', text: ' A running VM is stopped (ACPI shutdown), changed and started again: a cold boot. Snapshots taken with other hardware may not restore.' }))));

  const busy = (on) => { for (const b of [reload, capStart, capStop, apply, ...g.tbody.querySelectorAll('button')]) b.disabled = on; };
  const load = async () => {
    const v = vmByID(id);
    if (v) {
      f.network.value = v.network || 'none';
      f.ram.value = v.ram || '';
      f.cpus.value = String(v.cpus || '');
    }
    let info;
    try {
      info = await callTool('vm_network', { vm_id: id });
    } catch (e) {
      g.tbody.replaceChildren(emptyRow(g, `Cannot read the network: ${e.message}`));
      return;
    }
    note.textContent = `Mode: ${info.mode}. ${info.note ?? ''} ${info.guest_agent ? '' : 'Guest addresses need the guest agent.'}`;
    const nics = info.nics ?? [];
    g.tbody.replaceChildren(...(nics.length ? nics.map((n) => {
      const t = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, n.link_up ? 'Unplug cable' : 'Plug cable in');
      t.addEventListener('click', async () => {
        busy(true);
        try {
          await callTool('vm_network', { vm_id: id, nic: n.name, link: n.link_up ? 'down' : 'up' });
          message('info', `${n.name}: cable ${n.link_up ? 'unplugged' : 'plugged in'}.`);
        } catch (e) { message('error', `Link ${n.name}: ${e.message}`); }
        busy(false);
        load();
      });
      return el('tr', {},
        cell('NIC', n.name, 'mono'), cell('MAC', n.mac, 'mono'), cell('Model', n.model || '—'),
        cell('Link', status(n.link_up ? 'up' : 'down', n.link_up ? 'green' : 'orange')),
        cell('Guest interface', n.guest_interface || '—'),
        cell('Addresses', (n.ips ?? []).join(', ') || '—', 'mono wrap'),
        cell('Actions', t));
    }) : [emptyRow(g, info.mode === 'none' ? 'No network. Choose isolated or nat below.' : 'No NICs (is the VM running?).')]));
    g.foot.replaceChildren(el('span', { text: showing(nics.length) }));
  };
  const capture = async (action) => {
    busy(true);
    try {
      const r = await callTool('net_capture', { vm_id: id, action });
      capOut.hidden = false;
      const s = r.summary;
      capOut.textContent = [r.message, r.state ? `state: ${r.state}` : null, r.pcap_file ? `pcap: ${r.pcap_file}` : null,
        s ? JSON.stringify(s, null, 2) : null].filter(Boolean).join('\n');
    } catch (e) { message('error', `Capture: ${e.message}`); }
    busy(false);
  };
  capStart.addEventListener('click', () => capture('start'));
  capStop.addEventListener('click', () => capture('stop'));
  reload.addEventListener('click', load);
  hw.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const v = vmByID(id);
    if (!v) return;
    const a = { vm_id: id };
    if (f.network.value !== v.network) a.network = f.network.value;
    if (f.ram.value.trim() && f.ram.value.trim() !== v.ram) a.ram = f.ram.value.trim();
    if (Number(f.cpus.value) && Number(f.cpus.value) !== v.cpus) a.cpus = Number(f.cpus.value);
    if (Object.keys(a).length === 1) { message('info', 'Nothing changed.'); return; }
    const running = Boolean(v.container_state) && ['running', 'restarting'].includes(v.container_state);
    if (running && !(await confirmDialog('Change hardware', `Stop VM ${v.name || v.id}, change it and start it again? The guest is shut down (killed after 30 s).`, 'Stop and change'))) return;
    busy(true);
    try {
      if (running) {
        message('info', `Stopping VM ${v.id}…`);
        await callTool('vm_stop', { vm_id: id });
      }
      await callTool('vm_reconfigure', { ...a, start: running || undefined });
      message('info', `VM ${v.id} reconfigured${running ? ' and started' : ''}.`);
    } catch (e) { message('error', `Reconfigure: ${e.message}`); }
    busy(false);
    await refresh();
    load();
  });
  const root = el('div', {},
    el('div', { class: 'dl-toolbar' }, reload), note, g.wrap, g.foot,
    el('h2', { class: 'dl-subhead', text: 'Traffic capture' }),
    el('p', { class: 'dl-form__hint', text: 'QEMU records the VM\'s traffic (pcap) from outside the guest; stop shows a summary (protocols, flows, first packets).' }),
    el('div', { class: 'dl-toolbar' }, capStart, capStop), capOut,
    el('h2', { class: 'dl-subhead', text: 'Network and hardware' }), hw);
  return { root, load };
}

// deployBar shows an ISO VM's deploy and finishes it by hand.
export function deployBar(id, vmByID, refresh) {
  const txt = el('span', { class: 'hpsm-msg__text' });
  const finish = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, icon('picture'), 'Finish deploy now');
  const root = el('div', { class: 'hpsm-msg hpsm-msg--info dl-notice', role: 'status', hidden: true },
    el('span', { class: 'hpsm-msg__icon', 'aria-hidden': 'true', text: 'i' }), txt, finish);
  finish.addEventListener('click', async () => {
    const v = vmByID(id);
    if (!(await confirmDialog('Finish deploy', `Power VM ${v?.id} off now and save its disk as image ${v?.deploy?.image}? Do it once the install is complete.`, 'Finish'))) return;
    finish.disabled = true;
    message('info', `Saving image ${v?.deploy?.image}… (a few minutes)`);
    try {
      const d = await callTool('deploy_finish', { vm_id: id });
      message('info', `Image ${d.image} saved${d.vm ? `; VM ${d.vm} created` : ''}.`);
      await refresh();
      if (d.vm) location.hash = `#vm=${encodeURIComponent(d.vm)}`;
    } catch (e) { message('error', `Finish deploy: ${e.message}`); }
    finish.disabled = false;
  });
  const update = (v) => {
    const d = v?.deploy;
    root.hidden = !v?.iso;
    if (!v?.iso) return;
    const st = d?.state ?? 'installing';
    txt.textContent = !d
      ? `Booting ${v.iso}. Save the installed disk with image_create_from_vm.`
      : st === 'installing'
        ? `Installing ${v.iso}${v.install?.os === 'windows' ? ' unattended (dockurr/windows): Windows powers off when done' : ': install through the display, then power the guest off'}; the image ${d.image} is then saved${d.target ? ' and a VM created from it' : ''}. `
        : st === 'failed' ? `Deploy failed: ${d.error}. Finish deploy retries.` : `Deploy: ${st} (image ${d.image}).`;
    finish.hidden = !(d && (st === 'installing' || st === 'failed'));
  };
  return { root, update };
}
