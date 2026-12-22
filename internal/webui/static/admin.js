// Administering VMs and storage from the UI, as Proxmox's web UI does: the
// Storage page (images, ISOs, what takes the disk) and a VM's Hardware
// (processor, memory, disks, CD drive, hot-plugged devices) and Options
// (name, notes, tags, autostart, protection, lifetime, clone, save as an
// image) tabs. Everything goes through the MCP tools (callTool).

import { el, icon, fmtBytes, fmtDateTime, status, message, pageHead, grid, cell, emptyRow, showing, confirmDialog, promptDialog } from './kit.js';
import { tabs, callTool } from './tools.js';
import { row, check, text, num, select, box, fill } from './manage.js';
import { backupsTab, taskLog } from './ops.js';

const running = (v) => ['running', 'restarting'].includes(v?.container_state);
const label = (v) => (v ? `VM ${v.name || v.id}` : 'the VM');
const btn = (img, txt, props = {}) => el('button', { type: 'button', class: 'dl-btn dl-btn--small', ...props }, img ? icon(img) : null, txt);
const IMAGE_NAME = '[A-Za-z0-9][A-Za-z0-9._\\-]*';

// whileStopped runs fn on a stopped VM: a running one is stopped first
// (after a confirmation) and started again afterwards, whatever fn did.
export async function whileStopped(v, what, fn) {
  const up = running(v);
  if (up && !(await confirmDialog(what, `Stop ${label(v)} (the guest is shut down, killed after 30 s), ${what.toLowerCase()} and start it again?`, 'Stop and change'))) return false;
  if (up) {
    message('info', `Stopping ${label(v)}…`);
    await callTool('vm_stop', { vm_id: v.id });
  }
  try {
    await fn();
  } finally {
    if (up) {
      try { await callTool('vm_start', { vm_id: v.id }); } catch (e) { message('error', `Start ${label(v)}: ${e.message}`); }
    }
  }
  return true;
}

// run wraps a UI action: the buttons it disables, its messages, a reload.
function runner(buttons, after) {
  return async (what, fn) => {
    const bs = buttons();
    for (const b of bs) b.disabled = true;
    try {
      const r = await fn();
      if (r !== false) message('info', what);
    } catch (e) {
      message('error', `${what.replace(/\.$/, '')}: ${e.message}`);
    }
    for (const b of bs) b.disabled = false;
    await after();
  };
}

// ------------------------------------------------------------------ Storage page

export function storagePage(box0, { go }) {
  const head = pageHead('Storage', 'What is on QFA_ROOT: base images (VMs are copy-on-write overlays of them), installation ISOs, and what each kind of content takes on disk.');

  // images
  const ig = grid('Images', [{ label: 'Name' }, { label: 'OS' }, { label: 'Virtual size', cls: 'num' }, { label: 'On disk', cls: 'num' },
    { label: 'Changed' }, { label: 'Used by' }, { label: 'Description' }, { label: 'Actions' }]);
  const iRefresh = btn('refresh', 'Refresh');
  const importBtn = btn('cd', 'Import from URL…', { title: 'A disk image to download, e.g. a Linux cloud image (qcow2, raw .img): its VMs take cloud-init' });
  importBtn.addEventListener('click', async () => {
    const url = await promptDialog('Import image', 'URL of a disk image (a Linux cloud image: qcow2, raw .img or .xz), e.g. Debian\'s genericcloud qcow2:',
      { ok: 'Next', pattern: 'https?://.+', placeholder: 'https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2', hint: 'Downloaded and converted by qfa, as a task.' });
    if (!url) return;
    const guess = (url.split('?')[0].split('/').pop() || '').toLowerCase().replace(/\.(xz|qcow2|img|raw)$/g, '').replace(/\.(qcow2|img|raw)$/, '').replace(/[^a-z0-9._-]+/g, '-');
    const name = await promptDialog('Import image', 'Name of the new image:', { value: guess, ok: 'Import', pattern: IMAGE_NAME, hint: 'Letters, digits, . _ -' });
    if (!name) return;
    try {
      const r = await callTool('image_manage', { action: 'import', url, name });
      message('info', `Importing ${name}: see Tasks.`);
      taskLog(r.task.id);
    } catch (e) { message('error', `Import: ${e.message}`); }
  });
  const iBar = el('div', { class: 'dl-panelbar' }, iRefresh,
    el('a', { class: 'dl-btn dl-btn--small', href: '#wizard', onclick: () => sessionStorage.setItem('qfa.new.source', 'iso') }, icon('start'), 'Deploy from ISO…'),
    importBtn,
    el('span', { class: 'dl-note', text: 'An image VMs are made from cannot be deleted or renamed: their disks are its overlays. Copy it to change it. VM → Options → Save as image makes one from a VM.' }));
  const run = runner(() => [iRefresh, ...ig.tbody.querySelectorAll('button')], () => loadImages());
  const loadImages = async () => {
    let list;
    try { list = (await callTool('image_manage', { action: 'list' })).images ?? []; } catch (e) {
      ig.tbody.replaceChildren(emptyRow(ig, `Cannot list images: ${e.message}`));
      return;
    }
    tb.setLabel('images', `Images (${list.length})`);
    ig.tbody.replaceChildren(...(list.length ? list.map((im) => {
      const used = im.used_by ?? [];
      const newVM = btn('computer', 'New VM', { title: `Create a VM of ${im.name}` });
      newVM.addEventListener('click', () => { sessionStorage.setItem('qfa.new.image', im.name); go('wizard'); });
      const copy = btn('copy', 'Copy…');
      copy.addEventListener('click', async () => {
        const to = await promptDialog('Copy image', `Copy ${im.name} (${fmtBytes(im.file_bytes)} on disk) as:`, { value: `${im.name}-copy`, ok: 'Copy', pattern: IMAGE_NAME, hint: 'Letters, digits, . _ -' });
        if (!to) return;
        try {
          const r = await callTool('image_manage', { action: 'copy', name: im.name, to, background: true });
          message('info', `Copying ${im.name} to ${to}: see Tasks.`);
          taskLog(r.task.id);
        } catch (e) { message('error', `Copy: ${e.message}`); }
      });
      const ren = btn('edit', 'Rename…', { disabled: used.length > 0, title: used.length ? 'VMs are made from it' : '' });
      ren.addEventListener('click', async () => {
        const to = await promptDialog('Rename image', `New name for ${im.name}:`, { value: im.name, ok: 'Rename', pattern: IMAGE_NAME, hint: 'Letters, digits, . _ -' });
        if (to && to !== im.name) run(`Image ${im.name} renamed to ${to}.`, () => callTool('image_manage', { action: 'rename', name: im.name, to }));
      });
      const desc = btn('edit', 'Describe…');
      desc.addEventListener('click', async () => {
        const d = await promptDialog('Image description', `What ${im.name} contains (shown in vm_list_images and New VM):`, { value: im.description ?? '', ok: 'Save', multiline: true });
        if (d != null) run(`Description of ${im.name} saved.`, () => callTool('image_manage', { action: 'update', name: im.name, description: d }));
      });
      const del = btn('trash', 'Delete', { class: 'dl-btn dl-btn--small dl-btn--danger', disabled: used.length > 0, title: used.length ? 'Destroy its VMs first' : '' });
      del.addEventListener('click', async () => {
        if (!(await confirmDialog('Delete image', `Delete image ${im.name} (${fmtBytes(im.file_bytes)})? This cannot be undone.`, 'Delete'))) return;
        run(`Image ${im.name} deleted.`, () => callTool('image_manage', { action: 'delete', name: im.name }));
      });
      return el('tr', {},
        cell('Name', [el('span', { class: 'mono', text: im.name }), im.owner ? el('span', { class: 'dl-note', text: ` · ${im.owner}`, title: `Owner: ${im.owner}` }) : null]),
        cell('OS', [im.os, im.stealth ? 'stealth' : null, im.boot_mode && im.boot_mode !== im.os ? `boots ${im.boot_mode}` : null].filter(Boolean).join(', ')),
        cell('Virtual size', fmtBytes(im.virtual_size_bytes), 'num'),
        cell('On disk', fmtBytes(im.file_bytes), 'num'),
        cell('Changed', im.modified ? fmtDateTime(im.modified) : '—'),
        cell('Used by', used.length ? el('span', {}, ...used.flatMap((id, i) => [i ? ', ' : null, el('a', { href: `#vm=${encodeURIComponent(id)}`, text: id })])) : '—', 'mono'),
        cell('Description', im.description || '', 'wrap muted'),
        cell('Actions', el('span', { class: 'dl-actions' }, newVM, copy, ren, desc, del)));
    }) : [emptyRow(ig, 'No images. Deploy one from an ISO, or save a VM as one.')]));
    ig.foot.replaceChildren(el('span', { text: showing(list.length) }));
  };
  iRefresh.addEventListener('click', loadImages);

  // ISOs
  const sg = grid('ISOs', [{ label: 'Name' }, { label: 'Detected' }, { label: 'Label' }, { label: 'Size', cls: 'num' }, { label: 'Added' }, { label: 'Actions' }]);
  const sRefresh = btn('refresh', 'Refresh');
  const sBar = el('div', { class: 'dl-panelbar' }, sRefresh,
    el('a', { class: 'dl-btn dl-btn--small', href: '#wizard', onclick: () => sessionStorage.setItem('qfa.new.source', 'iso') }, icon('start'), 'Upload or deploy…'),
    el('span', { class: 'dl-note', text: 'A VM\'s Hardware tab inserts these into its CD drive.' }));
  const runS = runner(() => [sRefresh, ...sg.tbody.querySelectorAll('button')], () => loadISOs());
  const loadISOs = async () => {
    let list;
    try { list = (await callTool('iso_list', {})).isos ?? []; } catch (e) {
      sg.tbody.replaceChildren(emptyRow(sg, `Cannot list ISOs: ${e.message}`));
      return;
    }
    tb.setLabel('isos', `ISOs (${list.length})`);
    sg.tbody.replaceChildren(...(list.length ? list.map((s) => {
      const del = btn('trash', 'Delete', { class: 'dl-btn dl-btn--small dl-btn--danger' });
      del.addEventListener('click', async () => {
        if (!(await confirmDialog('Delete ISO', `Delete ${s.name} (${fmtBytes(s.size_bytes)})?`, 'Delete'))) return;
        runS(`${s.name} deleted.`, () => callTool('iso_delete', { name: s.name }));
      });
      const dl = s.download;
      return el('tr', {},
        cell('Name', [el('span', { class: 'mono', text: s.name }), s.owner ? el('span', { class: 'dl-note', text: ` · ${s.owner}`, title: `Owner: ${s.owner}` }) : null]),
        cell('Detected', dl ? status(`downloading ${dl.total ? Math.round((100 * dl.done) / dl.total) : '?'}%`, 'blue') : status(s.distro || s.os, s.os === 'other' ? 'gray' : 'green')),
        cell('Label', s.label || '—', 'mono'),
        cell('Size', fmtBytes(s.size_bytes), 'num'),
        cell('Added', s.modified ? fmtDateTime(s.modified) : '—'),
        cell('Actions', del));
    }) : [emptyRow(sg, 'No ISOs. Upload one, or download one by URL, on New VM → Deploy from an ISO.')]));
    sg.foot.replaceChildren(el('span', { text: showing(list.length) }));
  };
  sRefresh.addEventListener('click', loadISOs);

  // usage
  const usage = el('div', { class: 'dl-usage' });
  const kg = grid('Content', [{ label: 'Kind' }, { label: 'Items', cls: 'num' }, { label: 'On disk', cls: 'num' }, { label: 'Share' }, { label: 'Path' }, { label: 'What' }]);
  const vg = grid('VM disks', [{ label: 'VM' }, { label: 'ID' }, { label: 'On disk', cls: 'num' }]);
  const uRefresh = btn('refresh', 'Measure again');
  const loadUsage = async () => {
    let st;
    try { st = await callTool('storage_status', {}); } catch (e) {
      kg.tbody.replaceChildren(emptyRow(kg, `Cannot measure: ${e.message}`));
      return;
    }
    const used = st.total_bytes - st.free_bytes;
    const meter = (value, max, lbl) => el('meter', { min: 0, max: max || 1, value: value || 0, low: (max || 1) * 0.7, high: (max || 1) * 0.9, optimum: 0, 'aria-label': lbl });
    usage.replaceChildren(
      el('span', { class: 'dl-usage__label', text: 'Disk:' }), meter(used, st.total_bytes, 'Disk used'),
      el('span', { text: `${fmtBytes(used)} used, ${fmtBytes(st.free_bytes)} free of ${fmtBytes(st.total_bytes)} (${st.root}); qfa keeps ${fmtBytes(st.reserve_bytes)} free. Measured ${fmtDateTime(st.measured)}.` }));
    const kinds = st.kinds ?? [];
    const total = kinds.reduce((a, k) => a + k.bytes, 0) || 1;
    kg.tbody.replaceChildren(...kinds.map((k) => el('tr', {},
      cell('Kind', k.kind), cell('Items', String(k.items), 'num'), cell('On disk', fmtBytes(k.bytes), 'num'),
      cell('Share', meter(k.bytes, total, `${k.kind} share`)), cell('Path', k.path, 'mono muted'), cell('What', k.note || '', 'muted'))));
    kg.foot.replaceChildren(el('span', { text: `${fmtBytes(total)} in qfa's directories` }));
    const vms = st.vms ?? [];
    vg.tbody.replaceChildren(...(vms.length ? vms.map((x) => el('tr', {},
      cell('VM', el('a', { href: `#vm=${encodeURIComponent(x.path)}`, text: x.kind })), cell('ID', x.path, 'mono'), cell('On disk', fmtBytes(x.bytes), 'num')))
      : [emptyRow(vg, 'No VMs.')]));
    vg.foot.replaceChildren(el('span', { text: showing(vms.length) }));
  };
  uRefresh.addEventListener('click', loadUsage);

  const bk = backupsTab(go);
  const tb = tabs('storage', [
    { id: 'images', label: 'Images', content: [iBar, ig.wrap, ig.foot], onShow: loadImages },
    { id: 'isos', label: 'ISOs', content: [sBar, sg.wrap, sg.foot], onShow: loadISOs },
    { id: 'backups', label: 'Backups', content: bk.content, onShow: bk.load },
    { id: 'usage', label: 'Usage', pad: true, content: [el('div', { class: 'dl-toolbar' }, uRefresh), usage, kg.wrap, kg.foot, el('h2', { class: 'dl-subhead', text: 'VM disks' }), vg.wrap, vg.foot], onShow: loadUsage },
  ]);
  box0.append(head.root, tb.root);
  return { key: 'storage', update: () => {} };
}

// ------------------------------------------------------------------ VM: Hardware

export function vmHardwarePanel(id, vmByID, refresh) {
  let profiles = null;
  let isos = [];
  // processor and memory
  const f = { cpu: select([['', 'host']]), ram: text({ pattern: '[0-9]+[MGmg]', required: true }), cpus: num({ min: 1, max: 64, required: true }) };
  const apply = el('button', { class: 'dl-btn dl-btn--primary' }, icon('refresh'), 'Apply');
  const cpuForm = el('form', { class: 'dl-form' },
    row('CPU', f.cpu, 'host: the host\'s CPU; a profile: the real processor the guest sees (vm_cpu_profiles). Changing it changes what the guest sees: Windows may want to re-activate.'),
    row('RAM', f.ram, 'e.g. 8G'), row('vCPUs', f.cpus),
    el('div', { class: 'dl-form__row' }, el('span'), el('div', {}, apply, el('span', { class: 'dl-form__hint', text: ' A running VM is stopped, changed and started again: a cold boot.' }))));

  // disks
  const dg = grid('Disks', [{ label: 'Disk' }, { label: 'Bus' }, { label: 'Size', cls: 'num' }, { label: 'File' }, { label: 'Actions' }]);
  const add = { gib: num({ min: 1, max: 4096, value: 16, 'aria-label': 'Size of the new disk in GiB' }), bus: select([['virtio', 'virtio'], ['sata', 'SATA']], { 'aria-label': 'Bus of the new disk' }) };
  const addBtn = el('button', { class: 'dl-btn' }, icon('disk'), 'Add disk');
  const addForm = el('form', { class: 'dl-toolbar' }, el('span', { text: 'New disk:' }), add.gib, el('span', { text: 'GiB on' }), add.bus, addBtn,
    el('span', { class: 'dl-form__hint', text: 'Sparse qcow2: takes what the guest writes. The guest partitions and formats it.' }));

  // CD drive
  const cdState = el('p', { class: 'dl-form__hint' });
  const cd = { iso: select([['', '(empty)']], { 'aria-label': 'ISO for the CD drive' }), boot: box(false) };
  cd.boot.id = `cdboot-${id}`;
  const cdAdd = btn('cd', 'Add CD drive');
  const cdInsert = btn('cd', 'Insert');
  const cdEject = btn('stop', 'Eject');
  const cdBootApply = btn('refresh', 'Apply boot order');
  const cdRemove = btn('trash', 'Remove drive', { class: 'dl-btn dl-btn--small dl-btn--danger' });
  const cdHave = el('div', { class: 'dl-toolbar' }, cd.iso, cdInsert, cdEject,
    el('label', { for: cd.boot.id }, cd.boot, ' Boot from the CD first'), cdBootApply, cdRemove);

  // hot-plugged devices
  const hg = grid('Hot-plugged devices', [{ label: 'ID' }, { label: 'Driver' }, { label: 'Bus' }, { label: 'Disk' }, { label: 'Actions' }]);
  const hp = {
    driver: select([['nvme', 'NVMe disk (nvme)'], ['virtio-blk-pci', 'virtio disk (virtio-blk-pci)'], ['usb-storage', 'USB stick (usb-storage)'],
      ['edu', 'QEMU edu test device'], ['pci-testdev', 'PCI test device']], { 'aria-label': 'Device to hot-plug' }),
    name: text({ placeholder: 'name (optional)', pattern: '[A-Za-z0-9_\\-]{1,32}', 'aria-label': 'Device name', class: 'dl-field' }),
    mib: num({ min: 1, max: 65536, value: 64, 'aria-label': 'Disk size in MiB' }),
  };
  const hpBtn = el('button', { class: 'dl-btn' }, icon('start'), 'Plug in');
  const hpForm = el('form', { class: 'dl-toolbar' }, hp.driver, hp.name, hp.mib, el('span', { text: 'MiB (disks)' }), hpBtn);
  const hpNote = el('p', { class: 'dl-form__hint' });

  const all = () => [apply, addBtn, cdAdd, cdInsert, cdEject, cdBootApply, cdRemove, hpBtn, ...dg.tbody.querySelectorAll('button'), ...hg.tbody.querySelectorAll('button')];
  const run = runner(all, async () => { await refresh(); load(); });

  const load = async () => {
    const v = vmByID(id);
    if (!v) return;
    try {
      const [cp, il] = await Promise.all([profiles ? null : callTool('vm_cpu_profiles', {}), callTool('iso_list', {})]);
      if (cp) profiles = (cp.profiles ?? []).filter((c) => c.runs_here);
      isos = (il.isos ?? []).filter((s) => !s.download);
    } catch (e) { message('error', `Hardware: ${e.message}`); }
    fill(f.cpu, [['', `host (${v.stealth ? 'not for stealth VMs' : 'the host\'s CPU'})`], ...(profiles ?? []).map((c) => [c.name, `${c.name}: ${c.brand.replace(/\s+/g, ' ')} (${c.topology})`])]);
    f.cpu.value = v.cpu || '';
    f.ram.value = v.ram || '';
    f.cpus.value = String(v.cpus || '');
    // disks
    const disks = v.disks ?? [];
    const grow = (n, cur) => {
      const b = btn('edit', 'Grow…');
      b.addEventListener('click', async () => {
        const s = await promptDialog('Grow disk', `New size of disk ${n} in GiB (now ${cur}; disks only grow, the guest extends its partition):`, { value: String(cur * 2), ok: 'Grow', pattern: '[0-9]+' });
        if (!s) return;
        run(`Disk ${n} of ${label(v)} grown to ${s} GiB.`, () => whileStopped(v, 'Grow the disk', () => callTool('vm_disk', { vm_id: id, resize: n, resize_gib: Number(s) })));
      });
      return b;
    };
    dg.tbody.replaceChildren(
      el('tr', {}, cell('Disk', '0: the VM\'s disk'), cell('Bus', v.stealth ? 'SATA (onboard)' : 'qemux default'), cell('Size', v.disk_gib ? `${v.disk_gib} GiB` : '—', 'num'),
        cell('File', v.iso ? 'data.qcow2 (installing)' : `data.qcow2, overlay of ${v.image}`, 'mono muted'), cell('Actions', v.iso ? '—' : grow(0, v.disk_gib))),
      ...disks.map((d) => {
        const rm = btn('trash', 'Remove', { class: 'dl-btn dl-btn--small dl-btn--danger' });
        rm.addEventListener('click', async () => {
          if (!(await confirmDialog('Remove disk', `Remove disk ${d.id} (${d.gib} GiB) from ${label(v)} and delete its data? This cannot be undone.`, 'Remove'))) return;
          run(`Disk ${d.id} removed.`, () => whileStopped(v, 'Remove the disk', () => callTool('vm_disk', { vm_id: id, remove: d.id })));
        });
        return el('tr', {}, cell('Disk', String(d.id)), cell('Bus', d.bus === 'sata' ? 'SATA' : d.bus), cell('Size', `${d.gib} GiB`, 'num'),
          cell('File', `qfa-disk${d.id}.qcow2`, 'mono muted'), cell('Actions', el('span', { class: 'dl-actions' }, grow(d.id, d.gib), rm)));
      }));
    dg.foot.replaceChildren(el('span', { text: `${disks.length + 1} disk(s)` }));
    add.bus.querySelector('option[value="virtio"]').disabled = Boolean(v.stealth);
    if (v.stealth) add.bus.value = 'sata';
    // CD
    fill(cd.iso, [['', '(empty)'], ...isos.map((s) => [s.name, `${s.name}${s.distro ? ` (${s.distro})` : ''}`])]);
    const c = v.cdrom;
    cdAdd.hidden = Boolean(c) || Boolean(v.iso);
    cdHave.hidden = !c;
    if (c) {
      cd.iso.value = c.iso || '';
      cd.boot.checked = Boolean(c.boot);
    }
    cdState.textContent = v.iso ? 'An ISO install VM boots its ISO already.'
      : !c ? 'No CD drive. Adding one (SATA) needs the VM stopped; afterwards ISOs go in and out while it runs.'
        : `CD drive: ${c.iso || 'empty'}${c.boot ? ', boots first' : ''}.${running(v) ? ' Insert and Eject act at once.' : ''}`;
    // hot-plugged devices
    if (!running(v)) {
      hg.tbody.replaceChildren(emptyRow(hg, 'The VM is not running.'));
      hpForm.hidden = true;
      hpNote.textContent = 'Devices are plugged into a running VM (spare PCIe ports) and are gone after a restart; for lasting disks, use Disks above.';
    } else {
      hpForm.hidden = false;
      hpNote.textContent = 'Plugged into the running VM\'s spare PCIe ports, as a driver test would (device_add): gone after a restart.';
      try {
        const devs = (await callTool('device_list', { vm_id: id })).devices ?? [];
        hg.tbody.replaceChildren(...(devs.length ? devs.map((d) => {
          const rm = btn('stop', 'Unplug');
          rm.addEventListener('click', () => run(`${d.id} unplugged.`, () => callTool('device_del', { vm_id: id, name: d.id })));
          return el('tr', {}, cell('ID', d.id, 'mono'), cell('Driver', d.driver), cell('Bus', d.bus || '—', 'mono'), cell('Disk', d.disk || '—', 'mono muted'), cell('Actions', rm));
        }) : [emptyRow(hg, 'None.')]));
        hg.foot.replaceChildren(el('span', { text: showing(devs.length) }));
      } catch (e) { hg.tbody.replaceChildren(emptyRow(hg, `Cannot list devices: ${e.message}`)); }
    }
  };

  cpuForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const v = vmByID(id);
    if (!v) return;
    const a = { vm_id: id };
    if ((f.cpu.value || '') !== (v.cpu || '')) a.cpu = f.cpu.value || 'host';
    if (f.ram.value.trim() !== v.ram) a.ram = f.ram.value.trim();
    if (Number(f.cpus.value) !== v.cpus) a.cpus = Number(f.cpus.value);
    if (Object.keys(a).length === 1) { message('info', 'Nothing changed.'); return; }
    run(`${label(v)}: processor and memory changed.`, () => whileStopped(v, 'Change the hardware', () => callTool('vm_reconfigure', a)));
  });
  addForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const v = vmByID(id);
    if (!v) return;
    run(`${label(v)}: ${add.gib.value} GiB disk added.`, () => whileStopped(v, 'Add a disk', () => callTool('vm_disk', { vm_id: id, add_gib: Number(add.gib.value), bus: add.bus.value })));
  });
  cdAdd.addEventListener('click', () => {
    const v = vmByID(id);
    run(`${label(v)}: CD drive added.`, () => whileStopped(v, 'Add a CD drive', () => callTool('vm_cdrom', { vm_id: id, drive: true })));
  });
  cdRemove.addEventListener('click', () => {
    const v = vmByID(id);
    run(`${label(v)}: CD drive removed.`, () => whileStopped(v, 'Remove the CD drive', () => callTool('vm_cdrom', { vm_id: id, drive: false })));
  });
  const medium = (iso) => {
    const v = vmByID(id);
    const what = iso ? `${iso} inserted` : 'CD ejected';
    // A running VM's tray changes at once; a stopped VM's container is made again.
    run(`${label(v)}: ${what}.`, () => callTool('vm_cdrom', { vm_id: id, iso }));
  };
  cdInsert.addEventListener('click', () => { if (cd.iso.value) medium(cd.iso.value); else message('info', 'Choose an ISO first.'); });
  cdEject.addEventListener('click', () => medium(''));
  cdBootApply.addEventListener('click', () => {
    const v = vmByID(id);
    const boot = cd.boot.checked;
    run(`${label(v)}: ${boot ? 'boots from the CD first' : 'boots from its disk'}.`, () => whileStopped(v, 'Change the boot order', () => callTool('vm_cdrom', { vm_id: id, boot })));
  });
  hpForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const a = { vm_id: id, driver: hp.driver.value, name: hp.name.value.trim() || undefined };
    if (['nvme', 'virtio-blk-pci', 'usb-storage'].includes(a.driver)) a.disk_mib = Number(hp.mib.value) || undefined;
    run(`${a.driver} plugged in.`, () => callTool('device_add', a));
  });

  const root = el('div', {},
    el('h2', { class: 'dl-subhead', text: 'Processor and memory' }), cpuForm,
    el('h2', { class: 'dl-subhead', text: 'Disks' }), dg.wrap, dg.foot, addForm,
    el('h2', { class: 'dl-subhead', text: 'CD/DVD drive' }), cdState, cdAdd, cdHave,
    el('h2', { class: 'dl-subhead', text: 'Hot-plugged devices' }), hpNote, hg.wrap, hg.foot, hpForm);
  return { root, load };
}

// ------------------------------------------------------------------ VM: Options

export function vmOptionsPanel(id, vmByID, refresh, go) {
  const f = {
    name: text({ maxLength: 64 }),
    notes: el('textarea', { class: 'dl-field dl-field--wide', rows: 5, maxLength: 8192 }),
    tags: text({ placeholder: 'e.g. win, driver-x, keep', pattern: '[a-z0-9_.,\\- ]*' }),
    autostart: box(false),
    protect: box(false),
  };
  const save = el('button', { class: 'dl-btn dl-btn--primary' }, icon('edit'), 'Save options');
  const form = el('form', { class: 'dl-form' },
    row('Name', f.name), row('Notes', f.notes, 'For people: what the VM is for, credentials of test accounts, …'),
    row('Tags', f.tags, 'Comma-separated: lowercase letters, digits, . _ -; shown in the Overview'),
    check('Start with qfa', f.autostart, 'qfa starts the VM when qfa starts (after a host reboot).'),
    check('Protection', f.protect, 'The VM cannot be destroyed, by hand, by an agent or by expiry, while on.'),
    el('div', { class: 'dl-form__row' }, el('span'), el('div', {}, save)));

  // lifetime
  const lifeText = el('p', { class: 'dl-form__hint' });
  const ttl = text({ placeholder: 'e.g. 8h, 3d, none', class: 'dl-field', 'aria-label': 'New lifetime' });
  const setTTL = el('button', { class: 'dl-btn' }, icon('history'), 'Set lifetime');
  const pin = btn('pin', 'Pin');
  const ttlForm = el('form', { class: 'dl-toolbar' }, el('span', { text: 'Lifetime from now:' }), ttl, setTTL, pin);

  // clone
  const cl = { name: text({ class: 'dl-field', 'aria-label': 'Name of the clone' }) };
  const cloneBtn = el('button', { class: 'dl-btn' }, icon('copy'), 'Clone');
  const cloneForm = el('form', { class: 'dl-toolbar' }, el('span', { text: 'Name:' }), cl.name, cloneBtn);

  // save as image
  const im = { name: text({ class: 'dl-field', pattern: IMAGE_NAME, 'aria-label': 'Image name' }), desc: text({ class: 'dl-field dl-field--wide', 'aria-label': 'Image description', placeholder: 'what it contains' }) };
  const imBtn = el('button', { class: 'dl-btn' }, icon('picture'), 'Save as image');
  const imForm = el('form', { class: 'dl-toolbar' }, el('span', { text: 'Image name:' }), im.name, im.desc, imBtn);

  const all = () => [save, setTTL, pin, cloneBtn, imBtn];
  const run = runner(all, async () => { await refresh(); load(); });
  let dirty = false;
  for (const x of [f.name, f.notes, f.tags]) x.addEventListener('input', () => { dirty = true; });

  const load = () => {
    const v = vmByID(id);
    if (!v) return;
    if (!dirty) {
      f.name.value = v.name || '';
      f.notes.value = v.notes || '';
      f.tags.value = (v.tags ?? []).join(', ');
    }
    f.autostart.checked = Boolean(v.autostart);
    f.protect.checked = Boolean(v.protected);
    lifeText.textContent = v.pinned ? 'Pinned: the VM never expires.'
      : v.expires_at ? `Expires ${fmtDateTime(v.expires_at)}: it is then stopped, and destroyed after a grace period${v.protected ? ' (not while protected)' : ''}.` : 'Never expires.';
    pin.lastChild.textContent = v.pinned ? 'Unpin' : 'Pin: never expires';
    if (!cl.name.value) cl.name.value = `${v.name || v.id}-clone`;
    if (!im.name.value) im.name.value = (v.name || v.image || v.id).toLowerCase().replace(/[^a-z0-9._-]+/g, '-');
    imBtn.disabled = Boolean(v.iso);
  };

  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const tags = f.tags.value.split(/[,\s]+/).map((t) => t.trim()).filter(Boolean);
    run('Options saved.', async () => {
      await callTool('vm_options', { vm_id: id, name: f.name.value.trim(), notes: f.notes.value, tags, autostart: f.autostart.checked, protected: f.protect.checked });
      dirty = false;
    });
  });
  ttlForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    if (!ttl.value.trim()) { message('info', 'Give a lifetime, e.g. 8h.'); return; }
    run('Lifetime set.', () => callTool('vm_ttl', { vm_id: id, ttl: ttl.value.trim() }));
  });
  pin.addEventListener('click', () => {
    const v = vmByID(id);
    run(v?.pinned ? 'Unpinned.' : 'Pinned: it never expires.', () => callTool('vm_ttl', { vm_id: id, pinned: !v?.pinned }));
  });
  cloneForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const v = vmByID(id);
    if (!v) return;
    let made;
    run(`${label(v)} cloned.`, async () => {
      const ok = await whileStopped(v, 'Clone the VM', async () => {
        message('info', `Copying the disks of ${label(v)}…`);
        made = await callTool('vm_clone', { vm_id: id, name: cl.name.value.trim() || undefined });
      });
      if (ok && made?.id) setTimeout(() => go(`vm:${made.id}`), 300);
      return ok;
    });
  });
  imForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const v = vmByID(id);
    if (!v) return;
    const name = im.name.value.trim();
    (async () => {
      if (!(await confirmDialog('Save as image', `Power ${label(v)} off (ACPI) and save its disk as image ${name}? The VM stays stopped; new VMs can be made from the image (a template).`, 'Save'))) return;
      message('info', `Saving image ${name}… (minutes for a large disk)`);
      run(`Image ${name} saved: Storage → Images.`, () => callTool('image_create_from_vm', { vm_id: id, name, description: im.desc.value.trim() || undefined }));
    })();
  });

  const root = el('div', {},
    el('h2', { class: 'dl-subhead', text: 'Options' }), form,
    el('h2', { class: 'dl-subhead', text: 'Lifetime' }), lifeText, ttlForm,
    el('h2', { class: 'dl-subhead', text: 'Clone' }),
    el('p', { class: 'dl-form__hint', text: 'A full, independent copy: disks (overlays keep sharing the base image), hardware, notes and tags, with an identity of its own and no snapshots. The clone boots; a running VM is stopped for the copy and started again.' }),
    cloneForm,
    el('h2', { class: 'dl-subhead', text: 'Save as image (template)' }),
    el('p', { class: 'dl-form__hint', text: 'Flattens the VM\'s disk into a new base image that VMs are made from, like a Proxmox template. Extra disks are not part of it.' }),
    imForm);
  return { root, load };
}
