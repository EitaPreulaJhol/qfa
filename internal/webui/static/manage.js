// Managing VMs from the UI: a VM's Network tab (mode, NICs, hardware) and
// the ISO deploy bar. The New VM wizard is in wizard.js. Everything goes
// through the MCP tools (callTool), as an agent's calls would.

import { el, icon, status, message, grid, cell, emptyRow, showing, confirmDialog } from './kit.js';
import { callTool } from './tools.js';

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

const NETWORKS = [
  ['none', 'none: no network at all'],
  ['isolated', 'isolated: internet only (no host, no local networks)'],
  ['nat', 'nat: unfiltered outbound access'],
];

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
  // network mode (RAM, vCPUs and the rest: the Hardware tab)
  const f = { network: select(NETWORKS) };
  const apply = el('button', { class: 'dl-btn dl-btn--primary' }, icon('refresh'), 'Apply');
  const hw = el('form', { class: 'dl-form dl-form--compact' },
    row('Network', f.network),
    el('div', { class: 'dl-form__row' }, el('span'), el('div', {}, apply,
      el('span', { class: 'dl-form__hint', text: ' A running VM is stopped (ACPI shutdown), changed and started again: a cold boot. Snapshots taken with other hardware may not restore.' }))));

  const busy = (on) => { for (const b of [reload, capStart, capStop, apply, ...g.tbody.querySelectorAll('button')]) b.disabled = on; };
  const load = async () => {
    const v = vmByID(id);
    if (v) f.network.value = v.network || 'none';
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
    if (Object.keys(a).length === 1) { message('info', 'Nothing changed.'); return; }
    const running = Boolean(v.container_state) && ['running', 'restarting'].includes(v.container_state);
    if (running && !(await confirmDialog('Change network', `Stop VM ${v.name || v.id}, change it and start it again? The guest is shut down (killed after 30 s).`, 'Stop and change'))) return;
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
    el('h2', { class: 'dl-subhead', text: 'Network mode' }), hw);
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

export { row, check, text, num, select, box, fill, NETWORKS };
