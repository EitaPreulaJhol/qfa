// A VM's Files tab: files taken out of the guest, dumps and captures kept.

import { el, icon, fmtBytes, fmtDateTime, message, grid, cell, emptyRow, showing, confirmDialog } from './kit.js';
import { callTool } from './tools.js';
import { row, text } from './manage.js';
import { taskLog } from './ops.js';

export function vmFilesPanel(id) {
  const path = text({ required: true, maxLength: 4096, spellcheck: 'false', placeholder: '/var/log/*.log' });
  const note = text({ placeholder: 'optional', maxLength: 1024 });
  const go = el('button', { type: 'submit', class: 'dl-btn dl-btn--primary' }, icon('disk'), 'Collect');
  const keep = (what, label) => {
    const b = el('button', { type: 'button', class: 'dl-btn' }, label);
    b.addEventListener('click', () => start('artifact_save', { what }, b));
    return b;
  };
  const form = el('form', { class: 'dl-form dl-form--compact' },
    row('Guest path', path, 'Absolute; * and ? match several files. The copy stays on the qfa host, also after the VM is destroyed.'),
    row('Note', note),
    el('div', { class: 'dl-form__actions' }, go, keep('dump', 'Keep latest memory dump'), keep('capture', 'Keep packet captures')));
  const g = grid('Collected files', [{ label: 'Collected' }, { label: 'Name' }, { label: 'Kind' }, { label: 'Size', cls: 'num' }, { label: 'SHA-256' }, { label: 'Note' }, { label: 'Actions' }]);

  async function start(tool, args, button) {
    button.disabled = true;
    try {
      const t = await callTool(tool, { vm_id: id, note: note.value, wait: 0, ...args });
      await taskLog(t.id);
      const poll = async () => {
        const s = await callTool('task_info', { task_id: t.id });
        if (!s.ended) { setTimeout(() => poll().catch(() => {}), 1500); return; }
        await load();
      };
      await poll();
    } catch (e) { message('error', `Files: ${e.message}`); }
    button.disabled = false;
  }
  form.addEventListener('submit', (e) => { e.preventDefault(); start('guest_file_pull', { path: path.value }, go); });

  async function load() {
    let list;
    try { list = (await callTool('artifact_list', { vm_id: id })).artifacts ?? []; } catch (e) {
      g.tbody.replaceChildren(emptyRow(g, e.message));
      return;
    }
    g.tbody.replaceChildren(...(list.length ? list.map((a) => {
      const del = el('button', { type: 'button', class: 'dl-btn dl-btn--small dl-btn--danger' }, icon('trash'), 'Delete');
      del.addEventListener('click', async () => {
        if (!(await confirmDialog('Delete file', `Delete ${a.name} (${fmtBytes(a.size)})?`, 'Delete'))) return;
        try { await callTool('artifact_delete', { artifact_id: a.id }); } catch (e) { message('error', e.message); }
        load();
      });
      return el('tr', {},
        cell('Collected', fmtDateTime(a.created)),
        cell('Name', el('a', { href: `/ui/api/artifacts/${encodeURIComponent(a.id)}`, title: a.source, text: a.name }), 'wrap'),
        cell('Kind', a.truncated ? `${a.kind} (truncated)` : a.kind),
        cell('Size', fmtBytes(a.size), 'num'),
        cell('SHA-256', el('span', { title: a.sha256, text: `${a.sha256.slice(0, 12)}…` }), 'mono'),
        cell('Note', a.note || '—', 'wrap'),
        cell('Actions', el('span', { class: 'dl-actions' }, del)));
    }) : [emptyRow(g, 'Nothing collected yet.')]));
    g.foot.replaceChildren(el('span', { text: showing(list.length) }));
  }
  return { root: el('div', {}, form, g.wrap, g.foot), load };
}
