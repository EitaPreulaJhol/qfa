// The New VM page: a VM from nothing on one screen. Pick a system, look at
// the name, size and login, press Create; the page follows the task until
// the VM is up and says how to get in. It makes the same call agents make
// (vm_quick_create), and hands over to one: with a task instead of a form,
// or with the finished VM. The wizard (wizard.js) has every other option.

import { el, icon, fmtBytes, pageHead, message } from './kit.js';
import { callTool } from './tools.js';

const TASK_KEY = 'qfa.create.task'; // the creation this tab follows
// The password of the VM being made, by task: only in this page's memory, so
// it survives moving around the UI but not a reload.
const secrets = new Map();
let seq = 0;
const nid = (p) => `${p}-${++seq}`;

// ------------------------------------------------------------------ copying

// copyBox shows text to copy: a command or a prompt.
function copyBox(label, { rows } = {}) {
  const id = nid('cp');
  const out = rows
    ? el('textarea', { id, class: 'dl-field nv-copy__text', rows, readOnly: true, spellcheck: 'false' })
    : el('input', { id, class: 'dl-field nv-copy__text mono', readOnly: true, spellcheck: 'false' });
  const b = el('button', { type: 'button', class: 'dl-btn dl-btn--small' }, icon('copy'), 'Copy');
  b.addEventListener('click', async () => {
    out.select();
    // The clipboard API needs a secure context (localhost or HTTPS).
    try { await navigator.clipboard.writeText(out.value); b.lastChild.textContent = 'Copied'; } catch { b.lastChild.textContent = 'Selected: press Ctrl/⌘ C'; }
    setTimeout(() => { b.lastChild.textContent = 'Copy'; }, 2500);
  });
  return { root: el('div', { class: 'nv-copy' }, el('label', { for: id, text: label }), out, b), set: (t) => { out.value = t; }, button: b };
}

// ------------------------------------------------------------------ prompts for agents

// As newVMPrompt and useVMPrompt (internal/mcpserver/quicktools.go).
const newPrompt = (task) => `Task: ${task || '<what you want done>'}\n\nUse the qfa MCP server. Pick a system with os_catalog and create a VM for this with vm_quick_create (os, name=<short task name>, wait=600). `
  + 'When the task is done, work in the VM with guest_exec. Take snapshot_create "clean" before changing anything important. '
  + "Finish by telling me the VM's id, what you set up and how to reach it. Do not destroy the VM.";
const usePrompt = (id, name, task) => `Task: ${task || '<what you want done>'}\n\nUse the qfa MCP server, in the existing VM ${name || id} (vm_id ${id}): do not create another one. Start with vm_status; run commands with guest_exec, `
  + 'or serial_send if the guest agent is not up. Take snapshot_create "before-agent" first, so the changes can be undone. '
  + 'Finish by telling me what you changed. Do not destroy the VM.';

// agentPanel turns a task into a prompt for an agent: for a new VM, or in
// the one vm() gives.
function agentPanel({ me, vm }) {
  const task = el('textarea', { id: nid('ag'), class: 'dl-field', rows: 3, placeholder: vm ? 'e.g. install nginx and serve /srv/www' : 'e.g. a PostgreSQL 17 server with a test database' });
  const prompt = copyBox('Give this to your agent', { rows: 7 });
  const connect = copyBox('First time? Connect Claude Code to this server');
  const secured = me()?.access_control;
  connect.set(`claude mcp add --transport http qfa ${location.origin}/mcp${secured ? ' --header "Authorization: Bearer <your API token>"' : ''}`);
  const sync = () => {
    const v = vm?.();
    prompt.set(v ? usePrompt(v.id, v.name, task.value.trim()) : newPrompt(task.value.trim()));
  };
  task.addEventListener('input', sync);
  sync();
  return { sync, focus: () => task.focus(), root: el('div', { class: 'nv-agent' },
    el('label', { for: task.id, text: vm ? 'What should the agent do in this VM?' : 'What is the VM for?' }), task,
    prompt.root, connect.root,
    el('p', { class: 'dl-form__hint', text: `Any MCP client works, at ${location.origin}/mcp.${secured ? ' API tokens are made in the Account page.' : ''} What the agent does shows live under Agent activity.` })) };
}

// handoffDialog hands an existing VM to an agent.
export function handoffDialog(v, me) {
  const p = agentPanel({ me: () => me, vm: () => v });
  const id = nid('ho');
  const d = el('dialog', { class: 'hpsm-modal__box hpsm-modal__box--wide', 'aria-labelledby': id },
    el('h1', { class: 'hpsm-modal__head', id, text: `Hand ${v.name || v.id} to an agent` }),
    el('form', { method: 'dialog' }, el('div', { class: 'hpsm-modal__body hpsm-modal__body--stack' }, p.root),
      el('div', { class: 'hpsm-modal__actions' }, el('button', { class: 'dl-btn', value: 'close', text: 'Close' }))));
  document.body.append(d);
  d.addEventListener('close', () => d.remove(), { once: true });
  d.showModal();
  p.focus();
}

// ------------------------------------------------------------------ the page

// A password people can read out and type on a console: no look-alikes.
function newPassword() {
  const abc = 'abcdefghjkmnpqrstuvwxyz23456789'; // 31
  const out = [];
  while (out.length < 12) for (const b of crypto.getRandomValues(new Uint8Array(24))) if (b < 248 && out.length < 12) out.push(abc[b % 31]);
  return [0, 4, 8].map((i) => out.slice(i, i + 4).join('')).join('-');
}

const NETS = {
  isolated: ['Internet only', 'The VM reaches the internet, not this host or its networks.'],
  nat: ['Internet and local network', 'The VM also reaches this host and its networks. This host has no isolated network.'],
  none: ['No network', 'No SSH either: use the console here. The guest agent cannot be downloaded.'],
};
const STEPS = [['download', 'Get the system'], ['create', 'Create the VM'], ['boot', 'First boot'], ['ready', 'Ready']];

export function createPage(root, { go, me }) {
  const head = pageHead('New VM', 'Pick a system and press Create. It is downloaded the first time, then ready for the next VM.');
  let host = null;
  let sizes = [];
  let choice = null; // { kind: 'os' | 'image', id, cloud }
  let timer = 0;
  let gone = false;

  // -------------------------------------------------------------- the form
  const systems = el('div', { class: 'nv-cards', role: 'radiogroup', 'aria-label': 'System' });
  const own = el('div', { class: 'nv-cards', role: 'radiogroup', 'aria-label': 'Your images' });
  const ownBox = el('details', { class: 'nv-own', hidden: true }, el('summary', { text: 'Your images' }), own);
  const f = {
    name: el('input', { id: nid('nv'), class: 'dl-field', maxLength: 64, autocomplete: 'off', spellcheck: 'false' }),
    size: el('select', { id: nid('nv'), class: 'dl-field' }),
    net: el('select', { id: nid('nv'), class: 'dl-field' }),
    user: el('input', { id: nid('nv'), class: 'dl-field', value: 'qfa', required: true, pattern: '[a-z_][a-z0-9_\\-]{0,31}', title: 'lowercase letters, digits, _ -', autocomplete: 'off', spellcheck: 'false' }),
    password: el('input', { id: nid('nv'), class: 'dl-field mono', value: newPassword(), maxLength: 128, autocomplete: 'off', spellcheck: 'false' }),
    key: el('textarea', { id: nid('nv'), class: 'dl-field mono', rows: 2, spellcheck: 'false', placeholder: 'ssh-ed25519 AAAA…' }),
  };
  const netHint = el('span', { class: 'dl-form__hint' });
  const field = (label, input, ...hint) => el('div', { class: 'nv-field' }, el('label', { for: input.id, text: label }), input, ...hint);
  const login = el('fieldset', { class: 'nv-login' }, el('legend', { text: 'Login' }),
    el('div', { class: 'nv-row' }, field('User', f.user), field('Password', f.password, el('span', { class: 'dl-form__hint', text: 'Made up for you: keep it, it is not shown again.' }))),
    el('details', {}, el('summary', { text: 'Use an SSH key' }), field('Public key', f.key)));
  const noLogin = el('p', { class: 'dl-form__hint', hidden: true, text: 'This image is not a cloud image: sign in with the users it already has.' });
  const create = el('button', { type: 'submit', class: 'dl-btn dl-btn--primary nv-create' }, icon('start'), 'Create VM');
  const what = el('span', { class: 'dl-note' });
  const form = el('form', { class: 'nv-form' },
    el('h2', { text: '1. System' }), systems, ownBox,
    el('p', { class: 'nv-more' }, 'Windows, an ISO, kernel debugging or other hardware? ', el('a', { href: '#wizard', text: 'All options' }), ' · ',
      el('a', { href: '#wizard', onclick: () => sessionStorage.setItem('qfa.new.source', 'iso'), text: 'Install from an ISO' })),
    el('h2', { text: '2. Machine' }),
    el('div', { class: 'nv-row' }, field('Name', f.name), field('Size', f.size), field('Network', f.net, netHint)),
    login, noLogin,
    el('div', { class: 'nv-submit' }, create, what));

  const sync = () => {
    const cloud = choice?.cloud ?? true;
    login.hidden = !cloud;
    login.disabled = !cloud;
    noLogin.hidden = cloud;
    netHint.textContent = NETS[f.net.value]?.[1] ?? '';
    create.disabled = !choice;
    what.textContent = choice?.download ? `Downloads about ${choice.download} MB first, checksum verified.` : choice ? 'No download needed.' : '';
    f.name.placeholder = choice ? `${choice.id}-…` : '';
  };
  f.net.addEventListener('change', sync);

  const card = (group, c, title, line, badge, checked) => {
    const input = el('input', { type: 'radio', name: 'nv-system', value: c.id, checked });
    const pick = () => { choice = c; sync(); };
    input.addEventListener('change', pick);
    if (checked) pick();
    group.append(el('label', { class: 'nv-card' }, input, el('span', { class: 'nv-card__body' },
      el('strong', { text: title }), el('span', { class: 'dl-form__hint', text: line }), badge)));
  };
  const badge = (ready, text) => el('span', { class: `nv-badge${ready ? ' is-ready' : ''}`, text });

  const load = async () => {
    try {
      const [cat, im] = await Promise.all([callTool('os_catalog', {}), callTool('vm_list_images', {})]);
      if (gone) return;
      host = cat.host_runtime;
      sizes = cat.sizes;
      const mine = (im.images ?? []).filter((i) => !cat.systems.some((s) => s.id === i.name) && !i.stealth && (i.os !== 'windows' || host.windows && (host.kind === 'docker' || ['uefi', 'legacy'].includes(i.boot_mode))));
      systems.replaceChildren();
      own.replaceChildren();
      cat.systems.forEach((s, i) => card(systems, { kind: 'os', id: s.id, cloud: true, download: s.ready ? 0 : s.download_mib },
        `${s.name} ${s.version}`, s.description, badge(s.ready, s.ready ? 'Ready' : `${s.download_mib} MB download`), i === 0));
      for (const i of mine) {
        card(own, { kind: 'image', id: i.name, cloud: i.os === 'linux' && Boolean(i.cloud_init) }, i.name,
          i.description || i.os, badge(true, i.virtual_size_bytes ? `${fmtBytes(i.virtual_size_bytes)} disk` : 'Ready'), false);
      }
      ownBox.hidden = !mine.length;
      f.size.replaceChildren(...sizes.map((s) => el('option', { value: s.id, text: `${s.id[0].toUpperCase()}${s.id.slice(1)}: ${s.cpus} CPU, ${s.ram}B RAM, ${s.disk_gib} GB` })));
      f.size.value = 'medium';
      f.net.replaceChildren(...host.networks.map((n) => el('option', { value: n, text: NETS[n]?.[0] ?? n })));
      hostNote.hidden = !host.note;
      hostNote.textContent = host.note ?? '';
      sync();
    } catch (e) {
      message('error', `New VM: ${e.message}`);
    }
  };

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!choice) return;
    const keys = f.key.value.split('\n').map((x) => x.trim()).filter(Boolean);
    if (choice.cloud && !f.password.value && !keys.length) { message('warning', 'Give the login a password or an SSH key, or nobody can sign in.'); return; }
    create.disabled = true;
    const secret = choice.cloud ? f.password.value : '';
    try {
      const t = await callTool('vm_quick_create', {
        [choice.kind]: choice.id, name: f.name.value.trim() || undefined, size: f.size.value, network: f.net.value,
        ...(choice.cloud ? { user: f.user.value.trim(), password: f.password.value || undefined, ssh_keys: keys } : {}),
      });
      sessionStorage.setItem(TASK_KEY, t.id);
      if (secret) secrets.set(t.id, secret);
      follow(t.id, true);
    } catch (e) {
      message('error', `Create VM: ${e.message}`);
    } finally {
      sync();
    }
  });

  // -------------------------------------------------------------- progress
  const run = el('section', { class: 'nv-run', hidden: true, 'aria-live': 'polite' });
  const follow = async (id, focus) => {
    clearTimeout(timer);
    let t;
    try { t = await callTool('task_info', { task_id: id }); } catch {
      // The task is gone (an old one, or not this user's).
      sessionStorage.removeItem(TASK_KEY);
      showForm();
      return;
    }
    if (gone) return;
    form.hidden = true;
    run.hidden = false;
    renderRun(t);
    if (focus) run.querySelector('h2')?.focus();
    if (!t.ended) timer = setTimeout(() => follow(id), 1500);
  };
  const showForm = () => {
    clearTimeout(timer);
    sessionStorage.removeItem(TASK_KEY);
    run.hidden = true;
    form.hidden = false;
    f.password.value = newPassword();
    f.name.value = '';
    load();
  };
  const button = (label, fn, primary) => {
    const b = el('button', { type: 'button', class: `dl-btn${primary ? ' dl-btn--primary' : ''}`, text: label });
    b.addEventListener('click', fn);
    return b;
  };
  let shown = ''; // what renderRun last built, not to rebuild under the user
  const bar = el('progress', { max: 1, 'aria-label': 'Progress' });
  const last = el('p', { class: 'dl-note' });
  const renderRun = (t) => {
    bar.value = t.progress ?? 0;
    last.textContent = (t.log ?? []).at(-1) ?? '';
    const key = [t.id, t.step, t.state, t.vm].join('|');
    if (key === shown) return;
    shown = key;
    const at = STEPS.findIndex(([s]) => s === t.step);
    const failed = t.ended && t.state !== 'done';
    const r = t.result ?? {};
    const secret = secrets.get(t.id);
    const steps = el('ol', { class: 'nv-steps' }, ...STEPS.map(([, label], i) => {
      const st = failed && i === at ? 'failed' : i < at || (t.ended && !failed) ? 'done' : i === at ? 'now' : 'todo';
      return el('li', { class: `is-${st}`, 'aria-current': st === 'now' ? 'step' : null }, el('span', { text: label }),
        el('span', { class: 'nv-sr', text: { done: ' (done)', now: ' (in progress)', failed: ' (failed)', todo: '' }[st] }));
    }));
    const title = failed ? 'The VM could not be created' : t.ended ? `${r.name} is ready` : t.title;
    const body = [el('h2', { tabIndex: -1, text: title }), steps];
    if (!t.ended) {
      body.push(bar, last, secret ? el('p', {}, 'Password: ', el('code', { text: secret }), el('span', { class: 'dl-form__hint', text: ' Keep it: qfa does not store it.' })) : null, el('p', { class: 'dl-form__hint', text: 'You can leave this page: it goes on, and Tasks lists it.' }),
        el('div', { class: 'nv-submit' }, t.vm ? button('Watch it boot', () => go(`vm:${t.vm}`)) : null,
          button('Cancel', async () => { try { await callTool('task_cancel', { task_id: t.id }); } catch (e) { message('error', `Cancel: ${e.message}`); } })));
    } else if (failed) {
      body.push(el('p', { class: 'nv-error', text: t.error || t.state }),
        el('div', { class: 'nv-submit' }, button('Try again', showForm, true), t.vm ? button('Open the VM', () => go(`vm:${t.vm}`)) : null));
    } else {
      const facts = [];
      const fact = (k, ...v) => facts.push(el('dt', { text: k }), el('dd', {}, ...v));
      if (r.user) fact('User', el('code', { text: r.user }));
      if (secret) fact('Password', el('code', { text: secret }), el('span', { class: 'dl-form__hint', text: ' Keep it: qfa does not store it.' }));
      else if (r.user) fact('Password', 'the one set when it was created');
      fact('Agents', r.guest_agent ? 'can run commands in it (guest agent up)' : 'guest agent not up');
      body.push(el('dl', { class: 'wz-summary' }, ...facts));
      if (r.ssh) { const c = copyBox('Sign in from this host'); c.set(r.ssh); body.push(c.root); }
      if (r.note) body.push(el('p', { class: 'dl-note', text: r.note }));
      body.push(el('div', { class: 'nv-submit' }, button('Open the VM', () => go(`vm:${r.vm_id}`), true),
        button('Hand to an agent…', () => handoffDialog({ id: r.vm_id, name: r.name }, me())),
        button('Create another', () => { secrets.delete(t.id); showForm(); })));
    }
    run.replaceChildren(...body.filter(Boolean));
  };

  // -------------------------------------------------------------- layout
  const hostNote = el('p', { class: 'nv-hostnote', hidden: true });
  const agent = agentPanel({ me });
  root.append(head.root, el('div', { class: 'nv' },
    el('div', { class: 'nv-main' }, hostNote, form, run),
    el('aside', { class: 'nv-side', 'aria-labelledby': 'nv-agent-title' }, el('h2', { id: 'nv-agent-title', text: 'Or let an agent do it' }), agent.root)));
  load();
  const id = sessionStorage.getItem(TASK_KEY);
  if (id) follow(id);
  return { key: 'new', cleanup: () => { gone = true; clearTimeout(timer); } };
}
