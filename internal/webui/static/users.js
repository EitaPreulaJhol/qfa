// Users, roles and API tokens (QFA_AUTH=users), as Proxmox's Permissions:
// admins manage every user; everyone manages their own password and tokens.
// Everything goes through the MCP tools user_manage and account.

import { el, icon, status, message, pageHead, section, grid, cell, emptyRow, showing, confirmDialog, promptDialog, fmtDateTime } from './kit.js';
import { callTool } from './tools.js';
import { row, text, select } from './manage.js';

const btn = (img, txt, props = {}) => el('button', { type: 'button', class: 'dl-btn dl-btn--small', ...props }, img ? icon(img) : null, txt);
const hint = (t) => el('p', { class: 'dl-form__hint', text: t });
const ROLES = [['admin', 'admin: everything'], ['operator', 'operator: every tool but users'], ['viewer', 'viewer: read-only']];
const TTLS = [['', 'never expires'], ['30d', '30 days'], ['90d', '90 days'], ['365d', '1 year']];
const when = (t) => (t ? fmtDateTime(t) : '—');
const pw = (props = {}) => el('input', { class: 'dl-field dl-field--mid', type: 'password', minLength: 8, maxLength: 256, ...props });

// showSecret: a new token, once, with how to use it.
async function showSecret(secret) {
  await promptDialog('API token created',
    'Copy the token now: qfa keeps only its hash and cannot show it again. MCP clients send it as "Authorization: Bearer <token>"; qfa\'s CLI reads it from QFA_TOKEN.',
    { value: secret, ok: 'Done' });
}

// tokensGrid lists a user's tokens; del(id) revokes one.
function tokensGrid(caption) {
  const g = grid(caption, [{ label: 'Name' }, { label: 'ID' }, { label: 'Role' }, { label: 'Created' }, { label: 'Expires' }, { label: 'Last used' }, { label: 'Actions' }]);
  const fill = (tokens, del) => {
    g.tbody.replaceChildren(...(tokens.length ? tokens.map((t) => {
      const expired = t.expires && new Date(t.expires) < new Date();
      const d = btn('trash', 'Revoke', { class: 'dl-btn dl-btn--small dl-btn--danger' });
      d.addEventListener('click', () => del(t));
      return el('tr', {}, cell('Name', t.name), cell('ID', t.id, 'mono'), cell('Role', t.role),
        cell('Created', when(t.created)), cell('Expires', expired ? status(`expired ${when(t.expires)}`, 'red') : when(t.expires)),
        cell('Last used', when(t.last_used)), cell('Actions', d));
    }) : [emptyRow(g, 'No tokens.')]));
    g.foot.replaceChildren(el('span', { text: showing(tokens.length) }));
  };
  return { g, fill };
}

function tokenForm(maxRole, create) {
  const name = text({ class: 'dl-field dl-field--mid', required: true, maxLength: 64, pattern: '[\\p{L}\\p{N} ._\\-]{1,64}', placeholder: 'e.g. claude-desktop', 'aria-label': 'Token name' });
  const roles = ROLES.filter(([r]) => ['viewer', 'operator', 'admin'].indexOf(r) <= ['viewer', 'operator', 'admin'].indexOf(maxRole));
  const role = select(roles.toReversed(), { 'aria-label': 'Token role' });
  const ttl = select(TTLS, { 'aria-label': 'Token lifetime' });
  const add = el('button', { class: 'dl-btn' }, icon('start'), 'Create token');
  const f = el('form', { class: 'dl-toolbar' }, el('span', { text: 'New token' }), name, role, ttl, add);
  f.addEventListener('submit', async (e) => {
    e.preventDefault();
    add.disabled = true;
    try {
      const out = await create({ token: name.value.trim(), role: role.value, ttl: ttl.value || undefined });
      f.reset(); // also clears the field's "invalid" look
      if (out.secret) await showSecret(out.secret);
    } catch (err) { message('error', `Create token: ${err.message}`); }
    add.disabled = false;
  });
  return f;
}

// ------------------------------------------------------------------ own account

function accountSection(me, reload) {
  const s = section(`Your account: ${me.user}`);
  if (me.via !== 'session' && me.via !== 'token') {
    s.body.append(hint('Signed in with QFA_TOKEN: it is no user account. Sign in as a user to change a password or own tokens.'));
    return { root: s.root, load() {} };
  }
  const old = pw({ autocomplete: 'current-password', required: true });
  const nw = pw({ autocomplete: 'new-password', required: true });
  const again = pw({ autocomplete: 'new-password', required: true });
  const save = el('button', { class: 'dl-btn' }, icon('edit'), 'Change password');
  const f = el('form', { class: 'dl-form dl-form--compact' },
    row('Role', el('span', { text: `${me.role}` }), me.role === 'viewer' ? 'Read-only: VM actions, the console and changes are refused.' : null),
    row('Current password', old), row('New password', nw, 'At least 8 characters. Changing it signs out your other sessions.'), row('Repeat it', again),
    row('', save));
  f.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (nw.value !== again.value) { message('error', 'The new passwords differ.'); return; }
    save.disabled = true;
    try {
      await callTool('account', { action: 'password', old_password: old.value, password: nw.value });
      message('info', 'Password changed: sign in again.');
      f.reset();
      setTimeout(() => { location.href = '/ui/login'; }, 1200);
    } catch (err) { message('error', `Change password: ${err.message}`); }
    save.disabled = false;
  });
  const t = tokensGrid('Your API tokens');
  const load = async () => {
    try {
      const out = await callTool('account', {});
      t.fill(out.user?.tokens ?? [], async (tok) => {
        if (!await confirmDialog('Revoke token', `Revoke the token "${tok.name}" (${tok.id})? The clients using it lose access at once.`, 'Revoke')) return;
        try { await callTool('account', { action: 'token_delete', token: tok.id }); } catch (err) { message('error', err.message); }
        reload();
      });
    } catch (err) { t.g.tbody.replaceChildren(emptyRow(t.g, err.message)); }
  };
  s.body.append(f, el('h2', { class: 'dl-subhead', text: 'API tokens' }),
    hint('For MCP clients (agents) and scripts: each token acts as you, with at most your role.'),
    t.g.wrap, t.g.foot, tokenForm(me.role, async (a) => {
      const out = await callTool('account', { action: 'token_create', ...a });
      reload();
      return out;
    }));
  return { root: s.root, load };
}

// ------------------------------------------------------------------ every user (admins)

function usersSection(me, reload) {
  const s = section('Users', { flush: true });
  const g = grid('Users', [{ label: 'User' }, { label: 'Role' }, { label: 'VMs' }, { label: 'State' }, { label: 'Created' }, { label: 'Last sign-in' }, { label: 'Tokens', cls: 'num' }, { label: 'Actions' }], { tall: true });
  const detail = el('div');
  let selected = null;
  const name = text({ class: 'dl-field dl-field--mid', required: true, pattern: '[a-z][a-z0-9._\\-]{0,31}', maxLength: 32, placeholder: 'user name', 'aria-label': 'User name', autocapitalize: 'none' });
  const role = select(ROLES.toReversed(), { 'aria-label': 'Role' });
  const pass = pw({ autocomplete: 'new-password', required: true, placeholder: 'password (8+ characters)', 'aria-label': 'Password' });
  const add = el('button', { class: 'dl-btn' }, icon('start'), 'Add user');
  const f = el('form', { class: 'dl-toolbar' }, el('span', { text: 'New user' }), name, role, pass, add);
  f.addEventListener('submit', async (e) => {
    e.preventDefault();
    add.disabled = true;
    try {
      await callTool('user_manage', { action: 'add', name: name.value.trim(), role: role.value, password: pass.value });
      message('info', `User ${name.value.trim()} added.`);
      f.reset();
      reload();
    } catch (err) { message('error', `Add user: ${err.message}`); }
    add.disabled = false;
  });

  const update = async (u, args, what) => {
    try {
      await callTool('user_manage', { action: 'update', name: u.name, ...args });
      message('info', `${u.name}: ${what}.`);
    } catch (err) { message('error', `${u.name}: ${err.message}`); }
    reload();
  };
  const showDetail = (u) => {
    selected = u?.name ?? null;
    if (!u) { detail.replaceChildren(); return; }
    const t = tokensGrid(`Tokens of ${u.name}`);
    t.fill(u.tokens, async (tok) => {
      if (!await confirmDialog('Revoke token', `Revoke ${u.name}'s token "${tok.name}" (${tok.id})?`, 'Revoke')) return;
      try { await callTool('user_manage', { action: 'token_delete', name: u.name, token: tok.id }); } catch (err) { message('error', err.message); }
      reload();
    });
    detail.replaceChildren(el('h2', { class: 'dl-subhead', text: `API tokens of ${u.name}` }), t.g.wrap, t.g.foot,
      tokenForm(u.role, (a) => callTool('user_manage', { action: 'token_create', name: u.name, ...a }).finally(reload)));
  };

  const load = async () => {
    let users;
    try { users = (await callTool('user_manage', { action: 'list' })).users ?? []; } catch (err) {
      g.tbody.replaceChildren(emptyRow(g, err.message));
      return;
    }
    g.tbody.replaceChildren(...users.map((u) => {
      const roleSel = select(ROLES, { 'aria-label': `Role of ${u.name}`, class: 'dl-field dl-field--small' });
      roleSel.value = u.role;
      roleSel.addEventListener('change', () => update(u, { role: roleSel.value }, `role ${roleSel.value}`));
      const self = u.name === me.user;
      const scope = select([['own', 'own and shared'], ['all', 'every VM']], { 'aria-label': `VMs of ${u.name}`, class: 'dl-field dl-field--small', disabled: u.role === 'admin' });
      scope.value = u.role === 'admin' || u.all_vms ? 'all' : 'own';
      scope.addEventListener('change', () => update(u, { all_vms: scope.value === 'all' }, scope.value === 'all' ? 'works on every VM' : 'works on its own and shared VMs'));
      const tokens = btn('edit', 'Tokens');
      tokens.addEventListener('click', () => showDetail(u));
      const reset = btn('edit', 'Password…');
      reset.addEventListener('click', async () => {
        const p = await promptDialog(`Password of ${u.name}`, 'A new password (at least 8 characters). Their sessions end.', { ok: 'Set password', pattern: '.{8,256}', hint: 'At least 8 characters.' });
        if (p) update(u, { password: p }, 'password set');
      });
      const toggle = btn(u.disabled ? 'play' : 'stop', u.disabled ? 'Enable' : 'Disable', { disabled: self });
      toggle.addEventListener('click', () => update(u, { disabled: !u.disabled }, u.disabled ? 'enabled' : 'disabled'));
      const del = btn('trash', 'Delete', { class: 'dl-btn dl-btn--small dl-btn--danger', disabled: self });
      del.addEventListener('click', async () => {
        if (!await confirmDialog('Delete user', `Delete the user ${u.name} and their ${u.tokens.length} API token(s)?`, 'Delete')) return;
        try { await callTool('user_manage', { action: 'delete', name: u.name }); message('info', `User ${u.name} deleted.`); } catch (err) { message('error', err.message); }
        if (selected === u.name) showDetail(null);
        reload();
      });
      return el('tr', { class: selected === u.name ? 'is-selected' : null },
        cell('User', [el('strong', { text: u.name }), self ? el('span', { class: 'dl-note', text: ' (you)' }) : null]),
        cell('Role', roleSel),
        cell('VMs', scope),
        cell('State', u.disabled ? status('disabled', 'gray') : status('enabled', 'green')),
        cell('Created', when(u.created)), cell('Last sign-in', when(u.last_login)),
        cell('Tokens', String(u.tokens.length), 'num'),
        cell('Actions', el('span', { class: 'dl-actions' }, tokens, reset, toggle, del)));
    }));
    g.foot.replaceChildren(el('span', { text: showing(users.length) }));
    if (selected) showDetail(users.find((u) => u.name === selected));
  };
  s.body.append(el('div', { class: 'dl-panelbar' },
    el('span', { class: 'dl-note', text: 'admin: everything, users included · operator: every tool but users · viewer: read-only tools; no VM actions, console or uploads. A role change applies at once. VMs: operators and viewers work on the VMs they made and those shared with them (a VM\'s Permissions tab), or on every VM.' })),
  g.wrap, g.foot, f, el('div', { class: 'dl-pad' }, detail));
  return { root: s.root, load };
}

// ------------------------------------------------------------------ page

export function usersPage(box, me) {
  const admin = me.role === 'admin';
  const head = pageHead(admin ? 'Users and API tokens' : 'Account',
    admin ? 'Who may use qfa and how: users sign in to this UI; API tokens let MCP clients in, each as a user, with at most its role.'
      : 'Your password and the API tokens your MCP clients use.');
  const parts = [];
  const reload = () => parts.forEach((p) => p.load());
  if (!me.access_control) {
    box.append(head.root, el('div', { class: 'dl-pad' }, hint('Access control is off: anyone reaching the UI (or with QFA_TOKEN, when set) may do everything. Start qfa-server with QFA_AUTH=users to have users, roles and API tokens; the first start creates the user admin (password in QFA_ROOT/auth/initial-admin-password, or QFA_ADMIN_PASSWORD).')));
    return { cleanup() {} };
  }
  parts.push(accountSection(me, reload));
  if (admin) parts.push(usersSection(me, reload));
  box.append(head.root, ...parts.toReversed().map((p) => p.root));
  reload();
  return { cleanup() {} };
}
