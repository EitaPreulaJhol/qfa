[qfa](../README.md) › Users, roles and API tokens

# Users, roles and API tokens

Optional, and off by default.

Off by default: anyone who reaches qfa (with `QFA_TOKEN`, when it is set)
may do everything. With `QFA_AUTH=users` in `deploy/.env`, qfa has users:

- The first start creates the user `admin`. Its password is
  `QFA_ADMIN_PASSWORD`, or a random one written to
  `$QFA_ROOT/auth/initial-admin-password`. Change it, then delete the file.
- Each user has a role:
  - `admin`: everything, users included;
  - `operator`: every tool but `user_manage`;
  - `viewer`: the read-only tools. A viewer also cannot do VM actions, use
    the console, upload or clean up from the UI.
- The web UI asks for a user name and password. The session cookie is
  HttpOnly and SameSite=Strict. Sessions end after 12 hours idle or 7 days
  at most; they survive a restart of qfa-server (kept by hash in
  `$QFA_ROOT/auth/sessions.json`).
- After 5 failed sign-ins, the user name and the address are locked out for
  a while, longer after each further failure.
- MCP clients send an API token as `Authorization: Bearer <token>`; qfa's
  CLI reads it from `QFA_TOKEN`. A token acts as its user, with at most the
  user's role, and may expire. `QFA_TOKEN` itself stays an admin token.
- Disabling a user, changing their password or deleting them signs them
  out at once. A role change also applies at once.
- **Per VM**, as Proxmox's VM permissions: a VM belongs to the user who
  made it (also through a restore, a clone, a fork or an ISO deploy).
  Operators and viewers see and use only their VMs and the VMs shared with
  them; a share is `operator` or `viewer` and gives at most the user's own
  role. Admins, and users set to work on every VM (`all_vms`), see all.
  Other users' VMs are missing from every list (VMs, network, storage,
  backups, tasks), and calls naming them are refused. The VM's
  *Permissions* tab in the web UI shares it.
- The activity feed shows each user their own calls and the calls on the
  VMs they own; admins and `all_vms` users see everything.
- Images and ISOs belong to who made them (a copy, an import, a VM saved
  as an image, an ISO deploy; an upload or download). Everyone sees and
  uses them; only the owner or an admin renames, changes or deletes one,
  and only admins those made before owners. Cleanups (`gc` other than a
  dry run, removing leftovers) are for admins.
- VMs made before VMs had owners show *no owner* to admins, and only
  admins and `all_vms` users see them until an admin gives them to a user
  (`vm_access owner=`, or the VM's *Permissions* tab).

| Tool | What it does |
|---|---|
| `user_manage` | Admins: list, add, update (role, password, disabled, `all_vms`), delete users; create and revoke their tokens. The last admin cannot be removed or demoted. |
| `vm_access` | A VM's owner and shares: shows them; the owner or an admin shares (`shares {user: operator\|viewer\|""}`); admins give the VM to another user (`owner`). |
| `account` | Your own account: who you are, your password, your API tokens. |

Users live in `$QFA_ROOT/auth/users.json`, with passwords as PBKDF2-SHA256
(600 000 rounds) and tokens as SHA-256. A new token's secret is shown only
once. The audit log (`audit.jsonl`) records who called each tool. Passwords
and token secrets never appear in the audit log or the activity feed; a
cloud-init password is kept as a SHA-512 crypt hash.

In the web UI, the *Users* page (named *Account* for operators and viewers)
manages users and tokens, and the top bar shows who is signed in, with
*Sign out*.
