# OpsDeck — local server control dashboard

Dashboard for the servers exported from `~/.ssh/config`.
Start it with `OPSDECK_HOST=0.0.0.0 ./run.sh` to listen on
`http://0.0.0.0:8787` so authenticated users on the same network can open it via
this machine's LAN IP (for example `http://<this-machine-LAN-IP>:8787`); `./run.sh` and
`app/server.py` default to `127.0.0.1`. It uses your
existing local `ssh` / `scp` binaries, keys, agent, certificates and ProxyJump
routes. Nothing in `~/.ssh/config` was modified.

## Files

| File | Purpose |
|---|---|
| `inventory/servers.yaml` | Exported inventory: normalized IDs, groups, proxy jumps, notes |
| `inventory/alerts.yaml` | Alert thresholds (global defaults + per-server overrides); auto-created on first save |
| `inventory/watchlist.yaml` | Pinned services/containers for the health watchlist; auto-created on first pin |
| `inventory/auth.sqlite3` | Users, roles/permissions, hashed sessions, hashed email OTPs, SSH public keys and the audit log; created on first run |
| `inventory/auth_settings.yaml` | Admin-configured SMTP email settings (optional; env vars override) |
| `inventory/ssh_config` | Auto-generated normalized SSH config used by the dashboard (`ssh -F inventory/ssh_config <id>`) |
| `generate_config.py` | Regenerates `inventory/ssh_config` from the YAML |
| `app/server.py` | Python backend (stdlib + PyYAML) — routes, SSH, nginx discovery, auth middleware |
| `app/auth.py` | Stdlib authentication/RBAC/OTP/SMTP/Keycloak OIDC/audit data layer |
| `app/static/` | Dashboard UI (`index.html`, `style.css`, `app.js`, `theme-init.js`) |
| `run.sh` | Regenerate config and start the dashboard |
| `Dockerfile`, `docker-compose.yml`, `docker-entrypoint.sh` | Hardened container deployment |

## Start

```bash
cd ~/test
./run.sh
# local:   http://127.0.0.1:8787
# network: http://<this-machine-LAN-IP>:8787
```

To restrict it to this machine only, run `OPSDECK_HOST=127.0.0.1 ./run.sh`.

Change port if needed:

```bash
./run.sh --port 9000
```

On a fresh clone, create your local inventory from the example first (live
inventory and credentials are intentionally git-ignored):

```bash
cp inventory/servers.example.yaml inventory/servers.yaml
```

## What the dashboard can do

- **Dark & light theme**: use the **Light / Dark** button in the top bar (or on
  the sign-in card) to switch between the dark cockpit and a bright, soft-blue
  light theme. The choice is saved in `localStorage` (`opsdeck.theme`) so it
  survives reloads and is applied before the page paints; charts, modals,
  terminals, alerts and status colours all adapt to the active theme.
- **Inventory sidebar** grouped by whatever groups are defined in your inventory,
  with a persistent **Hide offline / Show offline** toggle, a per-group **hide**
  control, and a group scope selector. Both the sidebar and the overview can
  hide whole groups or show only one selected group (restore hidden groups from
  the sidebar or the overview group bar); the currently open server stays
  visible when offline hiding is active.
- **All servers overview** cards sorted with online servers first, still-checking
  servers next, and unreachable/offline servers last. A group bar lets you
  hide/unhide any group, show only one group, and see how many servers are
  currently shown.
- **Live status** for every server (online/offline, latency, hostname, uptime,
  load, memory, root-disk usage, CPU count, kernel), refreshed every 30 seconds.
- **Remote command runner** per server with output, stderr, exit code and timing.
  Includes presets for disk, memory, top processes, Docker, failed systemd units,
  listening ports and recent SSH auth logs. Command history with ↑ / ↓.
- **Upload files** from your browser to a server via `scp`
  (destination can be a directory ending in `/` or a full file path).
- **Download files** from a server to your browser via `scp`.
- **SSH password support (session only)**: if a server or jump host asks for a
  password, enter it under *SSH passwords* on that server's page. Passwords are
  kept in backend memory only (never written to disk) and disappear when the
  dashboard restarts. They are supplied to `ssh`/`scp` through a temporary
  `SSH_ASKPASS` helper (`app/askpass.py`), so public-key auth is still tried first.
- **Add server dialog**: click **+ Add** in the sidebar to add a server (id,
  label, group, host, port, user, optional ProxyJump, identity, certificate,
  note). It appends to `inventory/servers.yaml` and regenerates
  `inventory/ssh_config` automatically.
- **Edit server dialog**: click **Edit server** on a server's page to change every
  field — id/alias, label, group, host, port, user, ProxyJump, identity file,
  certificate file and note. Clearing an optional field removes it. Renaming an
  id automatically updates other servers that reference it as their
  `proxy_jump`, and migrates any in-memory password to the new id.
- **Per-server status charts**: selecting a server shows interactive SVG charts
  for CPU load (% of cores), memory %, disk / usage and SSH latency. Samples are
  collected from each status check and kept in browser `localStorage` (up to 120
  per server); hover/touch any chart for a tooltip, and use **clear history** to
  reset the selected server's samples.
- **Top CPU, memory & disk consumers**: on each server page, the busiest
  processes by CPU (shown as a share of the whole machine, with the single-core
  figure in the subtitle), the top processes by RSS (with % of total RAM) and
  the largest directories on `/` (with % of the whole disk, share of used space,
  their largest subdirectory as top consumer, and the root disk's
  used/total/free summary), each with absolute percentage bars. Offline servers
  show an unreachable notice instead.
- **Per-server Services & Docker**: inside the selected server's page, two tabs
  list that server's **systemd services** (running/failed) and **Docker
  containers** (all states, with Compose project detection), with search and a
  **Scan** button. Selecting a service/container shows Start / Restart / Stop /
  Logs actions plus a command palette; clicking a common command loads it into
  an editable input, which you can modify before pressing **Run**. State-changing
  actions trigger a rescan of that server. Docker discovery finds `docker` on
  the SSH `PATH` or in `/usr/bin`, `/usr/local/bin` and `/snap/bin`, and if the
  login user cannot access the daemon directly it retries via the user's
  rootless socket (`/run/user/<uid>/docker.sock` or
  `~/.docker/run/docker.sock`) and then `sudo -n docker` / `sudo docker`.
  When a daemon is reachable through sudo/rootless, the container actions,
  logs, Compose and maintenance commands automatically use the same prefix.
  If `sudo` needs a password, enter it under *SSH passwords* (the **Sudo** row;
  it defaults to the target SSH password) and OpsDeck feeds it to `sudo` over
  stdin, never argv. If Docker is installed but unreachable (e.g. the user is
  not in the `docker` group and no sudo password is available) the Docker tab
  shows the exact daemon/sudo error instead of silently reporting zero
  containers.
- **Automatic retry policy**: a server that fails (unreachable, auth or
  authorization error) is attempted once. Automatic refreshes reuse the cached
  failure instead of retrying; press **Check now** / **Refresh**, or save new
  SSH/sudo credentials, to retry. Workload and nginx discovery follow the same
  rule: **Scan** and **Refresh domains** are the manual retries.
- **Live log streaming**: click **Live logs** on any service or container, or
  **Logs** on a Compose stack, to open a streaming viewer (`journalctl -f`,
  `docker logs -f`, or `docker compose logs -f` over Server-Sent Events). The
  viewer supports pause/resume, clear, reconnect, auto-scroll and keeps the last
  ~600 KB of output in the browser.
- **Nginx domains & proxy routes per server**: when a server runs nginx as a
  systemd service or a Docker container, every `server_name` domain is listed
  as a tag under the server in the sidebar, the overview cards and the server
  header, and an explicit **Nginx** panel on the server page lists each domain
  with its ports, `location → proxy_pass` routes and serving service/container.
  Configs are read from the effective `nginx -T` dump plus `nginx.conf`,
  `conf.d`, `sites-enabled` and `sites-available` (also inside nginx
  containers). Each `location` block's `proxy_pass` is parsed into the upstream
  scheme, host and port, e.g. `app.example.com` → `/` → `http://10.0.0.10:5173`,
  `/api/` → `http://10.0.0.10:8000`, `/admin/` → `http://10.0.0.10:5174`.
  Click a domain tag or **Ports & details** to see the domain's attached ports
  (published host ports for containers as well as the ports nginx listens on),
  bind/local IPs, proxy routes, which service/container serves it, and which
  other hosts use each port. Long tag lists collapse to **+N more** in compact
  views. Domains are scanned in the background and cached for five minutes; use
  **Refresh nginx** in the server panel or **Refresh domains** in the dialog to
  rescan on demand. The Nginx panel is collapsed by default; click its title (or
  the chevron) to expand/collapse it, and the preference is remembered in the
  browser. Requires the `domains.view` permission.
- **Docker Compose stack controls**: in the Docker tab, detected Compose projects
  are grouped into a stack strip showing how many containers are running, with
  **Up -d**, **Restart**, **Stop**, **Down**, **Pull & update** and **Logs**
  buttons for the whole stack.
- **Bulk actions & maintenance**: per-server bulk controls start/restart failed
  services, start stopped containers, or restart/stop all containers. A
  maintenance row shows Docker disk usage and (with confirmation) prunes stopped
  containers, unused images, or vacuums the journal to 7 days. Output, exit code
  and duration appear in a terminal panel on the page.
- **Alerts & thresholds**: the **Alerts** button in the top bar opens the alerts
  panel and shows the active alert count. Alerts cover unreachable servers (can be
  disabled), memory %, disk %, CPU load as % of cores, SSH latency, and pinned
  watchlist workloads that are down/missing. **Thresholds** edits global defaults
  and optional per-server overrides, saved to `inventory/alerts.yaml`. Every
  signed-in user can turn desktop notifications on or off from **Account** (or
  the Alerts panel) for their own browser. The choice is stored per browser
  (keyed by account) with the account preference as the default, and enabling
  requests this browser's notification permission. A test-notification button
  verifies delivery.
- **Health watchlist**: pin any service or container with the ☆ button (or from
  the selected workload's actions). Pinned items appear in a per-server watchlist
  with live up/down/missing status, **Logs** and **Open** shortcuts, and trigger
  alerts when they are not healthy. Pins are stored in `inventory/watchlist.yaml`.
- **Process kill**: each row in *Top CPU consumers* and *Top memory consumers*
  has a **kill** button that asks for confirmation and sends `SIGTERM` to that
  PID on the selected server.
- **SSH key authorization panel**: on a server's page, pick one of your local
  `~/.ssh/*.pub` keys (or paste a custom OpenSSH public key) and click
  **Authorize key on server**. It appends the key to `~/.ssh/authorized_keys`
  over the current SSH connection (password or key), sets `700`/`600`
  permissions, and skips duplicates.
- ProxyJump hosts and tenants work transparently because they were normalized in
  the generated SSH config.

## Authentication, roles & onboarding

OpsDeck now requires a signed-in user for everything except the auth endpoints.
It binds to `127.0.0.1` by default; if you expose it on a network, put it behind
TLS (or set `OPSDECK_COOKIE_SECURE=1` with HTTPS) and configure SMTP so OTP
emails can be delivered.

- **First run / setup**: when no users exist, the UI shows a *Create
  administrator* form (name, email, password, SSH public key). The first account
  becomes Administrator with all permissions (`*`) and is signed in
  automatically. Configure **Admin → Email / SMTP** afterward so sign-in
  verification codes can be emailed. No free SMTP provider sends mail
  anonymously — you need a free relay account (e.g. Brevo, SMTP2GO, Mailjet,
  Resend, or a Gmail app password) and its SMTP credentials.
- **Sign-in with email OTP**: `POST /api/auth/login` verifies email + password
  (rate-limited, lockout on repeated failures) and sends a 6-digit code (10-minute
  TTL, max 5 attempts, 20-second resend cooldown). `POST /api/auth/login/verify`
  checks the code and sets an HttpOnly session cookie (7-day TTL, hashed tokens
  in SQLite). If SMTP is not configured, OTP delivery fails with a clear error.
- **Self-signup**: the sign-in screen links to *Create account* (name, email,
  password, SSH public key). After email-OTP verification the account enters
  `pending_approval` and cannot sign in until an administrator approves it and
  assigns a role and server access.
- **Keycloak / OIDC single sign-on**: configure one or more Keycloak realms
  entirely from `.env` (or Docker Compose environment variables). When
  `OPSDECK_OIDC_ISSUER` (or `OPSDECK_KEYCLOAK_URL` + `OPSDECK_KEYCLOAK_REALM`)
  and `OPSDECK_OIDC_CLIENT_ID` are set, a **Sign in with Keycloak** button
  appears on the sign-in screen and authenticates via the OpenID Connect
  authorization-code flow with PKCE, state cookie, nonce and ID-token signature
  verification. The client secret and Keycloak tokens stay on the backend.
  Existing OpsDeck accounts are linked on first SSO login by verified email;
  new Keycloak users are auto-provisioned as `pending_approval` (approve them
  under **Admin → Users**) unless `OPSDECK_OIDC_DEFAULT_ROLE` assigns an
  OpsDeck role immediately. Roles, permissions, server access and SSH keys are
  still managed inside OpsDeck and apply to SSO users the same way. Complete
  the initial local administrator setup once before using SSO; local sign-in
  remains available as a fallback. To switch OpsDeck between an office and main
  Keycloak server, edit the issuer/client values in `.env` and restart. See
  [Keycloak / OIDC setup](#keycloak--oidc-setup) below for the exact variables
  and Keycloak client settings.
- **Forced password change**: accounts created by an admin (which receive a
  generated temporary password) and newly verified signup accounts must change
  their password on first sign-in before any dashboard API is usable.
- **Roles & permissions**: Administrator (system role, `*`, all servers) and
  Operator/Viewer starter roles are seeded. Admins can create/edit/delete custom
  roles with granular permissions: `servers.view`, `status.view`, `domains.view`,
  `workloads.view`, `insights.view`, `alerts.view`, `logs.view`,
  `alerts.manage`, `command.run`, `upload.files`, `download.files`,
  `workloads.manage`, `ssh.authorize`, `credentials.manage`, `servers.manage`,
  `users.manage`, `roles.manage`, `settings.manage`, `audit.view`. Only the
  wildcard Administrator role (`*`) gets all-server access. Every other role —
  including roles with `servers.manage` (add/edit inventory entries) — can only
  see and operate on the servers explicitly granted to that user in
  **Admin → Users**. The backend enforces permissions and per-server access on
  every endpoint, and the UI hides
  panels and buttons the current role cannot use. Role edits apply to existing
  sessions immediately on the backend; open dashboards pick the new permissions
  up within 30 seconds (or as soon as the tab regains focus), without re-login.
- **User management (Admin → Users)**: create users (with role, status, SSH
  public keys, allowed servers and optional or generated temporary password),
  edit/approve pending signups, delete users, and retry key provisioning. A
  temporary-password banner shows the generated password once after creation.
  Server grants/revokes use an interactive picker: searchable and filterable
  by group or access state, clickable server cards with clear Granted /
  Will grant / Will revoke states, quick **Grant visible / Grant all / Clear
  all** actions, and a live pending-changes summary (with a warning when a
  revocation will also remove that user's SSH keys from those servers).
- **SSH key onboarding & provisioning**: each account can store up to 12
  labelled OpenSSH public keys — one per computer/device — as a visual key
  manager under **Account** (or via the signup/admin forms). Each card shows
  the device label, key type/comment, SHA-256 fingerprint once saved, and
  unsaved-change state; adding a key provisions it and removing a key revokes
  just that key from the user's servers. Whenever a user is granted
  access to a server (directly, via a role change, or when their keys change),
  OpsDeck appends those public keys to `authorized_keys` on that server through
  the server's configured SSH access and reports per-server provisioning status
  (queued/running/ok/failed) in the admin user cards, with a **Provision keys**
  retry action. All-server roles are provisioned across the whole inventory.
  **Key removal on access denial**: when a server is removed from a user, a role
  change or live role-permission edit takes away all-server access, or the
  account is disabled/deleted, OpsDeck searches `~/.ssh/authorized_keys` on the
  lost servers and removes that
  user's public keys (matching key type + blob, preserving key options/other
  keys). Deleting an individual SSH key also removes just that key from every
  server the user's keys were ever provisioned to, including servers whose
  access was removed earlier. OpsDeck remembers those server associations in
  the auth database, so deleting a key or a user still revokes from all
  associated servers after a restart or earlier access change, even when
  another key remains. Keys still assigned to another active user with access
  to that server are kept. Removal runs in the background and reports
  per-server status
  (queued/running/removed/not_found/failed/kept_shared) with a **Retry key
  removal** action for failures; failures after user deletion remain retryable
  through `POST /api/admin/users/revoke`. Re-activating a disabled user
  re-provisions their keys automatically.
  SSH public keys are private to their owner: only the signed-in user can read
  their own keys (Account modal, `/api/auth/status`, `/api/auth/keys`). Admin
  endpoints (`/api/admin/users`) expose only `ssh_key_count`/`has_ssh_keys` and
  never return another user's key material; admins can still replace a user's
  keys or retry provisioning by submitting new keys.
- **SMTP settings (Admin → Email / SMTP)**: enable/disable delivery and set
  host, port, security (`starttls`, `ssl`, `none`), username, password, From
  address and public URL; passwords are write-only (never returned to the
  browser). A test-email form sends a live test message. The following
  environment variables override saved values: `OPSDECK_SMTP_HOST`,
  `OPSDECK_SMTP_PORT`, `OPSDECK_SMTP_USER`, `OPSDECK_SMTP_PASSWORD`,
  `OPSDECK_SMTP_SECURITY`, `OPSDECK_SMTP_FROM`, `OPSDECK_PUBLIC_URL`.
- **Audit log (Admin → Audit log)**: records setup, logins/logouts, failed
  logins, signup/verification, user/role changes, key changes, provisioning,
  key removal/revocation, SMTP changes and test emails, with actor, target,
  detail and timestamp.
- **Account modal**: any signed-in user can manage their own per-device SSH
  keys (label, add/remove, fingerprint, sync status),
  toggle desktop notifications for their own browser (with browser permission
  status, test notification and a per-browser override persisted alongside the
  per-account default), change their password, and view/copy/download a
  generated **SSH config file** for the servers they can access. The config
  lists each server's `Host`, `HostName`, `User`, `Port`, optional `ProxyJump`,
  and an example `IdentityFile` path (the usual `~/.ssh/id_ed25519` or matching
  `~/.ssh/id_rsa`/id_ecdsa name for their key type). Administrators can open
  the same generated config for any user from **Admin → Users → SSH config**.
  The light/dark theme button is also available on the sign-in card before
  signing in.

### Keycloak / OIDC setup

1. In Keycloak (for the office realm or your main realm), create an **OpenID
   Connect** client for OpsDeck:
   - Client authentication: **On** (confidential client with a secret) is
     recommended; public clients with PKCE also work if you leave the secret
     empty.
   - Standard flow: **Enabled**.
   - Valid redirect URI: `https://<opsdeck-host>/api/auth/oidc/callback`
     (use `http://` if OpsDeck is served over plain HTTP).
   - Make sure the default client scopes include **email**, **profile** and
     **openid** so the ID token / userinfo contain `email`, `name` and
     `email_verified`.
2. Copy `.env.example` to `.env` (or edit your existing `.env`) and fill in the
   values for the realm you want. The app loads `.env` automatically when
   started with `python3 app/server.py` or `./run.sh`; Docker Compose passes the
   same variables into the container. Existing process environment variables
   take precedence over `.env`.

   ```dotenv
   # Public URL of this OpsDeck install (also used in OTP emails)
   OPSDECK_PUBLIC_URL=https://opsdeck.example.com

   # Keycloak realm issuer — switch these values to move between Keycloaks
   OPSDECK_OIDC_ISSUER=https://keycloak.example.com/realms/office
   OPSDECK_OIDC_CLIENT_ID=opsdeck
   OPSDECK_OIDC_CLIENT_SECRET=replace-with-client-secret

   # Optional: explicit callback URL if it differs from PUBLIC_URL
   # OPSDECK_OIDC_REDIRECT_URI=https://opsdeck.example.com/api/auth/oidc/callback
   ```

   Instead of the full issuer URL you can also set
   `OPSDECK_KEYCLOAK_URL=https://keycloak.example.com` and
   `OPSDECK_KEYCLOAK_REALM=office`; `OPSDECK_KEYCLOAK_CLIENT_ID` and
   `OPSDECK_KEYCLOAK_CLIENT_SECRET` are accepted as aliases for the OIDC client
   values.
3. Restart OpsDeck. Once the initial local administrator account exists, the
   sign-in screen shows **Sign in with Keycloak**. The first SSO login for an
   email already present in OpsDeck links to that account; unknown users are
   created as `pending_approval` unless `OPSDECK_OIDC_DEFAULT_ROLE` names an
   existing OpsDeck role. Approve users and assign roles/server access under
   **Admin → Users** as usual.
4. To use a different Keycloak server (for example your main office Keycloak),
   change the issuer/client values in `.env` and restart OpsDeck. Keep the
   callback URL in Keycloak matching `OPSDECK_OIDC_REDIRECT_URI` (or
   `OPSDECK_PUBLIC_URL` + `/api/auth/oidc/callback`).

Optional OIDC variables:

| Variable | Default | Purpose |
|---|---|---|
| `OPSDECK_OIDC_ENABLED` | auto | On automatically when issuer + client ID are set; set `0` to temporarily disable SSO without removing config |
| `OPSDECK_OIDC_ISSUER` | — | Realm issuer URL, e.g. `https://keycloak.example.com/realms/office` |
| `OPSDECK_KEYCLOAK_URL`, `OPSDECK_KEYCLOAK_REALM` | — | Shorthand used to build the issuer when `OPSDECK_OIDC_ISSUER` is empty |
| `OPSDECK_OIDC_CLIENT_ID`, `OPSDECK_OIDC_CLIENT_SECRET` | — | OIDC client credentials (aliases `OPSDECK_KEYCLOAK_CLIENT_ID` / `_SECRET`) |
| `OPSDECK_OIDC_REDIRECT_URI` | derived | Exact callback URL registered in Keycloak |
| `OPSDECK_OIDC_SCOPES` | `openid profile email` | Requested scopes |
| `OPSDECK_OIDC_BUTTON_LABEL` | `Sign in with Keycloak` | Label on the SSO button |
| `OPSDECK_OIDC_AUTO_PROVISION` | `1` | Create unknown SSO users (`pending_approval` unless a default role is set) |
| `OPSDECK_OIDC_DEFAULT_ROLE` | — | Existing OpsDeck role automatically assigned to newly provisioned SSO users |
| `OPSDECK_OIDC_REQUIRE_VERIFIED_EMAIL` | `1` | Require Keycloak `email_verified` before linking/creating an account |

SSO sign-out clears the OpsDeck session; the Keycloak browser session may stay
signed in until you sign out of Keycloak as well.

### Deployment & environment variables

```bash
# ./run.sh binds 127.0.0.1:8787 by default; set the host for LAN access:
OPSDECK_HOST=0.0.0.0 OPSDECK_PORT=8787 ./run.sh
# local-only:
OPSDECK_HOST=127.0.0.1 ./run.sh
# mark session cookies Secure when served over HTTPS (TLS-terminating proxy)
OPSDECK_COOKIE_SECURE=1 ./run.sh
# development/testing only: show the OTP in the UI notice instead of requiring
# delivered email (bypasses SMTP delivery; never use in production)
OPSDECK_DEV_OTP=1 ./run.sh
```

`--host` and `--port` flags also work and override the env defaults. A local
`.env` file (git-ignored) is loaded automatically at startup without overriding
variables already set in the process environment. Keep db/internal files
(`inventory/auth.sqlite3`, `inventory/auth_settings.yaml`) private to the
OpsDeck process.

### Run with Docker

`Dockerfile`, `docker-compose.yml` and `docker-entrypoint.sh` package OpsDeck as
a hardened container:

- unprivileged `opsdeck` user (UID/GID 1000 by default),
- read-only root filesystem with tmpfs for `/tmp` and `~/.ssh`,
- all Linux capabilities dropped and `no-new-privileges`,
- no inventory, credentials or SSH keys baked into the image,
- a healthcheck against `/api/auth/status`.

Host `~/.ssh` is mounted **read-only** and copied into the container's tmpfs at
startup, so the host SSH config is never modified; `known_hosts` updates stay
inside the container. `inventory/` is the only persistent state (servers,
auth DB, SMTP settings, generated SSH config).

```bash
cp .env.example .env       # set OPSDECK_UID/GID to your user, optional SMTP/port
docker compose up -d --build
docker compose logs -f
# open http://<this-machine>:8787
```

Notes:

- The container UID/GID must own (or be able to write) `./inventory` and read
  your SSH keys. Use `OPSDECK_UID=$(id -u)` / `OPSDECK_GID=$(id -g)` in `.env`.
- SMTP can be configured in the mounted `inventory/auth_settings.yaml` (Admin →
  Email / SMTP) or with the `OPSDECK_SMTP_*` variables in `.env`.
- Keycloak / OIDC SSO is configured with the `OPSDECK_OIDC_*` (or
  `OPSDECK_KEYCLOAK_*`) variables in `.env`; see
  [Keycloak / OIDC setup](#keycloak--oidc-setup).
- Set `OPSDECK_COOKIE_SECURE=1` when serving over HTTPS (also recommended when
  using Keycloak so the OIDC state and session cookies are Secure).
- SSH-agent forwarding is optional: uncomment the `SSH_AUTH_SOCK` volume in
  `docker-compose.yml` and export the variable.
- In-memory SSH/sudo passwords still disappear on container restart; sessions
  and all other settings are stored in `inventory/auth.sqlite3`.

## Normalizing an exported SSH config

OpsDeck's inventory is a clean, explicit YAML file rather than a copy of
`~/.ssh/config`. When preparing `inventory/servers.yaml`:

- Split duplicate or case-colliding `Host` aliases into unique IDs
  (OpenSSH host matching is case-insensitive, so `web` and `WEB` would merge).
- Replace `RequestTTY` / `RemoteCommand` patterns with `ProxyJump` entries or
  explicit commands so non-interactive `ssh` and `scp` calls work reliably.
- Do not copy placeholder entries, Git remotes, or commented-out hosts as live
  servers.
- Never copy plaintext passwords found in SSH config comments into the
  inventory. Rotate those passwords and remove the comments instead.
- Keep `inventory/servers.yaml` and all other runtime files private; they are
  excluded by `.gitignore`.

## Add or edit a server

Edit `inventory/servers.yaml`, then restart via `./run.sh` or run
`python3 generate_config.py` while the server is running. Supported fields:

```yaml
- id: my-server            # unique, used as the ssh alias/API id
  label: My Server         # shown in UI
  group: Production
  host: 10.0.0.5
  port: 22
  user: root
  proxy_jump: jump-host      # optional, alias from this file or user@host
  identity: ~/.ssh/id_ed25519   # optional
  certificate: ~/.ssh/id_ed25519-cert.pub  # optional
  note: "optional note"
```

Test an entry manually with:

```bash
ssh -F inventory/ssh_config my-server 'hostname; uptime'
```

## Notes / limits

- SSH runs with `StrictHostKeyChecking=accept-new`; unknown hosts are accepted on
  first connection. When no password is stored for a server/jump host, SSH runs
  with `BatchMode=yes` (key/agent auth only). When you save a session password,
  the temporary `SSH_ASKPASS` helper supplies it with public-key auth still tried
  first.
- Alert thresholds, server overrides and watchlist pins are dashboard data stored
  under `inventory/`; `~/.ssh/config` is never modified.
- Live logs and workload actions run as SSH subprocesses per request. Closing the
  log modal aborts the stream and terminates its remote `journalctl`/`docker
  logs` process group.
- Commands time out after 120 seconds from the UI (API accepts 1–600s).
- Uploads are limited to 80 MB per request.
- If a host reports "Host key verification failed", remove its stale entry from
  `~/.ssh/known_hosts` locally (or connect once manually to verify).

## Why servers can show offline

The dashboard runs status checks directly from this machine, so "offline" means
the SSH check from here failed. Common causes:

| Symptom in the UI | Likely cause / fix |
|---|---|
| `Connection timed out`, `banner exchange` timeout, `Connection refused` | Network unreachable from this machine (VPN off, firewall/allowlist, server down, or a private IP not routable from here). Private/corporate networks may need a VPN. The dashboard cannot fix routing. |
| `Permission denied (publickey)` | The SSH server rejected every key you offered. Compare with `ssh -v <alias>` manually; key may have been rotated/removed on server, or a different key/user is needed. |
| `Permission denied (publickey,password)` / `ssh_askpass` errors | Server accepts password auth. Open the server in the dashboard and enter the password in the **SSH passwords** panel (for jump hosts too, e.g. `user@203.0.113.10` when connecting to `my-server`). |
| `host key verification failed` | Stale host key in `~/.ssh/known_hosts`; verify and remove it with `ssh-keygen -R <host>`. |

If a jump host needs a different password from the target server, save the
password for both: the target entry (e.g. `ap`) and the jump endpoint shown in
the SSH passwords panel (e.g. `user@203.0.113.10`).
