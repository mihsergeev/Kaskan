# Kaskan

Self-hosted panel for finding vulnerabilities in your own sites and servers before
someone else does. [Русская версия](README.ru.md).

> **Status: stable.** Released versions and their changes are listed in [CHANGELOG.md](CHANGELOG.md)
> and on the GitHub releases page.

**[User guide](docs/guide.en.md)**: what each section of the panel does and how to use it. The
same guide is built into the panel (gear menu, Help, and the "?" next to each page title).

![Overview](docs/img/overview.png)

## What it does

- **Assets.** Sites, hosts, networks and Kubernetes clusters with groups, owners and
  criticality. Add an asset and scan it: an administrator's assets are allowed for active
  scans right away, an operator's wait for an administrator; internal networks need an
  explicit "this is my internal network". Loopback, link-local and cloud metadata
  addresses are never touched.
- **External scan.** DNS, ports (all 65535 in the deep profile), the product and version of every
  open service matched against CVEs, TLS (testssl.sh), HTTP headers and exposures, Nuclei with
  intrusive templates excluded, SSH configuration (ssh-audit). Passive, standard and deep profiles,
  schedules, a deep-scan time window.
- **Inside the servers.** A signed read-only collector (`kaskan-agent`) reports packages,
  services, users, SSH, Docker and hardening facts over a forced-command SSH account, as an agent
  or as a one-time run. It never changes anything and accepts no commands.
- **Vulnerabilities.** A local database (CVE List, NVD, OSV, KEV, EPSS, public exploits) updated in
  the background. Server and image packages are matched by three engines (own OSV matching, Grype,
  Trivy) with P1-P4 priorities, due dates and "what to update" with target versions.
- **Docker and Kubernetes.** Daemon and container risks, image SBOMs, cluster checks through a
  generated read-only API role.
- **Hardening.** 110 CIS-style checks with a score, a grade A-E, history, an explanation and a fix
  for every failed check, and accepted deviations with a reason.
- **Monitoring.** New findings, opened ports, package vulnerabilities, hardening drops, a CVE
  radar, new subdomains and domain expiry, delivered to Telegram, email or webhooks, immediately
  or as a daily digest.
- **Reports and CI.** Offline HTML reports, CSV/JSON/SARIF exports, narrow API tokens and a CI gate
  that stops a build with P1/P2 vulnerabilities in its SBOM.

## Screenshots

<table>
<tr>
<td width="50%"><a href="docs/img/assets.png"><img src="docs/img/assets.png" alt="Assets"></a><br><sub>Assets: servers, sites, networks and clusters with groups</sub></td>
<td width="50%"><a href="docs/img/server.png"><img src="docs/img/server.png" alt="Server card"></a><br><sub>Server card: what to do first and what the internet sees</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/server-tasks.png"><img src="docs/img/server-tasks.png" alt="Tasks"></a><br><sub>Tasks: one action per fix, with priority and deadline</sub></td>
<td width="50%"><a href="docs/img/server-packages.png"><img src="docs/img/server-packages.png" alt="Packages"></a><br><sub>Package vulnerabilities with a ready update command</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/server-hardening.png"><img src="docs/img/server-hardening.png" alt="Hardening"></a><br><sub>Hardening checks: SSH, accounts, kernel, Docker</sub></td>
<td width="50%"><a href="docs/img/containers.png"><img src="docs/img/containers.png" alt="Containers"></a><br><sub>Containers and image SBOMs: privileged, docker.sock, host network</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/windows.png"><img src="docs/img/windows.png" alt="Windows server"></a><br><sub>Windows Server: Microsoft updates, RDP, firewall</sub></td>
<td width="50%"><a href="docs/img/site.png"><img src="docs/img/site.png" alt="Site"></a><br><sub>Site: headers, TLS, exposed files, the server it runs on</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/cluster.png"><img src="docs/img/cluster.png" alt="Kubernetes"></a><br><sub>Kubernetes cluster: pods, RBAC and nodes, read-only</sub></td>
<td width="50%"><a href="docs/img/findings.png"><img src="docs/img/findings.png" alt="Findings"></a><br><sub>Findings across all assets by severity</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/vulns.png"><img src="docs/img/vulns.png" alt="Vulnerabilities"></a><br><sub>Vulnerabilities: CVSS, CISA KEV, EPSS</sub></td>
<td width="50%"><a href="docs/img/scan.png"><img src="docs/img/scan.png" alt="Scan result"></a><br><sub>External scan result: ports, TLS, DNS, mail, certificate names</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/alerts.png"><img src="docs/img/alerts.png" alt="Events"></a><br><sub>Events and the CVE watch list</sub></td>
<td width="50%"><a href="docs/img/reports.png"><img src="docs/img/reports.png" alt="Reports"></a><br><sub>Reports for management, operations and auditors</sub></td>
</tr>
<tr>
<td width="50%"><a href="docs/img/settings-notify.png"><img src="docs/img/settings-notify.png" alt="Notifications"></a><br><sub>Notification channels: email, Telegram, webhook</sub></td>
<td width="50%"><a href="docs/img/overview-light.png"><img src="docs/img/overview-light.png" alt="Light theme"></a><br><sub>Light theme</sub></td>
</tr>
</table>

## How it is built

| Service | Role | Networks |
|---|---|---|
| `frontend` | nginx with the React interface, strict CSP, proxies `/api` | front, app |
| `backend` | FastAPI: API, sessions, scheduler, job queue | app, db, scanapi, api-out |
| `scanner` | runs jobs: own checks, Nuclei, testssl.sh, ssh-audit, collector over SSH, Kubernetes API | scanapi, scan-out |
| `feeds` | downloads vulnerability data, Nuclei templates, Grype and Trivy databases | db, feeds-out |
| `matcher` | matches packages and CI SBOMs, offline | db |
| `notifier` | delivers events, passive domain monitoring | db, notify-out |
| `db` | PostgreSQL 19 | db (internal) |

`db`, `scanapi` and `app` are internal. Each network is a bridge with a fixed name (`kaskan-scan`,
`kaskan-feeds`, `kaskan-notify`, `kaskan-api`, `kaskan-web` for `*-out` and `front`; `kaskan-db`,
`kaskan-sapi`, `kaskan-app` for the internal ones) that host rules from `ops/egress-firewall.sh`
close to internal networks and the host. The backend reaches out
only to verify asset ownership, and the scanner has no database access. Every long-running container
runs as a non-root user with all capabilities dropped, with a read-only root filesystem and
memory and process limits. Details: [SECURITY.md](SECURITY.md).

## Quick start

**Before installing, check the [system requirements](docs/guide.en.md#requirements):** 2 vCPU,
4 GB of RAM and a 30 GB SSD for up to 20 assets, 4 vCPU, 8 GB and 60-80 GB for up to 100,
Linux x86_64 with Docker Engine and Compose v2. The commands below run as root (Docker needs root
or the `docker` group, the `ops/` scripts and the host firewall need root); `/opt/kaskan` is the
install directory used throughout this README.

```sh
git clone https://github.com/mihsergeev/Kaskan.git /opt/kaskan
cd /opt/kaskan
git checkout vX.Y.Z      # the latest release tag; its .env.example already has KASKAN_VERSION=X.Y.Z
cp .env.example .env
chmod 600 .env
# every secret gets its own random value
for k in KASKAN_DB_PASSWORD KASKAN_DB_PASSWORD_APP KASKAN_DB_PASSWORD_FEEDS KASKAN_DB_PASSWORD_MATCHER \
         KASKAN_DB_PASSWORD_NOTIFIER KASKAN_SCANNER_TOKEN KASKAN_SECRET_KEY; do
  sed -i "s|^$k=\$|$k=$(openssl rand -hex 32)|" .env
done
editor .env              # KASKAN_ADMIN_PASSWORD: at least 10 characters, needed for the first start
```

Install the [egress firewall](#egress-firewall) before the first start (the scanner checks it when it
starts), then start the panel:

```sh
ops/egress-firewall.sh --install
docker compose up -d
```

The panel listens on `127.0.0.1:8080`. Sign in, turn on 2FA and add an asset. Assets added by an
administrator are ready for active checks. Server access, clusters, notifications and API tokens are
set up in the interface.

`KASKAN_SECRET_KEY` encrypts the secrets the panel keeps in the database (its SSH key, cluster
tokens, notification channel credentials, 2FA secrets). Keep it apart from database backups: a
backup without the key does not reveal them, and without the key they cannot be restored.

On a 4 GB machine lower the memory limits in `.env`. They are ceilings, not reservations, and
together they allow about 11.75 GB; a smaller limit restarts the one service that grows instead of
letting it push the host into swap. For example `KASKAN_MEM_SCANNER=1500m` with one concurrent scan
(Settings), `KASKAN_MEM_FEEDS=1g`, `KASKAN_MEM_DB=1g`, and add swap: the matcher needs up to 3 GB while
Grype and Trivy run.

```sh
fallocate -l 4G /swapfile
chmod 600 /swapfile
mkswap /swapfile
swapon /swapfile
echo '/swapfile none swap sw 0 0' >> /etc/fstab   # keep it after a reboot
```

### Publish with TLS behind Caddy

`compose.caddy.yml` publishes the panel through
[caddy-docker-proxy](https://github.com/lucaslorentz/caddy-docker-proxy) with a Let's Encrypt
certificate and an IP allowlist. Caddy runs once per host in its own container on the `caddy`
network. Ports 80 and 443 must be reachable from the internet: Let's Encrypt checks the domain over
HTTP on port 80 before it issues the certificate. If the host filters container traffic with ufw
(ufw-docker, for example), allow them for Caddy, otherwise no certificate is issued:
`ufw route allow proto tcp from any to any port 80,443`.

```sh
docker network create caddy
docker run -d --name caddy --restart unless-stopped --network caddy \
  -p 80:80 -p 443:443 -e CADDY_INGRESS_NETWORKS=caddy \
  -v /var/run/docker.sock:/var/run/docker.sock:ro -v caddy_data:/data \
  lucaslorentz/caddy-docker-proxy:2.13.1-alpine@sha256:3e6cf4a6382da0cd14108a69929d7f8cc59e9a59cae4c9795071fa392ffa8036
```

Then add to `.env` and start the panel with both files:

```sh
cat >> .env <<ENV
COMPOSE_FILE=compose.yml:compose.caddy.yml
KASKAN_DOMAIN=kaskan.example.com
# addresses allowed to open the panel; empty means nobody (collector paths stay open)
KASKAN_ALLOW_IPS=203.0.113.10 198.51.100.0/24
KASKAN_EDGE_TOKEN=$(openssl rand -hex 32)
ENV
sed -i 's|^KASKAN_PANEL_URL=.*|KASKAN_PANEL_URL=https://kaskan.example.com|' .env
docker compose up -d
```

Keep `COMPOSE_FILE` in `.env`: every later `docker compose` command then uses both files. Without
it a plain `docker compose up -d` puts the frontend back on `127.0.0.1:8080` and drops the Caddy
labels, so the site goes away. `KASKAN_EDGE_TOKEN` is required: the Caddy network is shared with
other containers, and the frontend accepts requests from it only with the token Caddy adds.

### Database roles

`kaskan` (`POSTGRES_USER`, password `KASKAN_DB_PASSWORD`) is the PostgreSQL superuser: it could leave
the database for the `db` container (`COPY ... TO PROGRAM`, reading server files) and manage the
cluster. The backend does not use it. It connects as `kaskan_app` (password `KASKAN_DB_PASSWORD_APP`),
which owns the database and its tables and runs the migrations, but has no superuser rights: no
`BYPASSRLS`, no access to server files or programs, and `CREATEROLE` only for the service roles below.
Before the backend starts, the one-off `db-setup` service connects as `kaskan`, creates `kaskan_app`,
makes it the owner of the database and every object in it and lets it manage the service roles
(`backend/app/dbsetup.py`); it runs on every `docker compose up` and changes nothing the second time.
Only `db-setup`, the `db` container and the backup scripts know the superuser password.

The services that handle outside data
get their own PostgreSQL roles with only the tables they use: `kaskan_feeds` writes the vulnerability
database, `kaskan_matcher` reads server snapshots and packages and writes matches and findings,
`kaskan_notifier` reads events and channels and writes delivery state. A compromised service gets
neither accounts and sessions nor other services' data, channel secrets or the panel's SSH key.
Each role, `kaskan_app` included, needs its own password in `.env` (16-128 characters, not equal to
`KASKAN_DB_PASSWORD` or to each other). The quick start sets them; a new installation does not start
without them. Set them before the first
start: without them the backend first creates the tables and then stops with an error naming the
missing variables, and every restart stops the same way until they are in `.env` (then run
`docker compose up -d`, nothing needs cleaning up). An older installation
keeps running without them (the backend, and before 0.11 the services too, connect as `kaskan` with
full access, and Settings, System shows a warning) until you add them:

```sh
for s in APP FEEDS MATCHER NOTIFIER; do
  grep -q "^KASKAN_DB_PASSWORD_$s=." .env || {
    sed -i "/^KASKAN_DB_PASSWORD_$s=/d" .env
    echo "KASKAN_DB_PASSWORD_$s=$(openssl rand -hex 32)" >> .env
  }
done
docker compose up -d
```

On every start the backend creates the service roles if needed, sets their passwords and grants exactly
the rights listed in `backend/app/dbroles.py`, before the services start.

If you empty `KASKAN_DB_PASSWORD_APP` again, `db-setup` disables the login of `kaskan_app` and the
backend connects as `kaskan` as before; the objects stay owned by `kaskan_app`, which does not matter to
the superuser. Backups (`ops/backup.sh`) dump the database as `kaskan`, and `ops/restore.sh` runs
`db-setup` again right after the restore, so the restored objects return to `kaskan_app`.

### Egress firewall

Close internal networks, cloud metadata and the host itself to the panel's containers with host
rules the panel cannot change (as root, see [SECURITY.md](SECURITY.md#network-containment)):

```sh
ops/egress-firewall.sh --install       # rules, systemd unit, re-applied after every Docker start
# internal networks you scan or notify, one per line: scanner 10.20.30.0/24
editor /etc/kaskan/egress-allow.conf && systemctl restart kaskan-egress-firewall
```

A network line opens that network but not the host itself, even when the host's address is in it.
To scan or reach the panel host, add its address with its own line, such as
`scanner-host 10.20.30.5/32`. If you install the firewall on a running panel, restart the scanner
afterwards (`docker compose restart scanner`): it checks the rules when it starts.

## Upgrade

Read the release notes in [CHANGELOG.md](CHANGELOG.md) first. A release can add a variable to
`.env.example`, such as `KASKAN_DB_PASSWORD_APP` (see [Database roles](#database-roles)): add it to your
`.env` before `docker compose up -d`. Then:

```sh
cd /opt/kaskan
ops/backup.sh                          # a fresh backup of the current version
git fetch --tags && git checkout vX.Y.Z
ops/egress-firewall.sh --install       # refresh the installed copy of the egress firewall
sed -i 's/^KASKAN_VERSION=.*/KASKAN_VERSION=X.Y.Z/' .env
docker compose pull                    # backend, frontend, scanner and db images of the release
docker compose up -d                   # db-setup prepares the backend role, the backend runs migrations
docker compose ps                      # all services running, backend healthy
# collector builds of the release: replace the contents of collector-dist, no restart needed
curl -fsSLO https://github.com/mihsergeev/Kaskan/releases/download/vX.Y.Z/kaskan-collector-dist-X.Y.Z.tar.gz
find collector-dist -mindepth 1 -delete
tar -xzf kaskan-collector-dist-X.Y.Z.tar.gz -C collector-dist
```

Without the new collector builds the panel keeps serving the old ones: new servers get the old
collector, and connected collectors do not start updating themselves. Replace the contents of the
directory rather than the directory itself: the backend has it mounted, and a renamed or recreated
directory stays invisible to the running container.

The systemd unit, the Docker hook and the timer run the copy in `/usr/local/sbin`, not the script in
the install directory, so without `--install` the rules of the old version stay in force
(`ops/egress-firewall.sh --check` exits with code 4 while the copy is outdated).

To roll back, go back to the previous version together with the backup made before the upgrade: a
newer database schema does not work with older code.

```sh
git checkout vA.B.C
sed -i 's/^KASKAN_VERSION=.*/KASKAN_VERSION=A.B.C/' .env
ops/restore.sh --no-start backups/kaskan-YYYYMMDD-HHMMSS.dump.sealed
docker compose pull && docker compose up -d
```

`--no-start` leaves the services stopped after the restore, so the new version does not migrate the
restored database again; `docker compose up -d` then starts the previous version.

## Collector install

Servers are connected with a read-only collector (`kaskan-agent`). The connect dialog offers
two commands. The **verified** one downloads `kaskan-install.sh` and `SHA256SUMS` from the
GitHub release, checks the sum and runs the installer: its collector signing keys are built
in, so it takes only the signed builds from the panel and a compromised panel cannot run its
own code on the server. The **quick** one fetches the script from the panel and trusts it.
The signing key fingerprints, how to check `SHA256SUMS.sig`, and what to do if a panel is
compromised are in [SECURITY.md](SECURITY.md#collector-install-and-signing-keys).

The panel serves the collector builds from `KASKAN_COLLECTOR_DIST` (`./collector-dist` by default).
Each GitHub release has them as `kaskan-collector-dist-X.Y.Z.tar.gz`, with the manifests signed by
the release key, so they work with the verified install:

```sh
cd /opt/kaskan
curl -fsSLO https://github.com/mihsergeev/Kaskan/releases/download/vX.Y.Z/kaskan-collector-dist-X.Y.Z.tar.gz
mkdir -p collector-dist
tar -xzf kaskan-collector-dist-X.Y.Z.tar.gz -C collector-dist
```

The backend picks up the builds without a restart. Without them the connect dialog says the collector
is unavailable (`no_dist`). Take the archive of the same release as `KASKAN_VERSION`; on upgrade,
replace the builds as shown in [Upgrade](#upgrade).

The builds are checked with the release key in `KASKAN_COLLECTOR_PUBKEY`. `.env.example` has it since
1.1.0, but an installation upgraded from 1.0.x keeps the empty value from its old `.env`, and the
dialog says `no_pubkey`. Copy the key from `.env.example` and recreate the backend, which a change in
`.env` needs:

```sh
sed -i "s|^KASKAN_COLLECTOR_PUBKEY=$|$(grep '^KASKAN_COLLECTOR_PUBKEY=' .env.example)|" .env
docker compose up -d backend
```

`bad_signature` in the dialog means the manifests are not signed by the key in
`KASKAN_COLLECTOR_PUBKEY`: usually a key of another installation or a test stand was left in `.env`.
Put the release key from `.env.example` there (`grep '^KASKAN_COLLECTOR_PUBKEY=' .env.example`) and run
`docker compose up -d backend`.

## Backups

`ops/backup.sh` (run as root from the install directory) dumps the database with
`pg_dump -Fc`, encrypts it on the fly with AES-256-GCM (no plain dump on disk),
checks the dump, keeps the last `KASKAN_BACKUP_KEEP` files in `KASKAN_BACKUP_DIR`
and can push an append-only copy to another server (`KASKAN_BACKUP_OFFSITE`).
On the first run it creates the key `secret/backup.key`: keep a copy in a password
manager, a backup cannot be opened without it. Schedule it daily:

```
17 3 * * * root cd /opt/kaskan && ops/backup.sh >> /var/log/kaskan-backup.log 2>&1
```

The panel shows the backup status in Settings → Backups and raises an alert when
there has been no successful backup for 48 hours. `ops/restore-test.sh` restores
the latest backup into a throwaway database and compares it with the live one
(run it monthly). `ops/restore.sh FILE` restores the panel: it makes a safety backup
of the current database (outside the rotation, so the file being restored is never
removed), stops the services, recreates the `public` schema and loads the dump in one
transaction (on any error the database stays as it was), then starts the services; the
backend migrates the restored schema up to its own version. It shares the lock with
`ops/backup.sh`: while a backup runs (for example, the scheduled one) it stops with code 75,
and a scheduled backup does not start in the middle of a restore. A backup made by an older
version restores cleanly into a newer one. To return to the older version itself, see
[Upgrade](#upgrade).

Prepare the off-site server with `ops/backup-target-setup.sh --key panel.pub --from <panel IP>`
(as root, there): the panel key can only add new files, an hourly job snapshots and rotates them on
that server, and `KASKAN_BACKUP_OFFSITE=kaskan-backup@<host>:` points the panel at it. A compromised
panel can neither read nor delete nor overwrite the copies. To restore, fetch a file from
`/srv/kaskan-backup/snapshots/` with your own access or the read-only `--restore-key` and run
`ops/restore.sh FILE`.

## Stack

PostgreSQL 19, Python 3.15 + FastAPI + SQLAlchemy, React 19 + TypeScript + Vite, nginx, Go for
the collector. Base images are pinned by digest, Python dependencies are installed from a
hash-locked file, scanner tools are pinned by version and SHA-256.

## Development

Backend tests run against a real PostgreSQL:

```sh
docker build --target test -t kaskan-backend:test backend
docker run --rm --network host \
  -e KASKAN_TEST_DB_URL=postgresql+asyncpg://kaskan:pass@127.0.0.1:5432/kaskan_test \
  kaskan-backend:test
```

Scanner: `docker build --target test -t kaskan-scanner:test scanner && docker run --rm --network none kaskan-scanner:test`.
Frontend: `npm ci && npm run lint && npm run check-i18n && npm run build` in `frontend/`.
Collector: `go test ./...` in `collector/`.

`python docs/make-shots.py` rebuilds the screenshots from a live panel on demo data: every name,
domain and address in them is invented (RFC 2606, RFC 5737, RFC 3849).

## License

[BSD-3-Clause](LICENSE). Security reports: see [SECURITY.md](SECURITY.md). Bundled third-party data and icons (DB-IP country data, flag-icons, Simple Icons): see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
