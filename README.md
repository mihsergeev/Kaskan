# Kaskan

Self-hosted panel for finding vulnerabilities in your own sites and servers before
someone else does. [Русская версия](README.ru.md).

> **Status: 0.11.0, pre-release.** All planned features are in place and went through a
> security review; the 1.0 release follows the owner's acceptance testing.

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
  intrusive templates excluded, SSH configuration (ssh-audit). Quick, standard and deep profiles,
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
runs as a non-root user with all capabilities dropped; all but PostgreSQL also have a read-only
root filesystem and memory and process limits. Details: [SECURITY.md](SECURITY.md).

## Quick start

**Before installing, check the [system requirements](docs/guide.en.md#requirements):** 2 vCPU,
4 GB of RAM and a 30 GB SSD for up to 20 assets, 4 vCPU, 8 GB and 60-80 GB for up to 100,
Linux x86_64 with Docker and Compose v2.

```sh
cp .env.example .env
# set KASKAN_VERSION, KASKAN_ADMIN_PASSWORD, KASKAN_DB_PASSWORD,
# KASKAN_SCANNER_TOKEN and KASKAN_SECRET_KEY (openssl rand -hex 32),
# and the service role passwords (see "Database roles" below)
chmod 600 .env
docker compose up -d
```

The panel listens on `127.0.0.1:8080`. To publish it with TLS and an IP allowlist behind
[caddy-docker-proxy](https://github.com/lucaslorentz/caddy-docker-proxy):

```sh
docker compose -f compose.yml -f compose.caddy.yml up -d
```

`KASKAN_SECRET_KEY` encrypts the secrets the panel keeps in the database (its SSH key, cluster
tokens, notification channel credentials, 2FA secrets). Keep it apart from database backups: a
backup without the key does not reveal them, and without the key they cannot be restored.

### Database roles

The backend owns the schema and runs migrations as `kaskan`. The services that handle outside data
get their own PostgreSQL roles with only the tables they use: `kaskan_feeds` writes the vulnerability
database, `kaskan_matcher` reads server snapshots and packages and writes matches and findings,
`kaskan_notifier` reads events and channels and writes delivery state. A compromised service gets
neither accounts and sessions nor other services' data, channel secrets or the panel's SSH key.
Each role needs its own password in `.env` (16-128 characters, not equal to `KASKAN_DB_PASSWORD`):

```sh
for s in FEEDS MATCHER NOTIFIER; do
  grep -q "^KASKAN_DB_PASSWORD_$s=." .env || {
    sed -i "/^KASKAN_DB_PASSWORD_$s=/d" .env
    echo "KASKAN_DB_PASSWORD_$s=$(openssl rand -hex 32)" >> .env
  }
done
docker compose up -d
```

On every start the backend creates the roles if needed, sets their passwords and grants exactly the
rights listed in `backend/app/dbroles.py`, before the services start. Without these passwords the
services connect as `kaskan` with full access, as before 0.11, and Settings, System shows a warning.
The `kaskan` user needs the right to create roles; it has it in the bundled `db` container.

### Egress firewall

Close internal networks, cloud metadata and the host itself to the panel's containers with host
rules the panel cannot change (as root, see [SECURITY.md](SECURITY.md#network-containment)):

```sh
ops/egress-firewall.sh --install       # rules, systemd unit, re-applied after every Docker start
# internal networks you scan or notify, one per line: scanner 10.20.30.0/24
editor /etc/kaskan/egress-allow.conf && systemctl restart kaskan-egress-firewall
```

Then sign in, turn on 2FA and add an asset. Assets added by an administrator are ready for active checks.
Server access, clusters, notifications and API tokens are set up in the interface.

## Collector install

Servers are connected with a read-only collector (`kaskan-agent`). The connect dialog offers
two commands. The **verified** one downloads `kaskan-install.sh` and `SHA256SUMS` from the
GitHub release, checks the sum and runs the installer: its collector signing keys are built
in, so it takes only the signed builds from the panel and a compromised panel cannot run its
own code on the server. The **quick** one fetches the script from the panel and trusts it.
The signing key fingerprints, how to check `SHA256SUMS.sig`, and what to do if a panel is
compromised are in [SECURITY.md](SECURITY.md#collector-install-and-signing-keys).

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
(run it monthly); `ops/restore.sh FILE` restores the panel after a safety backup.

Prepare the off-site server with `ops/backup-target-setup.sh --key panel.pub --from <panel IP>`
(as root, there): the panel key can only add new files, an hourly job snapshots and rotates them on
that server, and `KASKAN_BACKUP_OFFSITE=kaskan-backup@<host>:` points the panel at it. A compromised
panel can neither read nor delete nor overwrite the copies. To restore, fetch a file from
`/srv/kaskan-backup/snapshots/` with your own access or the read-only `--restore-key` and run
`ops/restore.sh FILE`.

## Stack

PostgreSQL 19, Python 3.14 + FastAPI + SQLAlchemy, React 19 + TypeScript + Vite, nginx, Go for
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
