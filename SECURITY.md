# Security Policy

Kaskan collects what is wrong with your infrastructure in one place. A panel in the
wrong hands is a ready-made list of targets, so it is built to be harder to break
than the systems it watches.

## Reporting a vulnerability

Please report security issues privately via GitHub Security Advisories ("Report a
vulnerability" on the repository's Security tab) rather than opening a public issue.

## Design rules

- **The panel never changes the systems it checks.** There is no remote command
  execution anywhere in Kaskan. Server access is a forced-command SSH key that can
  only start a signed read-only collector through one exact sudo rule, or an agent
  that only sends data and accepts no commands. The agent updates only itself, and
  only to a newer build signed with the offline release key built into it.
  Kubernetes access is a generated
  read-only role without Secrets and ConfigMaps, used either by a helper pod inside
  the cluster that sends snapshots out, or by the panel with a stored token.
- **Scan data is untrusted input.** Banners, package names, HTTP responses and
  collector reports come from the scanned systems and may carry HTML or script. The
  interface ships a strict Content-Security-Policy without inline scripts or styles
  and renders no raw HTML. HTML reports escape every value, contain no scripts and
  carry their own CSP; CSV exports quote every field and neutralize formulas, also
  after a `;` for spreadsheets that split by semicolon. Reports are parsed with size,
  count and length limits.
- **Sessions live server-side.** The browser holds a random token in an httpOnly
  `SameSite=Strict` cookie scoped to `/api`; the database stores only its SHA-256.
  Every state-changing request must carry the `X-Kaskan-Request` header. Sign-out,
  password changes, role changes and disabling a user end sessions immediately.
- **Sensitive actions need re-authentication.** Users, scope rules, server and
  cluster credentials, notification channels and API tokens require the password
  again (plus a fresh TOTP code when 2FA is enabled); the confirmation lasts 10
  minutes. TOTP codes are single-use.
- **Every API route has an explicit access level.** A test walks all routes, compares
  the role each one requires with a reviewed table and calls each of them
  anonymously, as a viewer and with a read-only token.
- **API tokens are narrow.** `read` tokens see reports, exports, assets, findings and
  jobs, never connection secrets, users, the audit log or settings; `ci` tokens only
  submit SBOMs. A token never exceeds its owner's role and is revoked when the owner's
  password, 2FA or role changes.
- **Secrets at rest are encrypted.** The panel's SSH key, cluster tokens, notification
  channel tokens, passwords and webhook URLs, and TOTP secrets are encrypted with
  AES-256-GCM under `KASKAN_SECRET_KEY`, bound to their field. Passwords are argon2id
  hashes; session, API, enrollment and agent tokens are stored as SHA-256. The API
  never returns a stored secret, only fingerprints and "is set" flags.
- **Scan permission is enforced twice.** Active checks need the asset to be allowed
  by an administrator (assets an administrator adds are allowed at once), verified
  ownership (DNS TXT record or a well-known file) or a manual rule; private addresses
  need the asset's internal network permission or a CIDR rule; loopback, link-local
  and cloud metadata addresses are never scanned. The permission belongs to the asset
  and goes away with it. The backend re-checks it against fresh DNS when it hands a job out
  and lists the exact addresses allowed; the scanner refuses any connection outside
  that list and into its own container networks on its own. Changing an asset's
  target drops the cluster token and server connections set up for the old one.
- **Outbound requests go only where they were checked.** Webhooks, SMTP and the HTTP
  ownership check resolve the name once, refuse loopback, link-local, metadata and
  the container's own networks, and connect to the checked address (the name goes in
  Host and SNI), so DNS rebinding cannot redirect them. RDAP redirects are followed
  only over HTTPS to public addresses.
- **The scanner is isolated.** It runs in its own container without database
  credentials or access to the database network, and reaches the backend only over
  an internal network with a token. The internal API is not routed through the
  public nginx, and the backend accepts it only from the scanner's address
  (`KASKAN_SCANNER_IPS`, the `scanner` service by default): the frontend, feeds,
  matcher and notifier are refused even with the token. The backend reaches out only to verify asset ownership (DNS and
  `/.well-known/kaskan-verify.txt` on public addresses).
- **Scanning is non-destructive by design.** Own checks only read (Redis PING,
  Memcached stats, GET requests). Nuclei runs with intrusive, DoS, fuzzing,
  brute-force and default-login templates excluded, without code, headless and file
  templates, without following redirects and without out-of-band (OAST) callbacks.
  Sites are port-scanned on web ports only. Secrets found in responses are masked
  before they reach the database.
- **Tools and templates are pinned.** Nuclei, testssl.sh, Grype and Trivy are
  downloaded by exact version and verified by SHA-256 at image build; ssh-audit comes
  from a hash-locked requirement. Nuclei templates default to the version pinned in
  the release with its SHA-256 in the code (`KASKAN_NUCLEI_TEMPLATES=latest` follows
  upstream releases and trusts GitHub). Updating a tool means updating its checksum
  in review.
- **Vulnerability feeds run separately.** The `feeds` container reaches the
  database and the public sources, nothing else; it serves no API. Downloads have
  size limits, archives are extracted with Python's `data` filter (no absolute
  paths, `..` or links outside), and upstream files that look truncated are rejected
  instead of wiping data.
- **Least privilege in containers.** Every long-running service runs as a non-root user with
  all capabilities dropped, `no-new-privileges`, a read-only root filesystem and
  memory and process limits (`ops/check-consistency.py` checks `compose.yml` for
  this). PostgreSQL starts directly as `postgres` (uid 70, no `gosu` in the image)
  on an internal network and writes only to its data volume and the socket tmpfs;
  the one-shot `db-init` step only hands the data directory to that user with
  `CAP_CHOWN`, a read-only root and no network.
- **The backend is not a database superuser.** It connects as `kaskan_app`
  (`KASKAN_DB_PASSWORD_APP`): the owner of the database and its tables, without
  superuser rights or `BYPASSRLS`, so code running in the backend cannot use
  `COPY ... TO PROGRAM`, read server files or manage the cluster. Its `CREATEROLE`
  reaches only the service roles it holds `ADMIN OPTION` on (PostgreSQL 16+ rules).
  The superuser `kaskan` and its password are known only to the `db` container, the
  one-shot `db-setup` step that hands the objects to `kaskan_app` before the backend
  starts (`backend/app/dbsetup.py`), and the backup scripts on the host. The
  database image SBOM for the self-check comes through one `SECURITY DEFINER`
  function that reads only that file.
- **Client addresses come from your proxies only.** uvicorn does not trust
  `X-Forwarded-For`; the panel takes the client address from the header by the number
  of its own proxies (`KASKAN_TRUSTED_PROXY_HOPS`), so a client cannot pick a new
  address for every sign-in attempt. The header is accepted only on connections from the
  frontend's nginx (`KASKAN_TRUSTED_PROXIES`, the `frontend` service by default): the
  scanner, feeds, matcher and notifier reach the backend directly on their internal
  networks, and a forged header from them changes neither the audit log nor the sign-in
  and collector address checks. Sign-in limits count IPv6 clients per /64.

## Known limitations

- `kaskan_app` owns every table, so code running in the backend can read and change all
  panel data, though not leave the database. `feeds`, `matcher` and `notifier` use their own
  roles with minimal grants (`backend/app/dbroles.py`). A new installation does not start
  without the passwords of these roles and of `kaskan_app`; an older installation without
  them still runs the backend (and, before 0.11, these services) as the superuser `kaskan`
  and shows a warning under Settings, System until the passwords are set.
- The quick collector install (`curl` of the script from the panel) trusts the
  panel: a compromised panel can serve its own script. Use the verified install
  below for servers where that matters.
- Kubernetes RBAC cannot hide fields of a pod: anyone allowed to read pods, the
  panel's read-only token and the cluster helper included, sees `env[].value`. The
  helper and the scanner keep only the names of such variables, and the panel stores
  no env values and reports them as `k8s.plain_secret_env` by name only.
- The cluster helper manifest comes from the panel, like the quick installer: a
  panel that is already compromised when you generate it can put its own key or
  image into it. Check the key fingerprints in its header against this file before
  `kubectl apply`. A panel compromised later cannot change what already runs.
- The helper pod has no disk of its own, so its anti-rollback floor is the build
  the panel served when the manifest was generated (plus `min_version` of the
  signed manifest), not the highest build it has ever run. Within the 180-day
  freshness window a compromised panel can make a restarted pod take an older
  signed build that is still newer than that floor. Regenerate the manifest after
  updates to raise the floor.
- The Windows agent does not update itself: until the installer is run again, a
  server keeps the build it has, without later fixes. The agent sends the version
  and SHA-256 of its binary with every poll. The quick Windows install trusts the panel in the same way as the
  quick Linux install.

## Collector install and signing keys

Collector builds are signed offline with an ed25519 key that never reaches the
panel; the panel holds only the public key and the signatures. The installer
checks the signed manifest and the SHA-256 of the binary before running it.

- **Verified install.** `kaskan-install.sh` is attached to every GitHub release
  together with `SHA256SUMS` and `SHA256SUMS.sig`. The release installer has the
  keys below built in and takes only the manifest and the binaries from the panel;
  it ignores any key the panel offers. It refuses builds older than the release
  minimum and older than the collector already installed (unless
  `--allow-downgrade`). The panel shows the command in the connect dialog:

  ```sh
  curl -fsSL --proto =https -O https://github.com/mihsergeev/Kaskan/releases/download/vX.Y.Z/kaskan-install.sh \
       -O https://github.com/mihsergeev/Kaskan/releases/download/vX.Y.Z/SHA256SUMS
  grep ' kaskan-install.sh$' SHA256SUMS > kaskan-install.sh.sha256 && sha256sum -c kaskan-install.sh.sha256
  stty -echo; printf 'Kaskan token: '; read -r t; stty echo; echo    # paste the token, it is not shown
  printf '%s\n' "$t" | sudo sh kaskan-install.sh agent --panel https://PANEL; unset t
  ```

  The token is read without echo, so it stays out of the screen and the shell history. The dialog also
  has the command with the token inside on one line, for scripts: it starts with a space, so bash with
  `HISTCONTROL=ignorespace` or `ignoreboth` (the default on Debian and Ubuntu) does not save it either.

  Check that the links point to this repository and that the sum matches the
  release notes. To check `SHA256SUMS` itself against a key below:

  ```sh
  printf '%s\n' '-----BEGIN PUBLIC KEY-----' "MCowBQYDK2VwAyEA$KEY" '-----END PUBLIC KEY-----' > kaskan.pem
  base64 -d SHA256SUMS.sig > SHA256SUMS.sig.bin
  openssl pkeyutl -verify -pubin -inkey kaskan.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig.bin
  ```

  `sh kaskan-install.sh verify --panel https://PANEL` checks what a panel serves
  without installing anything and without a token.
- **Quick install.** The script served by the panel adds the panel's own key when
  it is not a release key (own builds, test stands) and says so in its output.
- **Windows Server.** `install.ps1` (panel: `/api/collector/install.ps1`; release:
  `kaskan-install.ps1`, UTF-8 with BOM, listed in `SHA256SUMS`) follows the same
  rules: the keys are built in, the panel's key only in the panel's copy, and it
  checks the ed25519 signature of `manifest-windows.txt` itself (RFC 8032 in
  PowerShell, as .NET has no Ed25519), the release minimum, the installed version
  (`-AllowDowngrade`), the size from the signed manifest while unpacking and the
  SHA-256 before running the binary. It follows no redirects, so the install token
  goes only to the address given in `-Panel`, and keeps the build in a temporary
  directory that only the current user, SYSTEM and Administrators can open.
  `-Verify -Panel https://PANEL` checks what a panel serves without installing
  anything. Verified install from a release:

  ```powershell
  Invoke-WebRequest -UseBasicParsing https://github.com/mihsergeev/Kaskan/releases/download/vX.Y.Z/kaskan-install.ps1 -OutFile kaskan-install.ps1
  (Get-FileHash kaskan-install.ps1 -Algorithm SHA256).Hash   # compare with SHA256SUMS and the release notes
  powershell -NoProfile -ExecutionPolicy Bypass -File .\kaskan-install.ps1 -Panel https://PANEL   # asks for the token
  ```

  The Windows agent runs as the virtual account `NT SERVICE\kaskan-agent` (not an
  administrator, no privileges besides `SeChangeNotifyPrivilege`), writes only to
  `C:\ProgramData\Kaskan\state` and refuses a config that is a link or that
  accounts other than SYSTEM, Administrators, the service and the current user can
  access. It has no self-update: a new build is installed by running the installer
  again.
- **Windows Server 2008 R2 SP1, 2012 and 2012 R2.** The legacy build (Go 1.20.14, which
  gets no security fixes: HTTP/1.1 and TLS 1.2 only, no redirects, reviewed standard
  library vulnerabilities in `collector/vuln-accepted-legacy.txt`) checks the panel
  certificate with the Mozilla roots built into the exe (`collector/legacy_roots.pem`, from
  `golang.org/x/crypto/x509roots/fallback` pinned in `go.sum`) and only then with the Windows
  root store (a private CA), with the host name and validity checked as usual; it installs itself:
  `kaskan-agent.exe install --panel https://PANEL` checks the signature of
  `manifest-windows-legacy.txt` with the release keys built into the exe (never the
  panel's own key) and its own SHA-256 and size against it before it changes anything,
  asks for the token without echo and then sets up the same directories, access lists
  and service account as `install.ps1`. That self-check only catches a wrong build: a
  replaced exe would skip it, so the exe is downloaded from the panel over HTTPS and
  compared with the SHA-256 the panel shows. It runs as administrator and limits the DLL
  search to System32 before anything else (`SetDefaultDllDirectories`, KB2533623 on
  Server 2008 R2); without it, it runs only from a folder that only administrators can
  write to. `uninstall` deletes only the files the installer made, through handles that do
  not follow links, never enters a data directory with a foreign owner, and renames the
  running exe to a unique `*.old` that Windows deletes at reboot.

Release signing keys (`backend/app/collector/signing-keys.txt`, base64 of the raw
key and its SHA-256 fingerprint):

- `KTggin/SaB0vo8xAjn67TNPZWQ42Ov+KBFJC11OmWd8=`
  (`SHA256:ftIqcYpc/HAER1wLcRbT6j16oP46fIyudF+kgJihOs8`), in use since 1.0.0.

## Release signing and agent self-update

**Who signs.** The owner, on their own machine, with the ed25519 release key kept
in an offline key store. `deploy/sign-collector.py` takes the built binaries and
the private key from stdin (or a `0600` file, never from arguments or the
environment), writes the signed manifest, `manifest.sig`, the gzip builds and
`signing.pub`, and checks the result the way the panel will. The key is never on
the panel, in CI or in the repository; the panel only serves the files.

**What is signed.** `manifest.txt`: the version, the release date (UTC), the
minimum version (`min_version`, default: the release itself) and the SHA-256 and
size of each uncompressed binary (linux/amd64, linux/arm64). The installer and the
agent check the binary against it; the gzip wrapper is not trusted.

**What the agent trusts.** The release keys of `collector/signing-keys.txt` are
compiled into `kaskan-agent` (`go:embed`, the same keys as
`backend/app/collector/signing-keys.txt`; `ops/check-consistency.py` and the signing
script refuse a difference). A key the panel serves (`signing.pub`, headers, the
quick installer's `PANEL_KEYS`) is never read. Builds signed with another key, for
example a test stand key, install only through the panel's own installer and never
as a self-update.

**How the agent updates.** Not on a panel command: the agent reads from the poll
answer only `collect`, `poll_seconds`, `known_images` and `max_images` (see below). A systemd
timer (`kaskan-agent-update.timer`, every 6 hours with a random delay) runs `kaskan-agent update --auto` in a separate
unit without capabilities that may write only the agent directory and
`/var/lib/kaskan`; the collecting service keeps a read-only file system. The check:

1. downloads `manifest.txt` from the panel address in `/etc/kaskan/agent.conf`
   (public path, no token, no redirects, 4 KB at most). Not newer than the
   installed version: nothing to do, unless it is a rebuild of the same version
   (fixes between releases) with a different SHA-256 for this architecture and a
   later release date than the installed build;
2. verifies the signature with a built-in key;
3. refuses a version that is not newer than the installed one (a rebuild of the
   same version must be released later than the installed build, whose release
   date is kept in `/var/lib/kaskan/update.json`), or older
   than the highest `min_version` it has seen in a signed manifest (kept in
   `/var/lib/kaskan/update.json`), so a panel cannot step an agent to an old
   signed build;
4. refuses a manifest released more than 180 days ago or in the future;
5. downloads the build for its architecture and checks size and SHA-256 against
   the signed manifest;
6. runs the new binary (`version`) and expects the signed version;
7. keeps the current binary as `kaskan-agent.prev`, writes the new one next to it,
   `fsync`s and renames it over the old one (atomic), restarts `kaskan-agent` and
   watches it for 90 seconds. If it does not stay up without restarts, the previous
   binary goes back, the service restarts on it, and the timer does not try that
   version again (`kaskan-agent update` by hand does).

The result (`ok`, `rolled_back`, `failed`) and whether self-update is on are sent
with the next poll; the panel shows them with the agent version and "update
available". The panel uses them for display only.

**What the agent says about itself.** Each poll carries the version, the host
name, whether the update timer exists and is on, the result and time of the last
update attempt and of the last timer check, and the build: the SHA-256 of the
running binary (hashed once at start), its architecture and, when
`/var/lib/kaskan/update.json` records that very build, its signed release date.
Nothing else: no paths, no configuration, no tokens. The panel validates every
field (64 lowercase hex, `amd64`/`arm64`, RFC 3339 dates not later than now) and
drops anything else instead of failing the poll. It compares the build with the
manifest it serves only to show "latest build", "a new build is available" or
"self-update is not installed". "Update now" in the panel is a command for the
server (`sudo systemctl start kaskan-agent-update.service`): the poll answer gained
nothing, and the agent still updates only from its own timer with the built-in key.
When an agent is reinstalled on the same server with a new token, the panel revokes
the previous agent connection of that asset with the same host name.

**Turning it off.** On the server: `sudo /usr/local/libexec/kaskan/kaskan-agent
auto-update off` (or `"auto_update": false` in `/etc/kaskan/agent.conf`, or
`--no-auto-update` at install; a reinstall keeps it off). The panel shows "self-update
is turned off by the server owner". Update by hand with
`sudo /usr/local/libexec/kaskan/kaskan-agent update`: the same checks, without
the timer's skip of a version that rolled back. Servers connected over SSH have no
timer; `kaskan-agent update --panel https://PANEL` updates the binary the same way.

**Why this is safe with a compromised panel.** Earlier the absence of self-update
was the guarantee that a compromised panel could not reach code on connected
servers. That guarantee now rests on the signature instead: the private key is
offline, the public keys are inside the binary already installed, and nothing the
panel sends can add a key or skip a check. A compromised panel can withhold
updates, serve an older manifest (ignored) or a broken build (refused or rolled
back), which delays an update; it cannot run its own code. The update unit itself
has no capabilities and writes only two directories. The key is the single point
of trust: if it leaks, rotate it (add the new key, release, sign with it, then
remove the old one) and treat agents as untrusted until they run a build with only
the new key.

**Known images.** With "collect" the poll answer lists up to 40 image IDs that
already have a fresh SBOM of this server in the panel (`known_images`). For them the
agent skips the Syft pass and reports the image with `"sbom_cached": true`; the panel
keeps the previous SBOM. The list can only make the agent do less: it is not a path,
a command or a setting, and the agent takes from it only strings of the form
`sha256:` plus 64 lowercase hex characters, at most 100 of them, and only compares
them with the image IDs of running containers it found itself (Docker, or the
containerd task directories of Kubernetes). Anything else in
the field is ignored and the collection runs as without it. The worst a compromised
panel can do with it is keep an image from being rescanned, but such a panel already
decides what it shows from the reports it receives. An old agent ignores the field.
An agent that sends `max_images` in its poll gets up to that many IDs (at most 100)
and `max_images` back: how many images the report may list. The agent clamps it to
15-100, and it never raises the number of Syft passes per collection (15).

## Firewall rules the agent reads

To tell which listening ports the internet can reach, the agent reads the firewall
rules in force: `nft -j list ruleset`; `iptables-nft-save` and `ip6tables-nft-save`
when nftables holds tables created by iptables-nft or `nft` is not installed; and
`iptables-legacy-save`/`ip6tables-legacy-save` only if legacy tables are already
loaded (`/proc/net/ip_tables_names`), so the call loads no kernel modules. These are
the same read-only tools, absolute paths, minimal environment, timeouts and output
limits as its other commands; nothing that lists or changes state beyond that is
run. In the agent unit `CAP_NET_ADMIN` is what lets these tools read the rules over
netlink. Legacy `iptables-save` also needs `CAP_NET_RAW`, which the unit does not
grant: on a server with loaded legacy tables the result for that address family is
"unclear" in agent mode (the SSH mode runs as root and reads them). Interfaces,
their addresses and default routes come from netlink and `/proc/net/route`.

The rules are evaluated inside the agent and only the result goes into the report:
for every listening port its access (open, allowlist, filtered, Docker bypass,
unclear), the allowlist addresses and subnets (at most 32 plus a count), mesh
interfaces it is also open on, and a short reason for "unclear". Allowlists may hold
internal addresses of the server's networks; they are server data the report needs.
Rule comments, chain contents and set names other than in that reason are not sent:
comments often carry pod names, tickets or notes. The panel limits every field and
list again when it parses the report.

## Cluster helper

When the panel may not reach into a cluster, a helper inside the cluster sends the
snapshot out (`kaskan-agent cluster`, one pod in the `kaskan` namespace).

**What it reads and sends.** Only GET requests to the API of its own cluster under
the `kaskan-agent-readonly` cluster role: the same rules as the panel's read-only
account (`get` and `list` on pods, nodes, namespaces, workloads, network policies,
RBAC and application routes - Ingress and Gateway API HTTPRoute; no Secrets, no
ConfigMaps, no `watch`). Of a route it keeps only the namespace, the name and the
host names (no paths, backends, annotations or TLS secret names); the panel offers
these names to an admin as candidate site assets and never scans them by itself.
It reduces every object to the fields the checks need, exactly like the scanner (both are tested on one data set,
`collector/testdata/k8s-parity.json`): no annotations, no labels other than node
roles and Pod Security Admission, no addresses, no env values. From `env[].value` it
keeps only the names of variables that look like a secret. The UID of
`kube-system` goes to the panel at enrollment to recognise the cluster. Snapshots
are limited to 20,000 objects per list, 64 MB per API answer, 128 MB raw and 64 MB
compressed.

**What it accepts from the panel.** At enrollment the agent token and the poll
interval; on a poll `collect` and `poll_seconds`. Nothing else is read: no
addresses, commands, keys or settings. It never writes to the cluster.

**Pod hardening.** Non-root user 65532, read-only root file system, no privilege
escalation, all capabilities dropped, seccomp `RuntimeDefault`, CPU and memory
limits, no host namespaces or host paths. The service account token is mounted
only into the agent container (a projected token, rotated by the kubelet); the
service account itself has `automountServiceAccountToken: false`.

**Where the binary comes from.** The pod starts from a small public image pinned by
digest (`alpine/openssl`: Alpine and OpenSSL 3, nothing else). Its init container
downloads `manifest.txt`, `manifest.sig` and the build for its architecture from the
panel, verifies the signature with the release keys written into the manifest's
boot script (a key served by the panel is never read), refuses builds older than
the one the panel served when the manifest was generated (a rebuild of the same
version must be released no earlier), older than `min_version`, released more than
180 days ago or in the future, and checks the size, the SHA-256 and the version the
binary reports. The agent container mounts the binary read-only. A restart of the
pod takes the latest signed build.

**Enrollment.** The Secret holds a single-use install token. Its first use within
`KASKAN_COLLECTOR_ENROLL_MINUTES` binds the connection to the `kube-system` UID and,
with `KASKAN_COLLECTOR_IPS=auto`, to the egress address the pod came from. After
that the same token enrolls only the same cluster (a restarted pod) from allowed
addresses, and each enrollment issues a new agent token and revokes the previous
one. The token alone, for example from a leaked YAML file, does not connect
another cluster.

**Why a compromised panel does not get into the cluster.** The panel holds no
cluster credentials in this mode and opens no connections to the cluster. The
helper takes no commands from it, accepts only builds signed with the offline
release key, and its role can only read. A compromised panel can stop accepting
snapshots, serve no build (the pod does not start) or delay updates; it cannot run
its own code in the cluster or read Secrets there.

## If the panel is compromised

An attacker who owns the panel containers, its database and `.env`:

- **cannot** run commands on connected servers. The agent takes only "collect", the
  poll interval and the list of images whose SBOM it need not rebuild from the panel, and it updates itself only to newer builds
  signed with the offline release key built into it; the panel SSH key is
  restricted to one forced read-only collection command through one exact sudo
  rule, without shell or forwarding;
- **cannot** forge collector builds or push them to agents: the signing key is
  offline and agents never take a key from the panel. It can delay updates. A release
  installer will not accept a build signed with another key or older than its
  minimum;
- **can** read everything the panel knows: findings, reports, SBOMs, the list of
  vulnerable services; start collection and read reports on every SSH server
  (one shared panel key); use the scanner's network access; read Kubernetes pods
  with the stored read-only token (clusters connected through the helper store no
  token in the panel);
- **can** serve its own install script to anyone who installs with the quick
  method, which means root on that new server.

What to do:

1. Rebuild the panel host from clean images and keep the old one offline for
   investigation.
2. Revoke agent tokens: disconnect every connection in the panel and reinstall
   the agents with new tokens. For cluster helpers, apply a new manifest (it
   replaces the Secret) after the panel is rebuilt. Delete probe nodes and add
   them again with new install commands.
3. Rotate the panel SSH key: `DELETE FROM app_settings WHERE key IN
   ('collector_ssh_key', 'collector_ssh_pub')` makes the panel generate a new key;
   on each server `sudo sh /usr/local/libexec/kaskan/kaskan-install.sh uninstall ssh`
   removes the old one, then connect it again.
4. Check the signing key: `KASKAN_COLLECTOR_PUBKEY` must be a release key above;
   rebuild and re-sign the collector builds from a clean machine.
5. Rotate the Kubernetes reader token and the offsite backup key, set new
   `KASKAN_SECRET_KEY`, scanner and database passwords.
6. Reinstall collectors only with the verified installer, and compare the
   fingerprint it prints with this file.

## Operating notes

- Put the panel behind TLS and an IP allowlist. `compose.caddy.yml` closes the
  panel to everyone when `KASKAN_ALLOW_IPS` is empty, and requires `KASKAN_EDGE_TOKEN`:
  the Caddy network is usually shared with other containers, and the frontend accepts
  requests and `X-Forwarded-*` there only with the token Caddy adds. The frontend does not
  start if the backend name with its network (`backend.<project>_app`) does not resolve,
  instead of falling back to the short name another container may hold.
- With `compose.caddy.yml` the collector paths (install script, signed builds,
  check-in, enrollment, reports, agent poll) are passed through for every address,
  and the backend runs with `KASKAN_COLLECTOR_IPS=auto`: check-in, enrollment,
  reports and polls are accepted only from the addresses stored on the server's
  connection (its own IP by default; for a cluster helper the address of its first
  enrollment) and `KASKAN_AGENT_ALLOW_IPS`. A refused address
  is recorded on the connection, and only an administrator can allow it. The
  install script and the signed builds hold no secrets and are served to anyone.
- Probe node paths (`/api/probe/enroll`, `/api/probe/poll`, `/api/probe/report`)
  are passed through for every address as well: a node's address is not known in
  advance. Enrollment needs a single-use `kpe_` token, polls and reports a `kpn_`
  node token (stored as a hash); failed tokens hit the per-address limit and bodies
  are size-limited. A node token opens nothing else. The panel hands a node only
  public addresses of servers allowed active checks, accepts results only for the
  task it issued, and the node itself refuses private and special-purpose targets.
  To revoke a node, delete it under Settings -> Probe nodes.
- Whoever can edit `.env` owns the panel: `KASKAN_ADMIN_PASSWORD_RESET=1` resets the
  administrator's password and 2FA on the next start. Keep the file readable by
  root only.
- Keep `KASKAN_SECRET_KEY` apart from database backups. Losing it means
  reconnecting servers and clusters and setting up notification channels again.
- Turn on 2FA for every account.
- OpenSSH 9.8+ may refuse the scanner's address for a few minutes after a deep scan
  (PerSourcePenalties). If SSH collection runs from the same address, add it to
  `PerSourcePenaltyExemptList`.

## Network containment

The scanner checks the scan scope in its own process, so code running in a compromised
container ignores it. Egress is therefore limited on the host, where the panel cannot
change it:

- Each service that reaches out has its own Docker network with a fixed bridge name:
  `kaskan-scan` (scanner), `kaskan-feeds`, `kaskan-notify`, `kaskan-api` (backend,
  ownership verification only) and `kaskan-web` (frontend, published port only). `db`,
  `scanapi` and `app` are `internal` (bridges `kaskan-db`, `kaskan-sapi`, `kaskan-app`):
  Docker forwards nothing out of them, but the bridge gateway is an address of the host,
  so the database and the matcher can reach nothing but the host, and the host is closed
  by the rules below.
- `ops/egress-firewall.sh --install` (root) adds rules to `DOCKER-USER` and `INPUT` that
  match only these bridges: private ranges (RFC 1918, CGNAT 100.64/10), link-local
  169.254/16 with cloud metadata, loopback, multicast, reserved ranges, other Docker
  networks of the host and the host itself are refused; DNS goes only to the resolvers
  Docker uses; the frontend opens no connections; IPv6 egress is closed. From the
  internal bridges (`kaskan-db`, `kaskan-sapi`, `kaskan-app`) the host accepts only
  replies to its own connections, IPv4 and IPv6. Refusals are logged with the
  `kaskan-egress:` prefix, rate-limited.
- Internal networks are opened only in `/etc/kaskan/egress-allow.conf` (owned by root).
  "Allow internal addresses" in the panel works only for networks opened there. A file
  with wrong ownership or a bad line is ignored and everything internal stays closed.
  A line such as `scanner 10.20.30.0/24` opens forwarding only: the host itself stays
  closed even when its address is in that network. Addresses of the host are opened
  separately, with `scanner-host`, `feeds-host`, `notifier-host` or `backend-host` lines.
- A unit applies the rules before Docker at boot, and a Docker drop-in applies them again
  after every Docker start. `--check` shows the rules and whether they are in force.
- Public addresses stay reachable: a compromised scanner or notifier can still talk to
  the internet.

## Backup target

The off-site backup key lives on the panel host, so the backup server must not trust it.
`ops/backup-target-setup.sh` (root, on the backup server) restricts the key to
`restrict,from=...,command="rrsync -wo -no-del -no-overwrite -munge DIR"`: upload only,
no listing, reading, deleting or overwriting (on rsync 3.2.4-3.3 a wrapper enforces
`--ignore-existing`). An hourly job gives new files to root and hard-links them into
dated snapshots, so a replaced file does not touch history; rotation runs on that server
only and always keeps the newest snapshots. Restoring uses the administrator's own access
or a separate read-only key (`rrsync -ro`) kept off the panel host. `ops/backup.sh` treats
an upload that did not create the new file as a failure. Keep the backup directory on its
own file system or under a quota: the key can still fill the disk.
