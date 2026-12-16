# kaskan-agent

The Kaskan collector: one static Go binary (linux/amd64, linux/arm64, and
windows/amd64 for Windows Server, see [Windows Server](#windows-server)) that
reads what is installed and how the server is configured, and nothing else.

It collects the OS and kernel (including "reboot required" and CPU
vulnerability status), dpkg/rpm/apk/snap packages, listening ports with their
processes, running services, `sshd -T`, accounts (UID 0, empty passwords as a
flag only, never hashes), passwordless sudo rules, `authorized_keys`
fingerprints (never the keys), the firewall state, the Docker version and a
CycloneDX SBOM built with the [Syft](https://github.com/anchore/syft) library.

It never installs or reconfigures anything on the server and has no command
channel: the panel can only ask an agent to "collect now". The poll answer is at
most 16 KB of JSON, and only `collect`, `poll_seconds` (clamped to 15 s - 1 h),
`known_images` (up to 100 `sha256:` image IDs whose SBOM the panel already has, so
the agent skips Syft for them) and `max_images` (how many images the report may
list, clamped to 15-100) are read from it; the panel address and token come only from the local config,
and redirects are never followed.

The agent updates only itself, and only to a newer build signed with a release
key compiled into it (`signing-keys.txt`, `go:embed`); a key from the panel is
never used. A systemd timer runs `kaskan-agent update --auto` every 6 hours in a
separate unit without capabilities; the collecting service stays read-only. The
check verifies the manifest signature, refuses versions that are not newer than
the installed one or below the highest signed `min_version` seen, refuses
releases older than 180 days, checks the binary's size and SHA-256, runs the new
binary, swaps it atomically (the old one stays as `kaskan-agent.prev`), restarts
the service and rolls back if it does not stay up for 90 seconds. The result is
kept in `/var/lib/kaskan/update.json` and sent to the panel with the next poll,
together with the build: the SHA-256 of the running binary (hashed once at
start), its architecture and its signed release date when `update.json` records
that build. The panel compares it with the manifest it serves, for display only.
The server owner turns it off with `kaskan-agent auto-update off`
(`"auto_update": false` in `/etc/kaskan/agent.conf`). See `update.go` and
SECURITY.md.

Only one collection runs at a time (`flock` on `/run/kaskan-agent.lock`, taken
when the collector runs as root): a second `collect` exits with code 75, so the
panel SSH key cannot start dozens of parallel collections. User names, passwords
and tokens in URLs (`https://user:token@host/...`) are removed from the SBOM
before it leaves the server.

## Container images

The agent builds an SBOM of the images of running containers from their root file
systems on the host, with the same Syft settings as the host SBOM, so packages
inside applications (composer, npm, pip, Go modules and so on) are found too.

- Docker: containers and their file systems come from `docker.sock` (GET only).
- Kubernetes on containerd (k0s, k3s, RKE2, kubeadm, MicroK8s): the agent reads the
  containerd task directories `<state>/io.containerd.runtime.v2.task/k8s.io/<id>/`
  under `/run/k0s/containerd`, `/run/k3s/containerd`, `/run/containerd` and
  `/var/snap/microk8s/common/run/containerd`: `config.json` (the CRI annotations:
  container type, image, namespace, pod, container) and `rootfs/`, the mounted file
  system of the container. Pause sandboxes are skipped. The containerd socket,
  `crictl` and `ctr` are not used and nothing is mounted. One SBOM per image, its
  containers listed as `namespace/pod/container` (up to 50), marked
  `"runtime": "containerd"` in the report. The image key is the digest for images
  pinned by digest (`repo@sha256:...`); for images by tag it is a SHA-256 of the
  image name and of the image layers on this host (the overlay `lowerdir` of the
  container's root file system from `/proc/self/mountinfo`), so a tag that moves to
  a new image gets a new key once its pods restart.

At most 15 image SBOMs are built per collection. The report lists up to 15 images
(older panels) or up to the panel's `max_images` (100): Docker images first, then
Kubernetes images, applications before system namespaces (`kube-*`, `*-system`),
pinned images before tags. Images whose SBOM the panel already has go without a Syft
pass; the rest wait in the report as "queued" for the next collections, so on a
server with a hundred images the panel's cache fills up in a few collections.

## Commands

```
kaskan-agent collect --stdout              report to stdout (SSH mode)
kaskan-agent collect --out report.json.gz  report to a file (isolated networks)
kaskan-agent collect --upload URL          one-time upload, token in KASKAN_TOKEN
kaskan-agent agent --config FILE           service: reports on the panel's schedule
kaskan-agent cluster [--secret-dir DIR]    helper pod in Kubernetes: cluster snapshots to the panel
kaskan-agent update [--auto] [--panel URL] install a newer signed build (root)
kaskan-agent auto-update on|off|status     self-update by the timer (agent.conf)
kaskan-agent version
```

The collector lowers its own priority (nice 19, idle I/O class, one CPU, a soft
memory limit) and has an overall time limit. The report is gzip-compressed JSON
(schema 1). The panel treats it as untrusted input.

## Connecting a server

The panel generates the install command (Assets → server → Connect server).
The one-time install token goes to the script as the first line of stdin and
never appears in the arguments of any process (any local user can read those
with `ps`). For `ssh`, the panel key gets `from=` with the panel addresses set
in Settings → Collector; without them `from=` is left out.
The script is served by the panel at `/api/collector/install.sh`:

| Mode    | What stays on the server | Access boundary |
|---------|--------------------------|-----------------|
| `once`  | nothing                  | one-time token, report upload only |
| `ssh`   | account `kaskan-audit`, the binary, one sudoers rule; a temporary account removes itself with a systemd timer | panel key restricted with `restrict,command="sudo -n …/kaskan-agent collect --stdout --mode ssh"`; sudo allows exactly that command line |
| `agent` | service `kaskan-agent` (read-only file system except its own state directory `/var/lib/kaskan/agent` with the list of huge directories the SBOM skips, reduced root capabilities, CPU/memory limits), timer `kaskan-agent-update` | agent token, report upload and "is it time to collect" only; updates only to builds signed with the built-in release key |

Remove with `sudo sh /usr/local/libexec/kaskan/kaskan-install.sh uninstall ssh|agent|all`.

## Windows Server

The same binary built with `GOOS=windows GOARCH=amd64` (`kaskan-agent-windows-amd64.exe`,
no Syft inside). Linux code is under `//go:build linux`, Windows code in `*_windows.go`;
the parsing of Windows data (`winparse.go`) has no build tag and is tested on both
platforms against `testdata/windows-report.json`, an anonymized report of a real run.

It reads only through Windows APIs (`golang.org/x/sys/windows`), never starts
PowerShell, WMI or any other program, and changes nothing:

| Report field | Source |
|--------------|--------|
| `host.os`, `host.kernel.release`, `windows.edition_id`, `product_name_raw`, `installation_type`, `display_version`, `build`, `ubr` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (`10.0.<build>.<ubr>`), `RtlGetNtVersionNumbers` as a fallback. Windows 11 keeps "Windows 10 ..." in `ProductName`: with build 22000 or later `pretty_name` says "Windows 11 ...", `product_name_raw` keeps the registry value |
| `host.reboot_required` | `RebootRequired` / `RebootPending` keys of Windows Update and CBS |
| `windows.hotfixes`, `last_update_at` | Component Based Servicing packages in the registry (installed KBs with the install time, newest first, up to 500). Updates that wait for a reboot or are only staged are not listed (`Get-HotFix` shows them), nor are servicing stack updates, which CBS keeps without their KB |
| `windows.features` | `ServerComponentCache` (installed roles and features of Windows Server; empty on clients) |
| `packages` (`type: windows-program`) | `Uninstall` keys, 64- and 32-bit views, without `SystemComponent=1`, updates and patches (up to 5000) |
| `listening` | `GetExtendedTcpTable` / `GetExtendedUdpTable` (TCP in LISTEN, UDP), process names from a Toolhelp snapshot |
| `services` | running services from the Service Control Manager (connect and enumerate rights only) |
| `users` | `NetUserEnum` (local accounts, enabled or not; password state is always `unknown`), `NetLocalGroupGetMembers` for Administrators (`uid0`, domain names as they are) and the other privileged groups |
| `ssh` | present only when the `sshd` service runs; version from the file version of `sshd.exe` |
| `firewall` | profile state and rules of Windows Defender Firewall from the registry (local and GPO), backend `windows-firewall` |
| `windows.products` | Microsoft products on top of Windows (up to 200): Exchange Server (`ExchangeServer\v15\Setup` or `v14\Setup`, the build from the file version of `<MsiInstallPath>\Bin\ExSetup.exe`, which includes the Security Update, the `Setup` version as `base`), SQL Server instances (`Microsoft SQL Server\Instance Names\SQL` in both registry views, `PatchLevel` or `Version` of `<instance id>\Setup`, edition), .NET runtimes, ASP.NET Core, Windows Desktop and SDKs (version directories under `dotnet\shared` and `dotnet\sdk` in both Program Files), .NET Framework 4.x (`NDP\v4\Full` `Release`) and Microsoft 365 Apps / Office Click-to-Run (`ClickToRun\Configuration`). A key or file that cannot be read gives the product with `error` instead of a version. All of it is readable without administrator rights |
| `windows.security` | 16 fixed keys from the registry and SCM: SMB1, RDP and NLA, Defender real-time and signature age, firewall profiles, TLS 1.0/1.1 server, LLMNR, WinRM listener, UAC, LSA protection, Credential Guard, automatic updates; `unknown` when it cannot be read |

Not collected on Windows yet: container images and SBOMs (`docker.present=false`, the
reason is in `errors`), file hardening checks and the Linux-only sections. Self-update
is off on Windows: `update` and `auto-update` are refused, the poll sends no update state.

The service runs as the virtual account `NT SERVICE\kaskan-agent`, which is not an
administrator and keeps only `SeChangeNotifyPrivilege`. Without administrator rights the
owners of other accounts' processes are not readable, so `listening[].user` is empty for
them and the report says so in `errors` (`privileges`); everything else listed above is
readable by an ordinary account. LocalSystem is not used: one field is not worth an
account that can change the whole machine.

Files: the binary in `C:\Program Files\Kaskan`, the config `C:\ProgramData\Kaskan\agent.conf`
(the same JSON as on Linux, `auto_update` is ignored), the state directory
`C:\ProgramData\Kaskan\state` - the only place the service can write. `C:\ProgramData\Kaskan`
is owned by Administrators and readable only by SYSTEM, Administrators and the service; the
agent refuses a config that a link points to or that anyone else can read or change. Only one
collection runs at a time (`LockFileEx` on `state\collect.lock`; a second `collect` exits with
code 75). Messages go to the Application event log (source `kaskan-agent`), a repeated
message at most once per 15 minutes.

Install from an elevated PowerShell (Windows PowerShell 5.1 or PowerShell 7) with the
command the panel shows; the script is served at `/api/collector/install.ps1`:

```
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; & ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing 'https://PANEL/api/collector/install.ps1').TrimStart([char]0xFEFF))) -Panel 'https://PANEL'
```

The script then asks for the one-time install token (input is not echoed). The token is
never part of the command, so it does not end up in the PSReadLine history, process
creation or script block logs; for unattended installs set `$env:KASKAN_TOKEN` instead
(the script removes the variable at once). `-Token` still works but puts the token on the
command line.

The panel serves the script with a UTF-8 BOM, so it can also be saved with
`Invoke-WebRequest -OutFile` and run with `powershell -ExecutionPolicy Bypass -File`
(Windows PowerShell 5.1 reads a file without BOM as ANSI); the command above strips it.
`-Panel` is required: the script does not know the panel address by itself.

`C:\ProgramData\Kaskan` and `state` are created with their protected access list at once
(`ProgramData` lets ordinary users create files and folders, so there is no window between
creating and closing them). An existing directory is not changed: the installer stops if its
owner or access list is not exactly that, or if it contains anything but `agent.conf` and
`state` with plain files (links included). `agent.conf` is written as a new file and then
given owner Administrators and its own access list, also when UAC is off. The service is
created in one step under `NT SERVICE\kaskan-agent`, and `-Uninstall` removes only the files
the installer made, by name (a link is removed, not followed), never enters a data directory with
a foreign owner or access list and names whatever it leaves.

`-Once` collects and uploads once and leaves nothing, `-Verify` only checks the build,
`-Dist DIR` takes the files from a directory instead of the panel, `-Uninstall` removes the
service, the files and the event log source. Like `install.sh`, the script checks the ed25519
signature of `manifest-windows.txt` with the keys built into it (pure PowerShell, RFC 8032),
the version and the SHA-256 of the binary before running it, and refuses builds older than
the installed one (`-AllowDowngrade`). `sc.exe` and `icacls.exe` are used by the installer
only, to set the service account and the directory permissions; the agent itself never starts
a program. To update the agent, run the install command again.

### Windows Server 2008 R2 SP1, 2012 and 2012 R2

Go 1.21 and later no longer run there, so these versions get a separate build of the same code
made with Go 1.20.14 and `legacy.mod` (`windows-amd64-legacy`, its own signed manifest
`manifest-windows-legacy.txt`, which neither `install.ps1` nor the Linux agents read). Go 1.20
gets no security fixes any more: the legacy build talks to the panel over HTTP/1.1 and TLS 1.2
only (no TLS 1.3), without session resumption or redirects, and the reachable standard library
vulnerabilities are reviewed in `vuln-accepted-legacy.txt` (`vulncheck.sh legacy`: a new one
outside the list fails).

The root store of these versions is often outdated (a clean 2008 R2 SP1 has no ISRG Root X1, and
its automatic root update can take half a minute or fail), so the legacy build checks the panel
certificate with the Mozilla roots built into the exe first (`legacy_roots.pem`, generated from
`golang.org/x/crypto/x509roots/fallback` at the version pinned in `go.sum`; roots with a distrust
date are left out). Only when they do not fit (a private CA) the Windows root store is asked, for at
most 20 seconds; a certificate neither of them trusts is reported as such, not as an unreachable
panel. For a private CA import its root into Local Computer > Trusted Root Certification Authorities.

These servers usually have no PowerShell 5.1, so the exe installs itself. Download
`kaskan-agent.exe` from the panel over HTTPS (`/api/collector/kaskan-agent-legacy.exe`), copy it to
the server into a folder only administrators can write to (for example create
`C:\Program Files\Kaskan-setup`; not Downloads), compare its SHA-256 with the one the connection
dialog shows (`certutil -hashfile kaskan-agent.exe SHA256`) and run in an elevated Command Prompt:

```
kaskan-agent.exe install --panel https://PANEL
```

It asks for the install token without echo (or takes it from `KASKAN_TOKEN`), downloads
`manifest-windows-legacy.txt` and its signature from the panel, checks the signature with the
release keys built into it (a panel key that is not a release key is refused), the release
minimum and its own size and SHA-256 against the manifest, and refuses an older build than the
installed one (`--allow-downgrade`). This self-check catches a wrong or damaged build; a replaced
exe would skip it, so HTTPS to the panel and the SHA-256 from the same panel are what protect against
that. The exe runs as administrator, so first thing it limits the DLL search to System32
(`SetDefaultDllDirectories`; Server 2008 R2 needs update KB2533623 for it): without it, install and
uninstall run only from a folder that only SYSTEM, Administrators and TrustedInstaller can write to,
with it a folder others can write to gets a warning. Install and uninstall are in the legacy build
only and refuse Windows Server 2016 and later, where `install.ps1` installs the agent. Then it does what `install.ps1` does: the same protected
directories created at once and checked for links and foreign owners, `agent.conf` as a new
file owned by Administrators, the service created in one step under `NT SERVICE\kaskan-agent`
(virtual service accounts exist since Server 2008 R2) with only `SeChangeNotifyPrivilege` and
restart on failure, and the event log source. `install --verify --panel https://PANEL` only
checks the build. An error after the panel issued the agent token says so: the install token is used
up, and the connection has to be deleted in the panel and created again.
`"C:\Program Files\Kaskan\kaskan-agent.exe" uninstall` removes the service, the event log source
and only what the installer made, by name: `kaskan-agent.exe`, `version.txt` and `release.json` in
`C:\Program Files\Kaskan`, `agent.conf` and the files of `state` in `C:\ProgramData\Kaskan`. Files are
opened without following links and deleted through that handle (a link is removed, not its target);
a data directory with a foreign owner or access list is not entered at all, and whatever else is
found is left and named. The running exe cannot be deleted: it is renamed to
`kaskan-agent.exe.<random>.old`, which Windows deletes at the next reboot, so a new install before
the reboot is not affected. Install refuses before enrolling (the token stays valid) when
`PendingFileRenameOperations` holds a delete, rename or replace for anything in `C:\Program Files\Kaskan`
or `C:\ProgramData\Kaskan` other than those `.old` files, for example from a manual removal or another
tool: at the reboot it would take the new exe away. Reboot first, then install. Server 2008 without R2 is not
supported; the external scan reports it as out of support.

## Cluster helper

`kaskan-agent cluster` runs as one pod inside a Kubernetes cluster when the panel
may not reach the cluster API (Assets → cluster → Cluster → Connect the cluster).
It reads the in-cluster API with its own service account token
(`/var/run/secrets/kubernetes.io/serviceaccount`, `KUBERNETES_SERVICE_HOST/PORT`),
GET only, under a read-only role without Secrets and ConfigMaps. It requests the
same lists and keeps the same fields as the panel's scanner (including Ingress and
HTTPRoute, reduced to namespace, name and host names; a missing Gateway API answers
404 and gives an empty list)
(`scanner/kaskan_scanner/k8s.py`); `testdata/k8s-parity.json` holds raw API answers
and the snapshot the scanner makes of them, and `cluster_test.go` checks that the
helper makes the same one. Of `env` only the names of plain secret variables are
kept. It enrolls with the install token from the Secret (`/etc/kaskan/panel`,
`/etc/kaskan/token`, optional `/etc/kaskan/panel-ca.crt`), polls like the agent and
uploads the gzip snapshot to `/api/collector/report`. The manifest and the boot
script that verifies the signed build come from the panel
(`backend/app/k8s_push.py`, `backend/app/collector/cluster-boot.sh`).

The server agent also notes when its host is a Kubernetes node (`host.kubernetes`:
k0s, k3s, rke2, microk8s, kubeadm or kubelet). It never talks to the cluster.

## Signed builds

Builds are signed offline with an ed25519 key. The panel only serves them and
refuses to do so if the signature does not verify against
`KASKAN_COLLECTOR_PUBKEY`. The install script verifies the same signature again
on the server with OpenSSL 3 before running the binary, then checks the SHA-256.

`KASKAN_COLLECTOR_DIST` contains:

```
manifest.txt                  signed manifest (plain text, parsed by sh)
manifest.sig                  base64 ed25519 signature of manifest.txt
kaskan-agent-linux-amd64.gz
kaskan-agent-linux-arm64.gz
manifest-windows.txt          the same for Windows (line windows-amd64), for install.ps1
manifest-windows.sig
kaskan-agent-windows-amd64.exe.gz
manifest-windows-legacy.txt   Windows Server 2008 R2 SP1 - 2012 R2 (line windows-amd64-legacy),
manifest-windows-legacy.sig   for kaskan-agent.exe install
kaskan-agent-windows-amd64-legacy.exe.gz
```

The Windows build has its own manifest because Linux agents parse `manifest.txt` strictly
and refuse lines they do not know. Without the Windows files the panel answers 503 for
`install.ps1` and `download/windows-amd64`; Linux installs are not affected.

`manifest.txt`:

```
kaskan-agent-manifest 1
version 0.5.0
released 2026-11-23T10:00:00Z
min_version 0.5.0
linux-amd64 <sha256 of the uncompressed binary> <size>
linux-arm64 <sha256 of the uncompressed binary> <size>
```

Build reproducibly in the pinned Go image, without network after
`go mod download`:

```
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false \
  -ldflags "-s -w -X main.version=0.5.0" -o kaskan-agent-linux-amd64 .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false \
  -ldflags "-s -w -X main.version=0.5.0" -o kaskan-agent-windows-amd64.exe .
```

The build for Windows Server 2008 R2 SP1 - 2012 R2 is the same code in the pinned Go 1.20.14 image
(`golang:1.20.14-alpine3.19@sha256:e47f1218...`, see `.github/workflows/ci.yml`) with `legacy.mod`:

```
go mod download -modfile=legacy.mod golang.org/x/sys
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -modfile=legacy.mod -trimpath -buildvcs=false \
  -ldflags "-s -w -X main.version=0.5.0" -o kaskan-agent-windows-amd64-legacy.exe .
```

Then sign on the machine that holds the private key (kept offline, never on
the panel or in CI); the key is read from stdin or a 0600 file:

```
python deploy/sign-collector.py --build DIR --out DIST < key.b64
```

It writes the manifest (version, release date, `min_version`, SHA-256 and size),
`manifest.sig`, the gzip builds and `signing.pub` (and `manifest-windows.*` and
`manifest-windows-legacy.*` when `DIR` has those Windows builds), refuses keys that are not
release keys (`--allow-unpublished-key` for own builds, which then install only
through the panel's own installer and never as a self-update) and checks the
result like the panel does. It also checks that each build is the one its slot needs: Go 1.20 (from its
build info) for `kaskan-agent-windows-amd64-legacy.exe` and a current Go for the others, and the `--version`
string in every binary (`-X main.version`; with `-trimpath` Go does not record `-ldflags` in the build info).
Replace the panel's dist directory with `DIST` rather than
copying over it: a release without the Windows build must not leave an older signed
`manifest-windows.*` there.

## Checks

`gofmt`, `go vet`, `go test` (also with `GOOS=windows`: `go vet` and a test build), builds
for all three targets and
`sh vulncheck.sh` (govulncheck; known issues without an upstream fix are listed
with a justification in `vuln-accepted.txt`).
