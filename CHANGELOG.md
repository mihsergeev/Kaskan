# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.1] - 2026-12-16

### Fixed

- **Verified collector install.** The command checked the whole `SHA256SUMS` of the release, which also lists the Windows installer, so `sha256sum -c` failed on the file that was not downloaded and the install stopped. It now checks only the line of `kaskan-install.sh`.

### Security

- **Base images and bundled tools.** Python 3.14.11 (Debian 13, glibc and OpenSSL fixes) for the backend and the scanner, nginx 1.31.11 on Alpine 3.24 for the web interface, Node.js 26.15.0 for its build and a rebuilt PostgreSQL 19.0 image, all pinned by digest. Fixed `shadow` (`login.defs`, `passwd` 1:4.17.5-0+deb13u1) and BusyBox (1.37.0-r34) packages are installed by exact version until the base images ship them. Trivy 0.77.0 (verified against its signed checksums) replaces 0.76.2 and drops the vulnerable `klauspost/compress`.
- **Accepted until a fixed release.** The bundled Trivy 0.77.0 and Grype 0.121.3 binaries are still built with `golang.org/x/net` 0.62.0 and an older Go (CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97053), and neither project has released a fix yet. The release scan accepts these findings for these two binaries only, until 2027-01-31 (`.trivyignore.yaml`).

## [1.0.0] - 2026-12-16

First public release. Earlier versions were internal and were not published.

### Added

- **Assets.** Sites, hosts, networks and Kubernetes clusters with nested groups, owners, tags and criticality, bulk actions and search across the panel. Sites link themselves to the servers they run on. Scanning is a property of the asset: an administrator's assets may be scanned right away, an operator's wait for an administrator's approval, internal networks need an explicit confirmation, and loopback, link-local and cloud metadata addresses are never touched.
- **External scan.** Passive, quick, standard and deep profiles: DNS, ports (all 65,535 in the deep profile), the product and version of every open service matched with CVEs, TLS (testssl.sh), HTTP headers and exposures, Nuclei without intrusive, DoS, fuzzing and brute-force templates, SSH configuration (ssh-audit). Schedules, a time window for deep scans, a queue with a stop switch.
- **What the internet sees.** One view per asset that combines the outside scan with the server's own listening services and firewall rules, explains every port and says how to close it on Linux and Windows. Probe nodes (the same agent in `probe` mode on another machine) check the ports of servers from an outside address.
- **Attack surface monitoring.** New names from certificate transparency logs and domain registration expiry, without requests to the sites. New names are only shown: an administrator decides which become assets.
- **Active web tests (DAST).** Off by default and enabled per site by an administrator: a crawl with GET requests and Nuclei fuzzing templates. Blind checks use your own interactsh (OAST) server when one is configured.
- **Agents.** `kaskan-agent` is a signed read-only collector for Linux (amd64, arm64), Windows 10/11 and Windows Server 2016 and newer, with a separate legacy build for Windows Server 2008 R2 SP1 - 2012 R2. It reports packages, services, listening ports, users, SSH, firewall, Docker and hardening facts and SBOMs, and accepts no commands. It runs as a service that pushes reports without inbound ports, over a forced-command SSH account, or as a one-time run; an isolated network can upload a report file. Builds are signed offline with ed25519: the installer and the agent check the signature with the keys built into them, the verified install takes its installer from the GitHub release instead of the panel, and self-update installs only newer signed builds, rolls back a build that does not start and never goes below a signed minimum.
- **Kubernetes.** A cluster connects through a generated read-only API role or a helper inside the cluster that only connects out. Checks of pods, RBAC, network policies, Pod Security Admission and versions; server agents notice Kubernetes nodes.
- **Docker.** Daemon and container risks (privileged containers, mounted sockets, host namespaces, ports that bypass the host firewall) and SBOMs of running images.
- **Vulnerabilities.** A local database kept up to date in the background: CVE List, NVD, OSV, CISA KEV, FIRST EPSS, public exploits, MSRC for Microsoft products, endoflife.date. Server, image and application packages are matched by three engines (own OSV matching, Grype, Trivy) with P1-P4 priorities and due dates, and matched again when the data changes, without a new scan. Vendor backports and the integrity and origin of installed copies are taken into account.
- **Tasks to fix.** Findings and vulnerabilities are grouped into tasks: what to update and to which version, what waits for a vendor fix, what to change in the configuration, with step-by-step guides for every finding.
- **Hardening.** 110 CIS-style checks for Linux, SSH, Docker and Kubernetes with a score, an A-E grade, history, an explanation and a fix for every failed check, and accepted deviations with a reason.
- **Notifications.** New findings, opened ports, package vulnerabilities, hardening drops, a CVE radar, new names and expiring domains, agents that stop reporting: to Telegram (optionally through your own proxy), email or webhooks, immediately or as a daily digest.
- **Reports and integrations.** Self-contained HTML reports, CSV, JSON and SARIF exports, a brief to hand to an AI assistant, API tokens with narrow scopes and a CI gate that stops a build with P1/P2 vulnerabilities in its SBOM.
- **Access.** Administrator, operator and viewer roles, TOTP two-factor authentication, re-authentication before sensitive actions, sessions with remote sign-out, an audit log, organization branding, Russian and English interface, light and dark themes and a built-in user guide.
- **Security of the panel.** Scan data is untrusted input (strict CSP, escaping, limits); each service runs with its own least-privilege database role; secrets are encrypted at rest with AES-256-GCM; host firewall rules keep the services off internal networks; containers run without root, with all capabilities dropped, read-only root file systems and limits. The panel checks its own components (SBOM and VEX), keeps an error log, and makes database backups with an off-site copy that a compromised panel cannot destroy and a restore test.
