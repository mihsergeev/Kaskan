# Kaskan guide

Kaskan looks for vulnerabilities and weak settings on your sites, servers, subnets and Kubernetes clusters and shows what to fix first.

> [!NOTE]
> The panel only looks: it changes nothing on the systems it checks and runs no commands on them.

This guide covers working in the panel. The resources to install it are in [System requirements](#requirements), installation and maintenance are in the repository README.

<a id="start"></a>
## Getting started

Add an asset, connect a server, run the first check.

<a id="add-asset"></a>
### Add an asset

{keywords: new asset, add server, add site, as a list, bulk add, cidr, criticality, asset type}

How to add a site, server, subnet or cluster and which criticality to choose.

{cards}
- {icon:check} **Steps** - five fields, the type is detected
- {icon:list} **As a list** - up to 200 addresses at a time
- {icon:grid} **Types** - site, server, subnet, cluster
- {icon:alert} **Criticality** - shifts priority and deadlines

Assets are added by an operator or an administrator. A viewer sees everything but changes nothing (see [Roles and permissions](#roles)).

#### Steps

1. Press **+ Asset** on the overview or **Add asset** in Assets.
2. Paste an address: the panel detects the type and port. For example `shop.example.invalid`, `https://example.invalid:8443`, `192.0.2.10` or `192.0.2.0/24`.
3. Choose the criticality.
4. Optionally set a group, tags, an owner and notes.
5. Press **Add**.

<a id="add-list"></a>
#### Several addresses at once

On the **As a list** tab paste addresses one per line, up to 200 at a time.

- Empty lines and lines starting with `#` are skipped.
- The table shows the type of each address before you add them.

#### Asset types

| Type | What to enter | What is checked |
|---|---|---|
| {icon:globe} **Site** | a domain or a site URL | from outside, the way an attacker sees it: TLS, HTTP headers, exposed files and panels, Nuclei templates |
| {icon:server} **Server** | an IP address or a host name | from outside - ports and services; from inside, with data collection, - packages, SSH, users, Docker, hardening settings |
| {icon:network} **Subnet** | a CIDR range such as `192.0.2.0/24` | live hosts and open ports |
| {icon:cluster} **Cluster** | a Kubernetes API such as `k8s.example.invalid:6443` | pods, nodes, RBAC and network policies |

- A site has an Attack surface tab: names from certificate transparency logs and the domain registration date. For a cluster it lists application names from Ingress and HTTPRoute routes.
- Subnet: one job checks at most 256 addresses, so the subnet can be /24 at most.
- A cluster sends its snapshot through the helper in the cluster, or the panel reads its API with a read-only account (see [Connect a cluster](#connect-cluster)).

<a id="criticality"></a>
#### Asset criticality

Criticality affects vulnerability priorities and fix deadlines.

| Level | When to choose | What it changes |
|---|---|---|
| {badge:critical Critical} | money or customer data | priority one step up: P1 more often, shorter deadlines |
| {badge:high High} | production the business runs on | - |
| {badge:medium Medium} | internal services and tools | - |
| {badge:low Low} | test benches, experiments, temporary things | priority one step down, except for those already exploited (KEV) |

{related}
- [Connect a server](#connect-server)
- [The first check](#first-check)
- [The asset page](#asset-card)

<a id="connect-server"></a>
### Connect a server

{keywords: agent, collector, kaskan-agent, ssh, ssh account, one-time run, install, nat, isolated network, air-gapped, upload report, no agent, waiting for the agent}

From outside the panel sees only ports. Packages and settings are visible from inside - through the `kaskan-agent` collector.

{cards}
- {icon:plug} **Agent** - recommended, runs on schedule by itself
- {icon:key} **SSH account** - the panel logs into the server
- {icon:terminal} **One-time run** - one report, no traces
- {icon:lock} **Isolated network** - report as a file

The collector only reads and accepts no commands from the panel. An administrator connects it.

#### Where the connect button is

- in the step after adding a server;
- **Connect agent** in the asset page header and on the **Overview** tab;
- **Connect server** on the asset's **Settings** tab.

{figure:connect}
1. **Method** - agent, SSH account or one-time run.
2. **Install** - verified from the release or quick from the panel.
3. **Command** - run on the server as root, the token is single-use. The panel script asks for the token after it starts.
4. **Waiting** - the dialog shows when the server connects.

#### Three ways

| Method | How it works | When to choose |
|---|---|---|
| {badge:ok recommended} **Agent** | the `kaskan-agent` service sends reports over HTTPS by itself and only asks whether it is time to collect | almost always; also suits servers behind NAT, no inbound ports needed |
| **SSH account** | the panel logs into the server on a schedule as `kaskan-audit` | when a service cannot be installed; needs inbound SSH from the panel address |
| **One-time run** | one report right now, the script removes all its files | you need a single report |

> [!TIP]
> The agent collects everything from inside - packages, kernel, containers and settings - with one command. It needs no inbound SSH and no account on the server, and if it goes silent the panel shows it.

<details>
<summary>More: the SSH account</summary>

- The installer creates the `kaskan-audit` account without a password.
- Its key allows exactly one collection command: no shell, no tunnels.
- The account can be temporary: 1 hour, 24 hours or 7 days. When the term ends it removes itself.

</details>

#### How the install goes

1. The panel gives a command. An administrator runs it on the server as root (or with sudo).
2. The panel script command contains no token: it asks for the token and does not show the input, so the token does not end up in the shell history. The token is single-use and valid for a limited time. A command with the token inside (for running from a script) is below it.
3. The script verifies the signature of the collector build.
4. The dialog shows when the server connects.

The installer can come from the GitHub release instead of the panel (see [How to verify the installer](#verify-installer)).

#### While there is no agent

- The asset page and the asset list remind you: "no agent".
- If collection already runs over SSH, the asset page only gently suggests switching to the agent.
- The command was issued but the agent has not arrived yet - the asset page shows **Waiting for the agent** and can show the command again.

<a id="offline-report"></a>
#### Isolated network

If the server cannot reach the panel:

1. Collect a report on the server: `kaskan-agent collect --out report.json.gz`.
2. Upload the file with **Upload report** on the asset page.

{related}
- [How to verify the installer](#verify-installer)
- [Agent and collection status](#agent-status)
- [Agent and external checks](#agent-and-external)

<a id="verify-installer"></a>
### How to verify the installer

{keywords: signature, sha256sums, github, release, installer, kaskan-install.sh, signing key, downgrade, rollback}

The connect dialog offers two install methods. The verified one does not trust the panel.

{cards}
- {icon:shieldCheck} **Verified** - installer from the GitHub release
- {icon:gauge} **Quick** - script from the panel itself
- {icon:search} **Cross-check** - links, sums and key fingerprint

#### Two methods

| Method | Source | Who it suits |
|---|---|---|
| {badge:ok verified} | `kaskan-install.sh` and `SHA256SUMS` from the Kaskan release on GitHub | everyone who does not want to trust the panel |
| {badge:muted quick} | a script from the panel itself, trusts it | when you trust the panel; for your own builds and a test stand, when the panel signing key is not a release key |

#### What the verified installer does

- Checks the installer's line of `SHA256SUMS` with `sha256sum -c` and only then runs.
- The build signing keys are built into it. From the panel it takes only the address, the token and the signed builds.
- It does not accept a key offered by the panel: a compromised panel cannot run its own code on the server.
- It does not install a build older than the installed one. A rollback needs the `--allow-downgrade` flag.

#### Before running

1. The links in the command point to `github.com/mihsergeev/Kaskan`.
2. The sum in `SHA256SUMS` matches the one in the release notes.
3. The installer prints the key that verified the build. Compare the fingerprint with the connect dialog and with `SECURITY.md` in the repository.

To check what a panel serves without installing anything and without a token: `sh kaskan-install.sh verify --panel https://panel-address`.

> [!WARNING]
> If the release of the needed version is not on GitHub yet, the verified command cannot download the installer. Use the quick method.

{related}
- [Connect a server](#connect-server)
- [Agent updates](#agent-update)
- [Security](#security)

<a id="agent-status"></a>
### Agent and collection status

{keywords: agent silent, no connection, check-in, no report, collection error, systemctl, journalctl, agent offline, not collected for long}

What the agent statuses mean and what to do if it goes silent.

{cards}
- {icon:activity} **Statuses** - green, orange, red
- {icon:terminal} **What to do** - three checks on the server
- {icon:alert} **Event** - "Agent silent"

Every 5 minutes the agent asks the panel whether it is time to collect. Once told to, it collects a report, usually in about a minute.

Container image SBOMs are the heaviest part of a collection. When the panel already has an image SBOM no older than a week, the agent does not rebuild it: the report carries the containers, the image keeps its previous SBOM and its findings do not change. In the **Images with SBOM** block such an image says "SBOM from <date>". An image SBOM is rebuilt once a week, at most three images per collection so that no collection gets heavy. A new image (another ID) gets one right away.

The agent also sees Kubernetes containers on containerd (k0s, k3s, RKE2, kubeadm, MicroK8s), even on a server without Docker: the image SBOM is built from the file system of a running container, and the image list marks it **k8s** with containers as `namespace/pod/container`. At most 15 image SBOMs are built per collection, the rest are "queued" for the next collections; application images go before system ones (`kube-system` and the like).

Where the status shows: the **Data** tile of the asset page, the **Data collection** block and the **Check now** dialog.

#### Agent statuses

| Status | Meaning |
|---|---|
| {badge:ok agent online · checked in 2 min ago} | all is well |
| {badge:medium check-in is late} | no check-in for more than two intervals (over 10 minutes). Usually resolves itself |
| {badge:info collecting since 17:29} | the agent got the command and is collecting a report |
| {badge:medium got the command at 17:29, no report for 12 min} | collection runs longer than 20 minutes (the agent's own limit) or the report did not arrive. The panel repeats the command in 30 minutes |
| {badge:critical silent for 2 h} | no check-in for more than three intervals (over 15 minutes). Also shows when the agent went quiet right after the collect command |
| {badge:critical error} | the report was rejected or the panel refuses the server's address (with a button to allow it) |
| {badge:muted waiting for install} {badge:muted not installed: the token expired} | the install command has not been run yet or its token expired |

Dot color: green - fine, orange - worth a look, red - needs action.

With an SSH account the panel connects to the server itself, so the statuses differ: **collected without errors**, **collection requested**, **collection error** and **not collected for long** (no report for more than two collection intervals).

<a id="agent-silent"></a>
#### The agent is silent or sent no report

1. Check the service: `systemctl status kaskan-agent`, log - `journalctl -u kaskan-agent -n 50`.
2. If the server was rebooted or its kernel updated, make sure it has booted and the service is running: `sudo systemctl restart kaskan-agent`.
3. Check that the server can reach the panel over HTTPS: proxy, firewall, DNS.

#### Where else the problem shows

- In the asset list - a badge next to the collection method: "silent for 2 h", "no report", "collection error".
- On the overview - an **Agents not checking in** line with links to the servers.
- The **Agent silent** event - if the agent is silent or sent no report for more than 30 minutes and more than three check-in intervals. One per incident until the agent is back.

> [!NOTE]
> There is no separate "agent is back" event: the status on the asset page turns green by itself. The display threshold and pause of the asset apply to this event like to other asset events.

{related}
- [Agent updates](#agent-update)
- [Check now](#check-now)
- [Why is there no package data](#faq)

<a id="agent-update"></a>
### Agent updates

{keywords: self-update, auto-update, update agent, rollback, agent version, agent build, update is available, new build, reinstall agent, no-auto-update}

The agent updates itself and only with a signed build. The server owner can turn this off.

{cards}
- {icon:refresh} **How it updates** - every 6 hours, with a signature check
- {icon:history} **Rollback** - if the new version does not come up
- {icon:power} **Turn off** - only on the server itself

#### How it updates

1. Every 6 hours the agent looks at the build the panel serves.
2. It installs it only if it is signed with the Kaskan release key and newer than the installed one: a newer version, or a later rebuild of the same version with fixes.
3. Before replacing itself it checks the build's SHA-256 against the signed manifest and tries to run it.
4. After the switch it watches the service for 90 seconds. If the new version does not come up, the previous one comes back.

> [!NOTE]
> The release key is built into the agent itself, and a key from the panel is never accepted. Even a compromised panel can only delay an update, not slip in its own code.

#### What the panel shows

The version number changes only at a release, while fixes ship as rebuilds of the same version. So the agent tells the panel its build as well as its version: the SHA-256 of its binary, the architecture and the build's release date when it knows it. The panel compares this with the build it serves.

The **Data collection** block shows "Agent · v1.0.0 · build 3a25fac6 (27/11)" and a status line.

| Status | What it means and what to do |
|---|---|
| {badge:ok Latest build} | the agent runs the build the panel serves, or a newer one |
| {badge:medium A new build is available} {badge:medium Version v0.12.0 is available} | the agent will update itself: the panel says by about when (the last timer check plus 7 hours). **Update now** shows a command for the server: `sudo systemctl start kaskan-agent-update.service` |
| {badge:medium Self-update is not installed} | the agent predates self-update and will never update itself. **Reinstall the agent** gives an install command with a new token; afterwards the new connection replaces the old one |
| {badge:muted Self-update is turned off by the server owner} | if the build is outdated, **Update once** shows `sudo /usr/local/libexec/kaskan/kaskan-agent update` |
| {badge:critical The update rolled back} | the new build did not come up, the previous one is back, and the timer will not install that build again. The reason is in `journalctl -u kaskan-agent`; retry by hand with `sudo /usr/local/libexec/kaskan/kaskan-agent update` |
| {badge:muted The agent does not report its build} | the agent was built before this feature; its version is still compared |

Below it is the result of the last attempt: updated or not installed (with the reason).

The panel cannot order the agent to update: the agent takes no commands from it and installs a build only from its own timer, with a signature check. So **Update now** is a command you run on the server.

Also shown:

- in the server list, **Collection** column - an **update** badge when the build is outdated, self-update is missing or an update rolled back; the **Agent: update** quick filter.

A server connected over SSH does not update itself. Update it by installing again or with `sudo /usr/local/libexec/kaskan/kaskan-agent update --panel https://panel-address`.

#### Turn self-update off

Only the server owner can do this, the panel cannot.

- `sudo /usr/local/libexec/kaskan/kaskan-agent auto-update off` turns it off, `on` turns it back on, `status` shows it.
- Or at install time: add `--no-auto-update` to the command. A reinstall keeps self-update off.

The panel then shows **Self-update is turned off by the server owner**. To update such an agent by hand: `sudo /usr/local/libexec/kaskan/kaskan-agent update`. Details are in the release signing section of SECURITY.md.

{related}
- [How to verify the installer](#verify-installer)
- [Security](#security)

<a id="connect-cluster"></a>
### Connect a cluster

{keywords: kubernetes, k8s, k0s, k3s, rke2, microk8s, helper, push, manifest, kubectl apply, cluster behind nat, token, ca, rbac}

Most often the panel may not reach into the cluster, but the cluster may reach the panel. Then a helper inside the cluster sends the snapshot.

{cards}
- {icon:activity} **Helper** - recommended, nothing to open into the cluster
- {icon:key} **Token and CA** - the panel reads the API itself
- {icon:shieldCheck} **Read-only** - no Secrets or ConfigMaps

An administrator connects it: the **Cluster** tab of the asset, **Connect the cluster** button.

#### Helper in the cluster

1. The dialog gives a `kubectl apply` command with the manifest. Copy it or **Download YAML**.
2. Run it where `kubectl` has cluster administrator rights.
3. The `kaskan-agent` pod in the `kaskan` namespace enrolls and sends the first snapshot. The dialog shows when it arrives.

The helper reads the API read-only (pods, nodes, RBAC, network policies) and sends the snapshot over outbound HTTPS. The cluster only needs to reach the panel. The snapshot and the findings are the same as when the panel reads the API.

| In the manifest | Why |
|---|---|
| service account `kaskan-agent` and a read-only role | the same rights as the panel account, no Secrets or ConfigMaps |
| Secret | the panel address and a single-use install token |
| Deployment with one pod | no root, no privileges, read-only file system, CPU and memory limits |
| init container | downloads the agent build from the panel and checks its signature with release keys built into the manifest |

> [!TIP]
> To update the helper: `kubectl -n kaskan rollout restart deployment/kaskan-agent`. The new pod takes the latest signed build. It does not install a build older than the threshold in the manifest.

Rollback protection of the helper is weaker than that of the server agent. The init container does not install a build older than the one the panel had when it issued the manifest, or older than `min_version` of the signed manifest. The pod does not keep the version it has reached: an emptyDir lives no longer than the pod. So the threshold does not grow after updates. To raise it, disconnect the helper and connect it again with a new manifest.

<details>
<summary>More: token, address and status</summary>

- The install token works for the first enrollment until it expires. Then it is bound to this cluster: a restarted pod enrolls with it again, another cluster cannot connect with it.
- If the panel accepts agents only from their addresses, the cluster egress address is remembered at the first enrollment. The panel shows any other address and offers to allow it.
- The statuses are the same as for a server agent (see [Agent and collection status](#agent-status)). Log: `kubectl -n kaskan logs deploy/kaskan-agent`.
- To remove it: the command in the **Disconnect** dialog removes the pod, the Secret, the account and the role.

</details>

#### The panel reads the API

Use this when the panel may connect to the cluster API. An administrator applies the read-only account manifest and pastes its token and CA. The scanner collects on a schedule.

#### Kubernetes on a server

The server agent notices that the server is a Kubernetes node (k0s, k3s, RKE2, MicroK8s, kubeadm). It does not touch the cluster and creates nothing in it. The server **Overview** tab shows a **Connect the cluster** hint: it creates a Cluster asset and opens the helper dialog.

{related}
- [Agent and collection status](#agent-status)
- [Security](#security)

<a id="first-check"></a>
### The first check

{keywords: run a check, passive, quick, standard, deep, result, what to do now}

Which check to pick right after adding an asset and where to see the result.

{cards}
- {icon:radar} **Four checks** - from passive to deep
- {icon:shield} **Active** - wait for approval if an operator added the asset
- {icon:search} **Result** - scans, asset page, findings, overview

After adding an asset the panel asks **What to do now?**: run a check, connect data collection and turn on a schedule.

#### Which check to pick

| Check | What it does | Time |
|---|---|---|
| {badge:ok Passive} | no direct requests to the asset: DNS, certificate transparency logs | available right away |
| **Quick** | common ports and banners | about 2 minutes |
| **Standard** | ports, TLS, HTTP, Nuclei, SSH | about 10 minutes |
| **Deep** | more ports and checks: at night in the deep scan window, an administrator can run it at once | up to 4 hours |

> [!NOTE]
> Quick, standard and deep are active: they reach the asset over the network. An administrator's asset is ready for them at once. An operator's asset waits for an administrator's approval, while passive checks run right away (see [Approval of active scans](#active-scans)).

#### Where to see the result

- Scan progress - in [Scans](#scans) or in the panel header: how many jobs are running and queued.
- The result for an asset - on its page, on the **Overview** and **Tasks** tabs.
- All findings across all assets - in [Findings](#findings).
- The big picture - on the [Overview](#overview).

{related}
- [Scan kinds and profiles](#scan-kinds)
- [The asset page](#asset-card)

<a id="faq"></a>
### FAQ

{keywords: questions, faq, problem, not working, why, troubleshooting}

Short answers to the most common questions.

{cards}
- {icon:package} **No packages** - five checks in order
- {icon:alert} **Check refused** - common reasons
- {icon:filter} **Threshold and pause** - how to remove and set
- {icon:check} **False positive** - how to dismiss

<a id="faq-packages"></a>
#### Why is there no package data?

Packages are visible only from inside a server. Check in order:

1. The asset is of type "Server". Sites and subnets have no packages.
2. A collector is connected: the asset's **Settings** tab, the data collection block. If not, ask an administrator to connect the server in one of the [three ways](#connect-server).
3. The first collection has arrived. It comes within a minute after connecting, then the panel matches the packages against the databases. Press **Check now → Collect now** to skip waiting for the schedule.
4. Collection runs as root. Otherwise the snapshot says "not as root: data is incomplete".
5. The server can reach the panel (agent and one-time run), or the panel can reach the server over SSH (SSH account). The connection card shows the cause.

<a id="faq-refused"></a>
#### Why was a check refused?

The reason is in the run dialog and on the job page. Common ones:

- active scans of the asset are waiting for an administrator (an operator added it);
- the address is in an internal network and "This is my internal network" is not checked;
- the address is special-purpose (localhost, link-local, cloud metadata) - such addresses are never checked;
- the subnet is larger than /24;
- the name does not resolve to any address;
- the panel's own address (`panel_address`): the server the panel runs on is not scanned from inside;
- ownership was verified more than 180 days ago: verify it again on the asset page;
- scans are stopped with "Stop all";
- a check of this asset is already queued or running.

The passive profile works without approval.

#### How do I resume a paused asset or drop its own threshold?

1. Open the asset.
2. Press **Resume this asset** in the pause banner or **Edit** in the threshold banner.
3. In the window press **Reset to the default** (or **to the group**).

A value with an end date ends by itself. All own values of groups and assets are listed in **Settings** - **What to show**.

#### How do I stop seeing low findings on every asset?

**Settings** - **What to show** - **Default threshold for all assets** (administrator). Assets and groups with their own value do not inherit it.

<a id="false-positive"></a>
#### How do I dismiss a false positive?

1. Open the finding and press **False positive**.
2. Give the reason. The finding leaves the open list, and the reason stays in its history.

- The problem is real but you will not fix it - **Accept risk** with an end date.
- For a hardening check, **Accept deviation** on the **Hardening** tab does the same.

#### A finding is fixed but still open

The panel closes a finding after the next successful check. Run **Check now** (for packages, **Collect now**).

A scan does not close what it did not check. A port with an HTTP error or no HTTP answer, a certificate that could not be parsed, an IPv6 address the scanner has no route to - findings at these places stay open until a check reaches them. With more than 2000 findings or a result that is too large, the scanner keeps the most important ones, and findings of sources where something was dropped are not closed either: the job result shows this as `truncated`.

{related}
- [Finding statuses](#finding-status)
- [What to show](#show)

<a id="overview"></a>
## Overview

The home page: how are things and what to do first.

<a id="score"></a>
### Score and verdict

{keywords: ring, score, grade, letter, a-e, verdict, critical, needs attention, all good, home page, dashboard}

The ring shows the security score, next to it is one word about the state.

{cards}
- {icon:gauge} **Ring** - score 0-100 and grade A-E
- {icon:alert} **Verdict** - one word about the state
- {icon:activity} **Top risk** - the asset and action buttons

The page heading shows the date, the number of assets and the time of the last scan.

{figure:overview}
1. **Ring** - the security score and grade.
2. **Verdict** - the same word as on the first page of the report.
3. **Actions** - **Open tasks** and **Report**.
4. **Tiles** - each opens a filtered list.

<a id="score-ring"></a>
#### The score ring

It is the average hardening score of the servers and clusters that already have a snapshot.

- An asset's score is the weighted share of passed checks among the applicable ones.
- Accepted deviations, checks that do not apply and checks without data do not count.
- Without servers with collected data there is no score and the ring is empty.

| Grade | Score |
|---|---|
| {badge:ok A} | 90 and up |
| {badge:ok B} | 75 and up |
| {badge:medium C} | 60 and up |
| {badge:high D} | 40 and up |
| {badge:critical E} | below 40 |

<a id="verdict"></a>
#### The verdict

| Verdict | When |
|---|---|
| {badge:critical Critical} | urgent tasks are overdue, or urgent items meet vulnerabilities from KEV, or the score is below 40 |
| {badge:high Needs attention} | something urgent, important or overdue is open, or the score is below 75 |
| {badge:ok All good} | none of the above |
| {badge:muted No data} | no assets yet, or they have not been checked |

- Urgent means critical findings and P1 vulnerabilities.
- Important means high findings and P2.

Below the verdict are the asset with the most risk and the **Open tasks** and **Report** buttons.

{related}
- [Tiles and lists](#overview-tiles)
- [Priorities P1-P4](#priorities)

<a id="overview-tiles"></a>
### Tiles and lists

{keywords: tiles, p1 urgent, overdue, new cves, risk by asset, what to do, fix first}

Under the headline is the vulnerability overview, below it are filter tiles, risk by asset and the top tasks.

{cards}
- {icon:package} **Vulnerability overview** - what to fix and what to update
- {icon:grid} **Tiles** - six counters that filter
- {icon:activity} **Risk by asset** - up to six with the most problems
- {icon:list} **What to do** - the top tasks across all assets

#### Vulnerability overview

- The main tile is **Fix now**: how many tasks to fix across all assets (what to do by hand: thousands of OS package CVEs close with one update, and that is one task, see [Asset tasks](#tasks)), with how many assets and how many P1/P2 vulnerabilities (P1, P2, critical and high) under it.
- **Plan** and **Low priority** are tasks too, but outside the "to fix" count: **Plan** has the tasks whose most important part is P3 or a medium finding, **Low priority** - P4, low and info. Under them is how many assets and how many vulnerabilities these tasks have. A task already in **Fix now** is not counted again: P3 OS packages close with the same update and sit inside the "Update OS packages" task. The numbers match the **Plan** and **Low priority** sections of the asset [Tasks](#tasks) tab.
- Counters across all assets: **Fix now**, **Plan** and **Low priority** - with links to packages and scans (the links lead to all vulnerabilities of that severity, including those the tasks to fix close), **Under review** (a vulnerability found by one engine of several, counted in its own priority) and **Closed by Ubuntu or the vendor** (now, in total). Accepted risks and false positives are not counted. A counter without links opens a filtered list of package vulnerabilities.
- Next to them is how "to fix" changed over 14 days (by the dates found and fixed, with the current priority).
- **What to do** - tasks to fix across all assets on two tabs, the browser remembers the chosen one. Vulnerabilities that just wait for a fix are not here: they are in the [Waiting for a fix](#waiting) block.
- The **What to do** tab: the same action on several assets is one row. Actions: update OS packages (and reboot when the kernel is among them), update container images, update an application with bundled dependencies (k0s, a binary by its SBOM path), update an internet-facing service, remove old binary copies or old kernels, each configuration rule, "No fix: limit access". Rows are split into **Urgent** (P1 and critical) and **Important** (P2 and high), within a group the actions on more assets come first. On the left is the urgency, under the title in small print the kind of action and, for reference, how many P1/P2 vulnerabilities it closes (findings for settings). The contents - images, paths, binaries, applications installed as OS packages - are folded into one link like "42 images" and open on click. On the right are the first three assets with a link to their **Tasks** tab and "+N". **Important** shows six rows, the rest open with "N more - show".
- The **By asset** tab: a table with the assets that have tasks to fix as rows and the kinds of tasks as columns: OS packages, images, applications (with updating Kaskan itself), cleanup, services, settings, no fix. A cell shows how many tasks of this kind the asset has, its color is the most urgent of them, a dot means none. **Total** is the asset's tasks and how many of them are urgent. Assets with more urgent tasks come first. The asset name and a cell open the asset **Tasks** tab. On a phone the table scrolls sideways inside the block and the asset name stays in place.

#### Tiles

Each tile opens a filtered list.

| Tile | What it counts |
|---|---|
| {icon:server} **Assets** | how many there are and how many had their last check fail |
| {icon:alert} **Urgent** | critical scan findings and P1 package vulnerabilities, as in the headline and the report, and how many urgent tasks to fix they make up on all assets, as the urgent ones in the By asset tab and on the asset **Tasks** tabs (a P1 kernel and P1 OS packages are one task, "Update OS packages"). In "What to do" one action on several assets is one row, so there can be fewer rows. Anything hidden by the threshold, accepted risks, false positives and no-fix P4 are not counted. Opens Reports with the task list |
| {icon:shieldAlert} **Critical and high** | open findings of that severity and how many tasks to fix they make up (settings and services) |
| {icon:clock} **Overdue** | open findings past their fix deadline, the same number as in the headline above; the note splits it into package vulnerabilities and scan findings |
| {icon:shieldCheck} **Hardening** | the average score across servers |
| {icon:radar} **New CVEs in 24 hours** | how many vulnerabilities entered the database, and how many are in KEV in total |

#### Risk by asset

Up to six assets with the most problems. The bar is split by color: P1, P2, critical and high findings, medium. Press a name to open the asset.

#### What to do

- The top tasks across all assets, as in the report. The same problem on several assets is one row with the list of assets and the deadline.
- A row opens the asset's **Tasks** tab.
- Below is **Fix first**: package vulnerabilities by priority and deadline, with the version that fixes them.

{related}
- [Score and verdict](#score)
- [Asset tasks](#tasks)

<a id="assets"></a>
## Assets

The list, the asset page, ports from outside, the display threshold and schedules.

<a id="asset-list"></a>
### List and groups

{keywords: register, asset list, tabs, servers, sites, networks, clusters, groups, subgroups, drag, bulk actions, delete, hidden, filter, sites on server, runs on}

The register of everything the panel checks: tabs by type at the top, the group tree on the left, a table on the right.

{cards}
- {icon:list} **Table** - its own columns for each type
- {icon:globe} **Site and server** - which server a site runs on
- {icon:folder} **Groups** - nested, drag and drop
- {icon:check} **Bulk actions** - move or delete

#### Table

Above the table are tabs: **Servers**, **Sites**, **Networks**, **Clusters** and, on the right, **Kaskan panel** (the panel's own asset). The tab is in the address (`#/assets?type=site`); without it the first non-empty tab opens. An empty tab is dimmed and explains what the panel checks for that type. Group counts in the tree follow the selected tab.

- **Servers** - OS and kernel, data collection (the agent, its state or "without agent"), findings: bars by severity and the main number - **N tasks** to fix (what to do by hand; red when there is a P1 or a critical one), with how many P1/P2 vulnerabilities that is (P1 and P2, critical and high findings) in small print under it and an arrow for the change over a week, containers, ports open to the internet, **Settings** - the configuration hardening score in the spirit of CIS (not vulnerabilities), last check. P3, P4, "under review", closed by Ubuntu or the vendor and scan findings by severity are in the number's tooltip.
- **Sites** - TLS certificate expiry (the ring turns yellow under 30 days and red under 7), domain expiry, names from certificate transparency logs and the new ones, security headers ("3 of 4"), scan findings, last scan and the server the site runs on.
- **Networks** - responding hosts; **Clusters** - nodes and pods.

On a narrow screen the less important columns hide, and on a phone rows become cards with every field.

- Above the table are a search by name and address and a quick filter for the tab: **Without agent** for servers, **TLS under 30 days** for sites.
- **Add server** (**Add site** and so on) opens the form with the tab's type already chosen.
- **Hidden** brings back groups and assets you hid from your list. It is a view setting in your browser only: hidden assets are still checked as usual.

<a id="site-links"></a>
#### Site and server

A site links itself to a server: a public address of the site from the DNS of its latest scan matches an address of the server - its target, the address the agent connects from, or service addresses from the snapshot.

- Such a server gets an expandable **Sites on this server: N** row in the list, with the sites' TLS expiry and findings, and a **Sites on this server** block on its page.
- The site's row and page show **Runs on** with a link to the server.
- When the agent sees what holds port 80 or 443 (a container or a process), that is shown too: "via caddy on 443".
- Several servers with one address (NAT, a load balancer) are all shown.

> [!NOTE]
> Private addresses are never linked: the same 10.0.0.5 in two networks means nothing. A site on someone else's hosting stays unlinked.

<a id="groups"></a>
#### Groups

- Groups can be nested: **New group** creates a group, the group's menu a subgroup.
- Move an asset into a group by dragging it or through **Edit**.
- Deleting a group moves its subgroups and assets one level up. The assets themselves are not deleted.

<a id="bulk"></a>
#### Bulk actions

Operators and administrators see a checkbox on each row and **Select all visible** in the table header (it follows the current group, search and filter). With a selection a bar appears:

- **Move to group** - or drag the selected rows onto a group in the tree;
- **Delete**;
- **Clear selection**.

> [!WARNING]
> Deleting cannot be undone: the assets' findings, scan history and schedules go with them.

{related}
- [The asset page](#asset-card)
- [What to show](#show)

<a id="asset-card"></a>
### The asset page

{keywords: asset page, header, tabs, country flag, os, kernel, packages, hardening, containers, snapshot, sbom, attack surface, history}

Everything about a server, site or cluster on one page: what is wrong, what is exposed and how to fix it.

{cards}
- {icon:server} **Header** - address, OS, kernel, action buttons
- {icon:gauge} **Numbers row** - grade, urgent, packages, ports
- {icon:grid} **Tabs** - tasks, packages, hardening and more

{figure:asset-card}
1. **Header** - address, host name, OS, kernel and uptime from the latest snapshot.
2. **Buttons** - **Report**, **What to show** and **Check now**.
3. **Numbers row** - **Settings** (the configuration hardening score, not vulnerabilities), urgent and important items with the nearest deadline, packages to update, ports open to the internet, how fresh the data is.
4. **Tabs** - what an asset of this type has.
5. **What the internet sees** - ports by risk, a click shows how to close one.

<a id="asset-tabs"></a>
#### Tabs

| Tab | For | What is there |
|---|---|---|
| **Overview** | all | top tasks, [what the internet sees](#exposure), asset details, data collection, recent events |
| **Tasks** | all | findings grouped into tasks (see [Asset tasks](#tasks)) |
| **Packages** | server | vulnerabilities of packages and images: **What to update** and **All vulnerabilities** |
| **Hardening** | server, cluster | over a hundred CIS-style checks, a score and a grade A-E, history |
| **Containers** | server with Docker | containers and their risks |
| **Snapshot** | server with data | what the collector sent, SBOM |
| **Cluster** | cluster | helper or API access, nodes, pods, role bindings, network policies |
| **Attack surface** | site, cluster | names from certificate transparency logs, subdomains, domain expiry, port changes; for a cluster - application names from routes |
| **History** | all | the asset's events and all its checks |
| **Settings** | all | data collection, schedules, approval of active scans, editing and deleting |

<details>
<summary>More about the tabs</summary>

- **Packages.** **What to update** lists packages with the version to upgrade to and the upgrade command. Application packages show where they live: the application (k0s, kaskan-agent, a project), the binary and the path; images show their containers and the compose project. The list can be narrowed to one application, image or the OS packages. **All vulnerabilities** is the list with priority, deadline and the engines that found each one.
- **Hardening.** A failed check comes with an explanation and a fix. If a deviation is acceptable (for example, the port is closed by an edge firewall), press **Accept deviation** and give the reason: the check stops lowering the score, and the reason shows on the page and in the audit log.
- **Containers.** Privileges, the Docker socket, the host network, ports that bypass the firewall, images without a pinned version.
- **Snapshot.** Packages, access and SSH, kernel and CPU, services, listening ports, collection history. You can download the SBOM in CycloneDX format here.
- **Attack surface.** New subdomains and port changes - compared with the previous scan. The data is collected passively, with no requests to the site. For a cluster it shows host names from Ingress and HTTPRoute routes with their namespace: resolve them and add them as site assets to enable external scans and active tests. The names themselves are never scanned; wildcards, IP addresses and internal names (.test, .local, .cluster.local) are not offered. When a new public name that is not a site asset appears in the routes, a **New cluster applications** event is raised (one per snapshot, linking to this tab). The first sync of a cluster only records the names, and a name that disappears and comes back within 30 days is not new.

</details>

<a id="country-flag"></a>
#### Country flag and OS icon

- The country flag next to the address is looked up offline in the bundled [DB-IP](https://db-ip.com) IP-to-Country Lite database (CC BY 4.0). Addresses are not sent anywhere.
- The panel uses a public address from the target, the address the agent connects from, or the address of the latest collection or scan. Private addresses get no flag.
- The icon before the OS comes from the collector data.

{related}
- [What the internet sees](#exposure)
- [Asset tasks](#tasks)
- [What to show](#show)
- [Check now](#check-now)

<a id="exposure"></a>
### What the internet sees

{keywords: ports, open ports, exposed ports, services, NAT, behind NAT, egress address, port forwarding, only listening, advice, PowerShell, Windows, docker-proxy, systemd, dangerous, review, expected, closed, needed outside, how to close, ufw, external scan, scan from outside, firewall, nftables, iptables, allowlist, DOCKER-USER, KASKAN_SCAN_EGRESS, probe node, probe}

Which server services listen on all interfaces, how dangerous that is and how to close what is not needed.

{cards}
- {icon:globe} **Port rating** - dangerous, review, expected
- {icon:radar} **Outside scan** - what is really open
- {icon:lock} **How to close** - ready commands
- {icon:check} **Needed outside** - an operator's mark

{figure:exposure}
1. **Pills** - keep one group: **All**, **Dangerous**, **Review**, **Expected**, **Only listening**, **Closed**.
2. **Port row** - rating label, port, service and its type, image or process, the Outside result by the firewall rules and, smaller, the scan result.
3. **Port panel** - where the port comes from, where it listens, why it got its rating, **How to close** and actions.
4. **Scan from outside** - starts an external scan (after a scan, **Check again**).

#### Port rating

The rating comes from a port catalog:

| Rating | What falls here |
|---|---|
| {badge:critical dangerous} | databases, Docker API, kubelet, monitoring panels, remote desktop |
| {badge:medium review} | non-standard ports, proxies and monitoring agents |
| {badge:ok expected} | web on 80/443/8080/8443, SSH, mail, DNS and VPN |
| {badge:muted allowlist} | by the firewall rules the port is open only to the addresses on the allowlist |
| {badge:muted closed} | the server firewall closes the port, or the scanner probed it and could not reach it |
| {badge:muted listening} {badge:muted advice} | the service listens on all interfaces, but that the internet sees it is not confirmed (see [server behind NAT](#exposure-nat)): not "outside" and not "dangerous"; a dangerous or questionable service by the catalog gets configuration advice |
| {badge:medium forwarded?} | the server is behind NAT and this port is open on the egress address: looks like port forwarding, check the gateway |

Findings of the external scan win over the catalog: an unneeded port by a finding, an accepted risk, a port with findings. If the firewall rules close the port or open it only to an allowlist, findings of a scan from the panel address do not change the rating.

#### How a service is named

- `docker-proxy` - the container that published the port: name and image, for example `8443 · caddy (caddy:2.10.2)`.
- `systemd` - socket activation. SSH on a non-standard port from `sshd -T` is `ssh.socket`.
- The rest comes from the process and the port catalog.
- A port seen only by the scan is named by the service's own answer, not by the number: the greeting (SSH, FTP, SMTP, MySQL), the TLS handshake, the answer to GET / and its headers (`Server`, `X-Powered-By`, `X-Puppet-Version`, `X-Jenkins`), the error page. The port row shows the product and version, for example `nginx 1.18.0`, the port panel shows **Service by scan** and how it was detected. `X-Puppet-Version` is the version of Puppet (the core from the puppet-agent package Puppet Server runs on), not of Puppet Server itself: Puppet Server has its own numbering, which is not visible from outside. Such a port is shown as `Puppet Server, Puppet 8.10.0` and checked against Puppet and puppet-agent CVEs, not Puppet Server or Puppet Enterprise CVEs.
- The panel looks up CVEs by product and version: Grype by NVD CPE and CNA records for recent CVEs. The findings are **Service versions**: KEV is P1, a distribution build (Ubuntu, Debian) and a CNA-only match go to review. If the version is hidden but a critical or KEV CVE was published for the product recently, a "likely affected" finding goes to review.
- Fresh data needs no new scan. When the Grype database is updated, a CVE enters or leaves KEV, EPSS crosses a threshold or a new or changed recent CVE arrives (CVE List, NVD), the panel matches the services of the latest scan of every asset again: a KEV CVE for a version found a week ago becomes P1 without a new scan. If an external scan of the asset is already queued, the panel waits for it. A match cut short by a restart is retried by itself; after three failed attempts the scan is marked with a matching error.
- A server without a `Server` header and without a version on its pages is recognized by its stock error pages. On a web port where the server did not name itself the scanner sends up to three GETs: a path that does not exist (404), a 9 KB path (414 from nginx and Apache) and a request without `Host` (400). The signs are a stock nginx or Apache page without the footer, an HTTP.sys page, Go net/http answers (Caddy, Traefik), the `ETag` format (nginx `"<time>-<size>"`, Apache `"<size>-<time>"`). Two signs or more give the product without a version with medium confidence ("nginx, version hidden"), which is enough for "likely affected". One sign (for example only `ETag`) is low and gives no finding. Behind a CDN (Cloudflare, CloudFront, Akamai, Fastly, DDoS-Guard) the signs may come from its edge, so there it is never above low, and the port row is marked with the CDN.
- If a recent CVE is about HTTP/2 (by its title or description), the finding evidence says whether the server offered HTTP/2 in the TLS handshake (ALPN h2).
- Under the block title is the result of the latest scan: profile, when, how many ports were checked, how many are open and what was recognized on them, for example "Deep scan 01/12/2026, 21:35: 65,535 ports checked, 2 open (80 http, 443 https · nginx, version hidden)". If the scan hit its time limit, it says so: "not all: the scan ran out of time". The same line is in the HTML report above the port table and in "What to do" on the Overview when there are no tasks to fix, with a link to the findings below the "to fix" level.

#### Table and port panel

- Dangerous rows come first, then review, expected, only listening and closed, by port inside a group.
- To the right of the pills is how many ports are reachable from outside: open to all and Docker bypassing ufw by the firewall rules, without them by the latest scan.
- A click on a row (or {kbd:Enter} on the port number) opens the port panel. The first dangerous port is selected at once.
- The panel shows where the port comes from (image, port in the container, protocol), where it listens, what the outside scan saw, the service type, why it got its rating, **How to close** with a **Copy** button and the actions.
- On a wide screen the panel is to the right of the table, on a narrow one below it. On a phone the table turns into a "port - rating - service" list.

<a id="exposure-scan"></a>
#### Agent and outside scan

The agent sees what listens, an outside scan sees what is really open.

- No external scan yet - **Scan from outside** in the block header opens the **Check now** dialog with the standard profile.
- If active checks are not allowed yet, the dialog explains it and offers an administrator the approval button.
- After a scan every service shows {badge:critical reachable from outside}, {badge:muted closed from outside} (such rows go to the closed group) or that the scan did not cover the port.
- An external scan of a server also probes the ports the server listens on according to the latest snapshot. UDP is not scanned.

<a id="exposure-nat"></a>
#### What confirms "outside". Server behind NAT

The agent sees that a service listens on all interfaces (`0.0.0.0`, `::`), but not whether the internet reaches it. So a service counts in **Open to the outside**, "unneeded" and "dangerous" only when this is confirmed:

- an outside scan or a probe node reached the port on the server's own address;
- the server has a public address on an interface (the agent sends interface addresses);
- the server addresses are unknown (old agent) and the firewall rules allow everyone - as before.

Everything else goes to **Only listening**: "not checked from outside", the rating is configuration advice. These services are not part of **All**. If nothing is confirmed from outside, there is no table: the card says so, and the **Services on all interfaces** button expands the list. The **Open to the outside** tile counts only what is confirmed and says how many services only listen.

If the server interfaces have only internal addresses (RFC 1918, CGNAT) and the agent comes from a public one, the server is behind NAT. Then:

- the header marks the egress address as **egress address (NAT)** and shows the internal server address;
- a scan and probe nodes on the egress address check the gateway: its ports are not attributed to the server, and the scan summary line says "of the egress address (NAT)";
- a port the server listens on that is open on the egress address is marked "forwarded?": if the gateway forwards it to the server, the service is visible from the internet;
- firewall rules "open to all" behind NAT do not mean "reachable from the internet".

Interface addresses come from new agents. With an old agent NAT is not detected: a private socket address (docker0, VPN) does not prove there is no public address.

**How to close** depends on the server OS. Linux gets `ufw`, Windows gets PowerShell commands: find the allow rules for the port (`Get-NetFirewallPortFilter` and `Get-NetFirewallRule`), then close the port with `New-NetFirewallRule -Action Block` or, for remote access (RDP, WinRM), monitoring and services not confirmed from outside, narrow the allow rules (`Set-NetFirewallRule -RemoteAddress`) so you do not cut off yourself and the internal network.

<a id="exposure-firewall"></a>
#### Server firewall

The agent reads the firewall rules in force and works out, for every listening port, who it is open to. That is the **Outside** column:

| Outside | Meaning |
|---|---|
| open to all | the rules let any address in (single blocks such as fail2ban do not count) |
| only from addresses (N) | open only to the addresses on an allowlist, the list is in the port panel |
| closed by the firewall | the rules let no one from the internet in |
| Docker, bypassing ufw | the port is published by Docker and open to all through FORWARD, although ufw closes it |
| unclear | the rules cannot be worked out (ipset, a userspace queue, unusual extensions), the reason is in the port panel |

- Smaller, under the result, is the scan result: "scan: open" or "scan: closed".
- The scan comes from the panel address. If that address is on the port's allowlist, the scan sees the port open although it is closed to everyone else: the mark "panel allowlisted", the result follows the rules.
- The scan reached an allowlisted port and the panel address is unknown - "panel likely allowlisted".
- The rules let everyone in, yet the scan did not get through - "closed outside the server": a provider or network firewall closes the port.
- The scan got through although the rules close the port - "unclear", the rating follows the scan.
- Access over mesh and VPN (`tailscale0`, `wg0`) does not count as "open to all" - the port panel names the interfaces it is also open through.
- **How to close** for an allowlisted port lists the addresses it is not yet closed to.

`KASKAN_SCAN_EGRESS` sets the scanner egress address (addresses and subnets, comma-separated). Without it the panel takes the addresses of the `KASKAN_PANEL_URL` host name: a panel on one server usually comes in and goes out on the same address.

What the agent reads: `nft -j list ruleset`, without `nft` `iptables-save` and `ip6tables-save` (iptables-nft), iptables-legacy tables only if they are already loaded. It follows the INPUT policy, rule order, jumps into chains, connection state, interfaces, prerouting, DNAT and FORWARD for Docker and Kubernetes, IPv4 and IPv6 separately. ufw and firewalld are seen as their rules in nftables and iptables. The agent changes nothing, and rule comments do not go into the report. Older agents do not send the result - the block shows the scan, as before.

The hardening item "A firewall filters inbound connections" comes from the same rules: every base chain with hook input (all nftables tables, iptables-nft, iptables-legacy), IPv4 and IPv6 separately. The item passes if at least one chain drops a new connection to an arbitrary port - by a drop policy or a final drop/reject rule with no "accept all" before it. Allowlists by port, address and ipset are exceptions to that filter. The evidence names the deciding chain, for example `iptables-legacy: INPUT policy DROP, 11 rules (ipset allow-lists)`, and adds "IPv6 not filtered" when IPv4 is filtered and an IPv6 address is not. If some rules cannot be read (iptables-legacy tables, for example), the item is "unclear" with the reason. Older agents keep the previous summary: the input policy and the rule count.

<a id="probe-nodes"></a>
#### Probe nodes

A scan from the panel address does not see what the rest of the internet sees if the panel is in the server's allowlist. A probe node looks from someone else's address: it is the same `kaskan-agent` in `probe` mode on another machine (another provider, another country).

- An administrator adds nodes in **Settings -> Probe nodes**: a name -> a single-use install command. The installer checks the build signature and SHA-256 and sets up the `kaskan-probe@<panel name>` service with no privileges (DynamicUser, an empty capability set, outgoing connections only).
- One server can host nodes of several panels: each panel gets its own service instance and token, and installing for one panel leaves the others alone. The binary is shared, and self-update runs on one timer for all nodes of the server. The uninstall command from the panel (`uninstall probe --panel <address>`) removes only this panel's node.
- A node listens on nothing and accepts no commands. It fetches tasks from the panel itself and makes a TCP connect to the given ports: "open", "closed" (RST) or "filtered" (no answer). The connection is closed right away; nothing changes on the server.
- Only the panel hands out targets: servers allowed active checks, only their public addresses, and the ports that listen on all interfaces per the agent snapshot and those open per the latest scan. A node does not check private, CGNAT or special-purpose addresses even if it is sent them.
- Checks run every 6 hours (changed in settings), and also after a new agent snapshot and after a port scan. Probe nodes do not check UDP.
- The node result is the main "Outside" answer: "from node <name>: open", the panel scan goes on the line below. The rules allow everyone but the node could not reach the port - "closed outside the server". The node reached the port although the rules close it - "reachable" marked "differs from the rules".
- If the node address is itself in the port allowlist, it is marked "node is allowlisted": its "open" is not proof. "Closed" from such a node is proof: if the allowlist does not get through, nobody does.
- Without nodes the block works as before.

<a id="close-port"></a>
#### Close an unneeded port

**How to close** shows the commands:

| Where it listens | What to do |
|---|---|
| container | publish the port on `127.0.0.1` in `docker-compose.yml` |
| systemd socket | `ListenStream=127.0.0.1:port` |
| service | its listen address setting and a ufw rule |

> [!WARNING]
> ufw does not close ports published by Docker. The panel does not run these commands: review them and run them yourself.

<a id="port-needed"></a>
#### Mark as "needed outside"

- An operator presses **Needed outside**: the port is no longer counted as dangerous or non-standard for this asset, the rating becomes "needed outside".
- **Remove mark** brings the rating back. Both actions go to the audit log.
- An unneeded port by a scan finding is accepted as a risk in its task: **Accept risk** in the port panel leads to the **Tasks** tab.

{related}
- [Agent and external checks](#agent-and-external)
- [Check now](#check-now)
- [Approval of active scans](#active-scans)

<a id="show"></a>
### What to show: threshold and pause

{keywords: display threshold, pause, hide low, hidden findings, reset to the default, always show kev, display level, mute}

A display threshold hides findings below the chosen level, a pause hides all findings of an asset.

{cards}
- {icon:filter} **Levels** - from "all" to "only critical"
- {icon:pause} **Pause** - nothing shown, no alerts
- {icon:folder} **Inheritance** - asset, group, default
- {icon:clock} **Term** - until removed, 7 or 30 days, until a date

> [!NOTE]
> Checks and collection go on and data keeps accumulating. Only what is shown in lists, summaries, reports, the overview and search changes, and what alerts are sent for.

{figure:show}
1. **Levels** - each shows how many open findings stay visible.
2. **Default** - the level that applies without an own value is marked.
3. **Term and reason** - the term is required, the reason is not.
4. **Reset** - removes the own value of the asset or group.

#### Levels

| Level | Scan findings | Packages |
|---|---|---|
| **All** | all | all |
| **Medium and above** | {sev:medium} from medium severity | P1-P3 |
| **High and above** | {sev:high} high and critical | P1-P2 |
| **Only critical** | {sev:critical} critical | P1 |
| {icon:pause} **Paused** | nothing, no alerts | nothing |

A pause is handy, for example, when a server is moving or being decommissioned.

- Scan findings are compared by severity, package and image vulnerabilities by priority.
- Events without a finding (a new port, a service, a hardening drop) are compared with the threshold by their own severity.

<a id="show-source"></a>
#### Where the level comes from

1. The asset's own value - the **What to show** button on the asset page.
2. Otherwise the nearest group up the tree with its own value: **What to show** in the group menu or the settings section **What to show**.
3. Otherwise the panel default: **Settings** - **What to show**, set by an administrator. It is **All** by default.

A group can show more than the default: for example, the default is "medium and above" and the Prod group shows "all".

#### The "What to show" window

- Each level shows how many open findings stay visible. The default level is marked.
- **Reset to the default** (or **to the group**) removes the own value.
- Term: **Until I remove it**, 7 or 30 days or until a date. The reason is optional.
- An expired value stops applying at once.

#### How to see what is hidden

- In the asset list an asset with its own value has a badge: "from high", "paused until 02.12".
- On its page there is a banner: how much is hidden, who set it and when. **Show hidden** opens the findings together with the hidden ones, **Resume this asset** brings them back.
- In the findings lists - the **show hidden by the threshold** checkbox. The events feed tags hidden items "hidden".

<a id="show-kev"></a>
#### Always show KEV and hot

The default threshold's **Always show KEV and hot vulnerabilities** checkbox is on by default.

- Findings with a CVE from the KEV catalog stay visible below the threshold.
- Hot CVEs are counted in the "Hot" block and its alerts.
- It does not apply to a pause.

{related}
- [What to send](#notify-what)
- [FAQ](#faq)
- [Panel settings](#settings-panel)

<a id="check-now"></a>
### Check now and schedules

{keywords: check now, collect now, schedule, run a check, frequency, scheduled, recurring}

How to run a check or a collection outside the schedule and how to set up regular checks.

{cards}
- {icon:radar} **Scan** - external scan or quick check
- {icon:refresh} **Collect now** - a fresh snapshot from the collector
- {icon:clock} **Schedules** - from hourly to weekly

#### The run dialog

1. Press **Check now**.
2. Choose the kind - **External scan** or **Quick check** - and a profile (see [Kinds and profiles](#scan-kinds)).
3. If a collector is connected to the server, the dialog also has **Collect now**: the collector sends a new snapshot ahead of schedule, usually within a few minutes.

While the dialog is open it shows where the request is: requested, agent took the command, collecting, report received.

- The agent has not picked up the command yet - the dialog tells when it checks in next.
- The agent is silent - the dialog tells what to check (see [Agent and collection status](#agent-status)).
- While a check of the asset is running, a second one of the same kind cannot be queued.

<a id="schedules"></a>
#### Schedules

On the asset's **Settings** tab add a schedule: the kind of check, a profile and how often.

- How often: every hour, every 6 or 12 hours, daily, weekly.
- A schedule can be turned off without deleting it.
- A scheduled deep profile also waits for its window.
- While scans are stopped with "Stop all", schedules wait.

{related}
- [Agent and external checks](#agent-and-external)
- [The deep scan window](#deep-window)

<a id="agent-and-external"></a>
### Agent and external checks

{keywords: why external scan, agent and scan, external check schedule, add schedule, no thanks}

The agent sees the server from the inside, an external scan sees it the way the internet does. Both are needed.

{cards}
- {icon:plug} **Agent** - packages, kernel, containers, what listens
- {icon:globe} **Outside scan** - what is really open, TLS, web
- {icon:clock} **Offer** - passive daily, standard weekly

| Agent, from inside | External scan |
|---|---|
| packages and their CVEs, the kernel, containers, settings | what is actually open through the firewall |
| which ports services listen on | the TLS setup, web vulnerabilities, exposed admin panels |

A port can listen on the server and still be closed from outside. Or the other way round: open through a forward the agent knows nothing about. So with an agent external checks are still needed, just less often and lighter.

#### The schedule offer

When the agent has sent its first report and the asset has no scheduled external checks, the asset's **Overview** shows an offer. The same checkbox is on the last step of the connect wizard.

- **Add schedule** creates two checks: a passive one daily and a standard one weekly.
- **No, thanks** hides the offer for this asset for good.
- While active checks are not approved, only the passive check is offered. The standard one becomes available after [approval](#active-scans).
- A schedule that already exists (same kind and profile) is not created twice.

#### When runs happen

At night, in the [deep scan window](#deep-window), 01:00-05:00 UTC by default.

- Passive - every night.
- Standard - on the night from Saturday to Sunday.
- Each asset gets its own time inside the window so a hundred servers do not start at once.

{related}
- [What the internet sees](#exposure)
- [Check now and schedules](#check-now)

<a id="active-scans"></a>
### Approval of active scans

{keywords: allow scans, active scans, internal network, private address, special-purpose addresses, scope, manual rules}

An active check reaches the asset over the network. So that the panel never scans what is not yours, every asset has an approval.

{cards}
- {icon:shieldCheck} **Who approves** - an administrator
- {icon:network} **Internal network** - a separate checkbox
- {icon:lock} **Never** - localhost, link-local, cloud metadata

An active check scans ports, opens pages, checks TLS. Passive checks always run: they take data from DNS, certificate transparency logs and domain registries and never reach the asset.

#### Rules

| Case | What happens |
|---|---|
| an administrator added the asset | approved at once |
| an operator added the asset | passive checks at once, active ones wait: an administrator presses **Allow scans** on the asset page |
| the address is in an internal network (a private IP or a name that points to a private address) | the **This is my internal network, allow scans** box is needed, without it - passive checks only |
| special-purpose address: localhost, link-local, cloud metadata | {badge:critical never checked} |
| the panel's own address (`KASKAN_PANEL_URL`, `KASKAN_SCAN_EGRESS`) | a server is not checked, a subnet loses the address; a site by name behind the same load balancer is checked |
| ownership is verified (TXT or the file `/.well-known/kaskan-verify.txt`) | scans are allowed for 180 days, then the verification is repeated; a server by name gets web ports only |
| an operator changed the address | the approval is dropped |

Ownership verification proves control of the name, not of the address: the name may sit on a CDN or shared hosting. So a server by name with verification alone is checked like a site, on web ports. All ports - after an administrator's approval or by a manual rule.

An administrator can revoke the approval by hand on the asset's **Settings** tab.

> [!TIP]
> For rare cases such as a subnet for host discovery, an administrator can add manual rules in **Settings → System → Advanced**. A rule on a public suffix (`co.uk`, `github.io`) is refused: it would open other people's sites.

{related}
- [Why was a check refused](#faq-refused)
- [Security](#security)

<a id="selfcheck"></a>
### Panel self-check

{keywords: kaskan, this panel, sbom, vex, openvex, not affected, update kaskan, panel server, panel address from outside, self-scan}

The panel itself can be vulnerable, so it checks itself like a regular asset.

{cards}
- {icon:package} **Components** - an SBOM of each image and build
- {icon:shieldCheck} **VEX** - vulnerabilities that do not apply to the panel
- {icon:server} **Panel server** - a separate asset with an agent
- {icon:globe} **Address from outside** - a site asset for the panel

The asset list has **Kaskan** marked "this panel". The asset is created on start by itself.

- You can: rename it, move it to a group, change its criticality.
- You cannot: delete it, change its address, connect a collector, run a scan.

#### What is checked

The SBOM (contents in CycloneDX format) of each component:

| Component | What is inside |
|---|---|
| **Backend** | the backend image (it also runs feeds, matcher and notifier): Debian packages, Python libraries from the lock file, Go modules in Trivy and Grype |
| **Interface web server** | the nginx image |
| **Interface libraries** | npm dependencies from package-lock.json, without development packages |
| **Scanner** | Debian packages, Python libraries, Go modules in Nuclei. Nuclei templates and testssl.sh are not packages and are not checked |
| **Database** | the PostgreSQL image |
| **Collector** | Go modules and the Go version in the signed kaskan-agent builds the panel serves |

- Image SBOMs are made by the pinned Trivy at build time, without network. The collector is read from the binaries themselves.
- The components are matched against the vulnerability databases just like container images on servers.
- Findings and tasks are the usual ones, and the fix is one: **update Kaskan** to a release with the fixed version.

#### When the check runs

- After start, once a day and after the Trivy and Grype databases update.
- A new matching starts only when the SBOMs have changed.
- **Collect SBOMs now** on the asset page collects them at once, at most once a minute.

> [!WARNING]
> "No data" for a component (for example, its image was built without an SBOM) means "not checked", not "clean". If a source did not answer for a while, the previous SBOM stays with a note.

<a id="vex"></a>
#### Not affected (VEX)

Sometimes a package has a vulnerability that does not apply to the panel: for example, it is in sshd, while the scanner image has only the SSH client.

- Such cases are described in `backend/security/vex/kaskan.openvex.json` (OpenVEX) with a justification and a link to the distribution tracker. The file is part of the backend image.
- The finding is not hidden: its status is "not affected", the justification is shown in the finding and its history.
- It does not count in tasks, counters and alerts. The "not affected" checkbox on the Packages tab lists such findings.
- A statement applies only to the panel asset: on servers the same vulnerability stays open. If a statement is removed from the file, the finding opens again.

In reports, exports and search the panel asset shows the Kaskan version instead of an address, and its type is "panel".

#### Panel server and address

- **Check the panel server** adds a regular server asset with the panel address and opens the collector setup: a container cannot see the host packages, kernel and ports. Install the agent on this server like on any other.
- **Check the panel address from outside** adds a site asset with the panel public address. Active checks for it are off even for an administrator: the panel starts scanning itself (ports, TLS, headers) only when an administrator allows it on the site page.

> [!TIP]
> If the panel is closed by an address list, add the external address the scanner comes from.

{related}
- [Security](#security)
- [Network containment](#egress)

<a id="findings"></a>
## Findings and tasks

Severity, statuses, deadlines and tasks on the asset page.

<a id="finding-status"></a>
### Findings: severity and statuses

{keywords: findings, severity, marks, icons, status, open, fixed, risk accepted, false positive, reopen, found again}

Everything that scans and server collection found. Severity shows by the color and shape of the mark.

{cards}
- {icon:list} **List** - filters, search, details
- {icon:alert} **Severity** - five levels, five shapes
- {icon:check} **Statuses** - open, fixed, risk, false

#### The findings list

- The **What to show** switch: **Scan and server findings** or **Package vulnerabilities**.
- Tabs by status, a search by title, CVE, asset and address, a severity filter.
- Press a finding: evidence, description, how to fix, references and history.

#### Severity and marks

Severity differs by shape as well as color:

| Mark | Severity |
|---|---|
| {sev:critical} diamond | **Critical** |
| {sev:high} triangle | **High** |
| {sev:medium} rounded square | **Medium** |
| {sev:low} circle | **Low** |
| {sev:info} ring | **Info** |

<a id="statuses"></a>
#### Statuses

| Status | Meaning |
|---|---|
| {badge:high Open} | the problem is there |
| {badge:ok Fixed} | the next successful check did not find it, the panel closed the finding by itself |
| {badge:muted Risk accepted} | you decided not to fix it: a reason and, optionally, an end date. When it passes, the finding opens again |
| {badge:muted False positive} | the problem is not really there, the reason is required |

- Operators and administrators change statuses. **Reopen** returns a finding to open.
- If a check did not complete in full, its findings are not closed until a successful run.
- If a problem comes back after a fix, the finding opens by itself, marked "found again".

{related}
- [Fix deadlines](#deadlines)
- [How to dismiss a false positive](#false-positive)

<a id="deadlines"></a>
### Fix deadlines

{keywords: deadline, sla, overdue, 48 hours, 7 days, 30 days, due date}

Deadlines apply to package vulnerabilities and depend on the priority.

{cards}
- {icon:clock} **Deadlines** - from 48 hours to "as planned"
- {icon:alert} **Overdue** - highlighted, a tile on the overview

A deadline runs from the first detection. For a vulnerability that was waiting for a fix - from the moment the fix is out.

| Priority | Deadline |
|---|---|
| {badge:critical P1} | 48 hours |
| {badge:high P2} | 7 days |
| {badge:medium P3} | 30 days |
| {badge:low P4} | as planned, no deadline |

- Overdue items are highlighted and counted in the Overdue tile on the overview.
- Scan findings have no deadline, their order follows severity.

{related}
- [Priorities P1-P4](#priorities)
- [Waiting for a fix](#waiting)

<a id="tasks"></a>
### Asset tasks

{keywords: tasks, tasks tab, accept risk, grouping, how to fix, configuration example}

On the **Tasks** tab findings are grouped by rule: one task, one fix.

At the top is **N tasks to fix**: what the administrator does by hand. One action closes many vulnerabilities at once, so the tasks are numbered and sorted into sections:

- **Updates** - "Update OS packages and reboot" (one task: the kernel, OS packages and applications installed as OS packages - Docker, containerd, snapd, a system binary named like its package; "How to do it": `sudo apt update && sudo apt full-upgrade` and `sudo reboot`, `dnf` on RPM systems), "Update container images" (one task with the list of images: update the tags in compose, `docker compose pull && docker compose up -d`), a task for each application outside OS packages and a shared task for dependencies without a known application;
- **Cleanup** - "Remove old binary copies" (paths like `/before/`, `old-root`, `.bak`, `.orig`, `/backup/`, `upgrade-2025`, `rollback`: if the copies are not needed, the vulnerabilities go away with the files) and "Remove old kernels";
- **Settings** - a task for each rule;
- **No fix** - "No fix: limit access".

Inside a task are its parts with all the details: packages, CVEs, commands, **Accept risk** and the list of findings. The vulnerability count stays next to it in small print. Tasks below the "to fix" level come after, without a number and not counted, in two sections named like the overview tiles: **Plan** (P3 and medium) and **Low priority** (P4, low and info). The same count is in the asset row of the list (for a site and a network the small print is critical and high findings, for a server, a cluster and the panel - P1/P2 vulnerabilities), in the overview, in the HTML report and in the file for AI. The **What to do** block on the asset **Overview** tab shows the first four tasks to fix with the same numbers: level, what is inside and the deadline; a click opens that task on the **Tasks** tab.

{cards}
- {icon:list} **Task** - a rule and everything it covers
- {icon:terminal} **How to fix** - an explanation and an example command
- {icon:check} **Accept risk** - for all findings of the task at once

{figure:tasks}
1. **Section filter** - containers, packages, network, access, rules.
2. **Task** - severity, title, what is affected and the deadline.
3. **Actions** - **Accept risk** for the whole task and the list of findings.
4. **Waiting for a fix** - a collapsed block of packages without a fix.

- One task per rule - with the list of containers, ports or packages it covers.
- A task explains why it matters and how to fix it, with a configuration example or a command.
- **Accept risk** applies to all findings of the task at once.
- The view switch shows the findings as a plain list, without grouping.

#### Application dependencies

Go modules, jars, Python and npm packages are not updated on their own but together with the application they are built into. So the task is per application: "Update k0s: 120 CVEs in 30 packages (containerd, kubelet, runc)", "Update kaskan-agent: ...". The panel finds the application by the path from the SBOM:

| Path | What to update |
|---|---|
| `/var/lib/k0s/bin/containerd`, k3s, RKE2 | the whole Kubernetes distribution, one node at a time |
| `/usr/local/libexec/kaskan/kaskan-agent` | the Kaskan agent: it updates itself with a panel release |
| `/usr/bin/dockerd`, containerd, runc, kubelet | the OS package (docker-ce, containerd.io), if it is installed |
| `/usr/sbin/<x>`, `/usr/bin/<x>`, `/sbin`, `/bin` | the OS package with the same name (`_` may be `-`: `zabbix_agent2` - `zabbix-agent2`), if it is installed |
| `/snap/<name>/...` | the snap: `snap refresh <name>` |
| `/opt/<app>/...`, `/usr/local/bin/<x>` | the application `<app>` or `<x>` |
| `node_modules`, a lock file | the project: the root with `package.json` or the lock file |
| `site-packages` in a venv | the Python environment by its path |
| an unknown path | the path itself: the panel does not make up an application name |

- An opened task has a **What to update** block: the application, its binaries and paths. A package row shows which binaries contain it.
- The task deadline and urgency come from the most urgent finding of the application. **Accept risk** applies to the findings of this application.
- A module in two applications (for example, in k0s and kaskan-agent) is in both tasks: both have to be updated. A risk accepted in one task removes the finding from the other as well.
- Packages without a path in the SBOM and applications beyond ten per server go to the common task "Update application dependencies", where every package says where it lives.
- An image task shows the containers running on it and their compose project.
- One application on several servers (k0s on cluster nodes) is one line in "What to do" on the overview and in the report.

> [!NOTE]
> Commands in tasks are text for a person. The panel never runs them: review the command and run it yourself.

{related}
- [Waiting for a fix](#waiting)
- [Hand to AI](#ai-brief)

<a id="vulns"></a>
## Vulnerabilities

The CVE catalog, priorities P1-P4 and packages without a fix.

<a id="vuln-catalog"></a>
### CVE catalog

{keywords: cve, catalog, kev, epss, exploit, hot, nvd, osv, our assets with this vulnerability}

A local CVE database from public sources and what of it is on your assets.

{cards}
- {icon:database} **Sources** - CVE, NVD, OSV, KEV, EPSS
- {icon:filter} **Filter tiles** - present in our assets, KEV, exploit
- {icon:alert} **Hot** - fresh exploited vulnerabilities

The database updates in the background: the CVE list, NVD, OSV, CISA KEV, EPSS, public exploits, OS support periods.

- Search by CVE number, product or a word from the description.
- Filters by severity and period, sorting by date, CVSS or exploitation probability.
- A CVE page: scores, affected products, packages and fixed versions, exploits and **Our assets with this vulnerability**.

#### Tiles above the list

| Tile | What it shows |
|---|---|
| **Present in our assets** | CVEs in packages or images of your assets |
| {badge:critical Exploited (KEV)} | vulnerabilities from the CISA KEV catalog: already used in real attacks |
| **With a public exploit** | a ready exploit exists in Exploit-DB or Metasploit |
| **New in 24 hours** | appeared in the last 24 hours |

- **EPSS** is the estimated probability that a vulnerability gets exploited within the next 30 days.
- **Hot** is a block in [Events](#event-feed): fresh critical vulnerabilities in widely used software that are already exploited or have a public exploit. If such a CVE is on your assets, it shows at once and an alert is sent.

{related}
- [Priorities P1-P4](#priorities)
- [Events feed](#event-feed)

<a id="priorities"></a>
### Priorities P1-P4

{keywords: priority, p1, p2, p3, p4, urgent, cvss, epss, kev, engines, grype, trivy, osv, review}

The priority shows how urgently a package needs an update. Package vulnerabilities on servers and in images get one.

{cards}
- {icon:alert} **P1-P4** - rules and deadlines
- {icon:server} **Asset criticality** - shifts by one step
- {icon:search} **The "review" mark** - found by one engine

The panel matches the package list against the databases with three engines (OSV, Grype, Trivy) and sets the priority:

| Priority | When | Deadline |
|---|---|---|
| {badge:critical P1 urgent} | the vulnerability is in KEV, or there is an exploit and the package's service is exposed, or CVSS is 9 or more with EPSS of 30% or more | 48 hours |
| {badge:high P2} | CVSS 7 or more with an exploit or an exposed service, or EPSS of 10% or more | 7 days |
| {badge:medium P3} | other high and medium ones that have a fix | 30 days |
| {badge:low P4} | low ones and those the vendor has not fixed yet | as planned |

- A service counts as exposed when, according to the server, it listens on all interfaces.
- A critical asset moves the priority one step up, a low one one step down. Vulnerabilities in KEV and P4 without a fix do not shift.
- The **review** mark means that only one of the engines that could find the vulnerability found it: worth checking by hand. It is not set when the other engine does not check this package (Trivy - the kernel; OSV - Ubuntu packages after the end of standard support, Canonical publishes new CVEs for such releases only for Ubuntu Pro), nor for P4 without a fix: there is nothing to do about them, they are in the "Waiting for a fix" block.
- If an engine fails (say, Trivy cannot read the server SBOM), the server's findings are not closed by themselves: what was not checked does not count as fixed. The server page then shows a red **Matching is incomplete** line with the engine, the error and since when it fails, the asset list marks the server, the Overview counts such servers. If the failure lasts over 6 hours or 3 retries in a row, an **Incomplete matching** event comes, one per incident. An OS release still loading into OSV and a missing SBOM are not failures.

{related}
- [Fix deadlines](#deadlines)
- [Asset criticality](#criticality)
- [Waiting for a fix](#waiting)

<a id="waiting"></a>
### Waiting for a fix

{keywords: waiting for a fix, no fix, vendor, won't fix, deferred, third-party build, nginx.org, looks unneeded, fix available, fix_state, os release no longer supported, unpatched}

When the vendor has no fix yet, there is nothing to update to, and a deadline would be fake. Such vulnerabilities are P4 without a deadline.

{cards}
- {icon:clock} **Not a task** - no deadline, outside "Urgent" and SLA
- {icon:alert} **Exception** - KEV or exploit with an exposed service
- {icon:package} **What to do now** - unneeded package, close the service
- {icon:mail} **Fix available** - an event and a regular task

They are not in tasks, Urgent and Important, overdue or SLA. On the **Tasks** tab they are collected in a collapsed block at the bottom, **Waiting for a vendor fix · N CVE in M packages**.

#### When it is still a task

Only when it is dangerous: a vulnerability in KEV or with an exploit while the service is exposed. That task is called **No fix: limit access to ...**:

- block the service with a firewall or bind it to 127.0.0.1;
- turn it off if it is not needed.

#### What can be done right now

Hints next to the packages in the block:

| Hint | What to do |
|---|---|
| **Looks unneeded** | the package often sits on a server for nothing: check the dependencies and remove it yourself |
| **The service listens on all interfaces** | limit access with a firewall or bind it to 127.0.0.1, details in the [What the internet sees](#exposure) block |
| **The vendor will not fix** (won't fix, deferred) | a separate collapsed section: there is nothing to wait for, remove the package or accept the risk |
| **The OS release is no longer supported** | no fixes will come, upgrade the OS |
| **Third-party build: the distribution's decision does not apply** | the package is not from the distribution archive (nginx from nginx.org, sury.org, a PPA) and there is no upstream record for this version: check the advisory of whoever built the package. With an upstream record the panel decides by it: not affected - the finding is "not affected" (decided by CNA), affected - the upstream fixed version and a regular update task |

<details>
<summary>More: which packages count as unneeded</summary>

- qemu without libvirt or virtual machines.
- Build tools (binutils, gcc, make) and -dev/-devel headers when nothing builds kernel modules or packages here (dkms, akmods, kmod-*, akms).
- Firmware and CPU microcode on a virtual machine.
- busybox without initramfs-tools.
- telnet, ftp, rsh clients.

Hints are given for these distributions:

| Distribution | Commands |
|---|---|
| Debian and Ubuntu | `apt-cache rdepends --installed`, `apt purge` |
| RHEL and its derivatives: CentOS Stream, Rocky, Alma, Oracle Linux, Fedora, Amazon Linux | `rpm -q --whatrequires`, `dnf remove`; on RHEL 7 and Amazon Linux 2 - `yum remove` |
| Alpine | `apk info -r`, `apk del`, services with `rc-status` |

- On Alpine busybox itself is a system package and is never suggested, while busybox-extras (telnet, ftpd, httpd) is. The busybox vulnerability stays after that, only the separate copy with network programs goes away.
- SUSE and other distributions get no hints.
- The hint appears only if the removal takes away all packages the vulnerability belongs to, otherwise it would stay. busybox-extras is the exception.

</details>

> [!WARNING]
> The panel removes nothing: check the dependencies and decide yourself.

#### When a fix is out

- The package becomes a regular update task by itself.
- The panel sends a **Fix available** event - once per package and asset.

Where else these packages show:

- in reports - the "Waiting for a fix" section;
- in "Hand to AI" - the "Cannot update: mitigations" section;
- in the CSV export - the vendor status in the fix_state column.

{related}
- [Priorities P1-P4](#priorities)
- [Asset tasks](#tasks)
- [What the internet sees](#exposure)

<a id="ubuntu-fixes"></a>
### Ubuntu fixes

{keywords: ubuntu, backport, canonical, vex, not affected, fixed by ubuntu, dpkg, dist-packages, metapackage, coreutils}

Ubuntu often fixes a CVE with a patch in its own package revision and keeps the upstream version. The panel takes such Canonical decisions into account for the copy of a component that is actually installed on the server.

{cards}
- {icon:shieldCheck} **Fixed by Ubuntu** - a patch in the package revision
- {icon:package} **Component copies** - each has its own owner
- {icon:history} **Rollback** - the finding opens again

- Grype and Trivy match, for example, the system python3-jwt by its module version 2.10.1 and do not see the patch in revision 2.10.1-4ubuntu1.5.
- The agent finds the deb package that owns a file from the SBOM (it only reads dpkg file lists), and the panel checks the installed revision against Canonical's decision for the same release, source package and CVE: OSV Ubuntu and Canonical VEX.
- The finding leaves the active list with the status "not affected", and the card says "Fixed by Ubuntu · 26.04 LTS · package installed · fixed since · advisory" or why it does not apply.
- A copy of the same library inside an application (setuptools/_vendor, venv, pip) stays open with its own path: the decision for the system package does not carry over to it.
- Vulnerable, "needs evaluation", no file owner, no Canonical record - the finding stays open.
- A package rollback or a withdrawn advisory opens the finding again, the change and its reason are in the history.
- The agent checks the MD5 of the owning package's files against the dpkg md5sums (without running dpkg). If the package files on the server differ from the package, Canonical's decision does not apply to that copy: the finding stays open, and a manual "Fixed by the vendor" needs an explicit mark and is dropped when the files change again. For a snapshot from an older agent the card says "integrity not checked" and decisions work as before.
- For a Go binary the card shows the path, SHA-256 and the build data from the ELF: module, revision, clean or dirty build. This is agent information, not an attestation: the matching version does not change and the finding is not closed. "Fixed by the vendor" for a copy without a deb package is bound to the file SHA-256 and is dropped when it changes.
- When the finding's module is the main module of the binary with a pseudo-version (k0s and k3s embed containerd and runc this way), the panel asks proxy.golang.org which release tag the revision carries and checks the tag against the ranges of the same advisory: "revision 6f589cf13dc0 is tag v2.3.7, not affected by the advisory ranges". The answer is accepted only when the proxy speaks about the same commit. Only public modules with an advisory are queried: private module names do not leave the panel. This is reference information as well: the finding stays open, decide on a dirty build by hand with "Fixed by the vendor". To turn the queries off set `KASKAN_GOPROXY=off`, for your own proxy `KASKAN_GOPROXY=https://...`.
- Some Kubernetes CVEs have no code fix: a feature gate protects instead. For CVE-2025-1767 (gitRepo volumes) it is `GitRepoVolumeDriver` turned off, for CVE-2024-7598 (network policies during namespace deletion) it is `OrderedNamespaceDeletion` turned on. The card of a `k8s.io/kubernetes` finding shows a **Mitigation by configuration** block: from which version the gate is locked in the protective state (LockToDefault, no flag can change it), and where it is only protective by default and has to be checked in the kubelet, kube-apiserver and kube-controller-manager flags. A dirty build and an unparsable version stay under review. The finding is not closed: if protection by configuration is enough, accept the risk with a reason.

> [!NOTE]
> The panel server administrator turns the rule on with a command in the backend container, from the installation directory: `docker compose exec backend python -m app.match.ubuntu preview --asset N` shows what would change without changing statuses, `docker compose exec backend python -m app.match.ubuntu on` turns it on, `off` turns it off. It does not work in other containers: only the backend's database account may change the rule.

{related}
- [Priorities P1-P4](#priorities)
- [Waiting for a fix](#waiting)

<a id="scans"></a>
## Scans

Check kinds and profiles, the deep scan window, the queue.

<a id="scan-kinds"></a>
### Kinds and profiles

{keywords: scan, external scan, quick check, passive, standard, deep, profile, scan queue, scan tabs}

The **Scans** section is the queue and history of all checks. The kind sets what to check, the profile how deep.

{cards}
- {icon:radar} **Two kinds** - external scan and quick check
- {icon:gauge} **Three profiles** - passive, standard, deep
- {icon:list} **Job progress** - stages and changes in findings

- Tabs **All**, **Active** and **Failed**.
- Press a job to see its progress by stage, the scanner message and what changed in the findings.

#### Kinds

| Kind | What it checks |
|---|---|
| **External scan** | ports, services, HTTP, TLS and security findings |
| **Quick check** | DNS, common ports, banners, HTTP and TLS. Suits subnets |

#### Profiles

| Profile | What it does |
|---|---|
| {badge:ok Passive} | no direct requests to the asset: DNS records, PTR, and certificate transparency logs for domains. Always allowed. It does not cover individual addresses of a subnet |
| **Standard** | the usual active check. An external scan of a server covers ports 1-1024 and about 200 ports of databases, queues and management services (Puppet 8140, Salt 4505/4506, Consul 8500, Nomad 4646, Vault 8200, etcd 2379, Zabbix 10050/10051, Prometheus and exporters, Jenkins, Kubernetes, the Docker API) |
| {badge:high Deep} | external scan only: all TCP ports 1-65535 of a server (up to 4 addresses, at most 1000 connections per second, up to 25 minutes for the port scan), an extended list for a subnet, more TLS and HTTP endpoints, longer Nuclei runs. It puts more load on the asset, so it waits for the deep scan window |

{related}
- [The deep scan window](#deep-window)
- [The first check](#first-check)

<a id="deep-window"></a>
### The deep scan window

{keywords: window, night, 01:00-05:00, utc, run now, deep, maintenance window}

The scanner takes deep jobs only within the window, 01:00-05:00 UTC by default.

{cards}
- {icon:clock} **Window** - set by an administrator
- {icon:radar} **Run now** - without waiting for the window

- Other checks run as usual.
- An administrator sets the window in **Settings → System → Advanced**. It may cross midnight.
- When starting a deep scan by hand, an administrator chooses **Now** (the default) or **In the night window**. An operator does not see this choice: their deep scan waits for the window.
- An administrator can start a waiting job at once with **Run now** on its page.
- A scheduled deep scan always waits for the window.
- A run outside the window is recorded in the audit log.

{related}
- [Kinds and profiles](#scan-kinds)
- [Agent and external checks](#agent-and-external)

<a id="scan-queue"></a>
### Queue and stopping

{keywords: cancel, stop all, resume, pause scans, refused}

Who can cancel a check and how to stop all scans at once.

{cards}
- {icon:pause} **Stop all** - the queue is cancelled, schedules wait
- {icon:list} **One check** - per asset at a time

- Operators and administrators can cancel a job that is queued or running.
- The scanner runs several jobs at the same time, 2 by default. An administrator sets how many in **Settings → System → Advanced → Concurrent scans** (1 to 5). The scanner picks up a new value at once, without a restart.
- Only one check runs on an asset at a time: a second job of the same asset waits until the first one ends.
- If an address may not be checked, the job is refused with a reason (see [Why was a check refused](#faq-refused)).

#### Stop all

If a check disturbs a service, an administrator presses **Stop all**:

- the queue is cancelled, running jobs are interrupted;
- new ones are not queued, schedules wait.

**Resume** lifts the pause.

{related}
- [Check now](#check-now)

<a id="events"></a>
## Notifications

The events feed, what to send and when, delivery channels.

<a id="event-feed"></a>
### Events feed

{keywords: events, feed, hot, cve radar, watch list, mark all as read, hide}

The **Events** section is the feed of what happened on your assets and in the vulnerability world.

{cards}
- {icon:activity} **Feed** - filters by kind and severity
- {icon:alert} **Hot** - exploited vulnerabilities
- {icon:radar} **CVE radar** - your own terms, up to 200

The feed has new findings, opened and closed ports, new services, package vulnerabilities, hardening drops, the CVE radar, additions to KEV, new subdomains, new cluster applications, domain expiry, backup status and hot vulnerabilities.

- Filters by kind and severity, **Mark all as read**.
- The number of new events shows on the menu item.

#### Hot and the CVE radar

- **Hot** - fresh critical vulnerabilities that are already exploited. **Hide for your account** removes a row for you only.
- **Watch list** (CVE radar) - terms such as `nginx` or a vendor name. The panel reports fresh CVEs from the last two weeks that mention a term. Operators and administrators add terms, up to 200.

{related}
- [What to send](#notify-what)
- [CVE catalog](#vuln-catalog)

<a id="delivery"></a>
### Immediately or in a digest

{keywords: delivery mode, digest, summary, immediately, urgent immediately, digest hour}

A channel has three modes: what goes at once and what in a daily digest.

{cards}
- {icon:mail} **Three modes** - urgent at once by default
- {icon:list} **Batches** - the same event in one message

An administrator sets up channels in **Settings → Notifications**.

| Mode | What arrives |
|---|---|
| **Urgent immediately, the rest in a digest** (default) | at once - high and critical events, the rest in a daily digest at the chosen hour (UTC) |
| **Immediately** | every event at or above the chosen severity |
| **Daily digest** | everything in the digest only |

Urgent: critical and high findings, P1/P2 vulnerabilities, KEV and hot vulnerabilities on your assets, a risky service exposed.

- An empty digest is not sent.
- The same event on several assets arrives as one message, and a stream of events as one batch.
- Events below the display threshold and of paused assets are never sent (see [What to show](#show)).

{related}
- [What to send](#notify-what)
- [Channels](#channels)

<a id="notify-what"></a>
### What to send

{keywords: what to send, event kinds, quick presets, urgent only, recommended, channel threshold, kev, below the threshold}

In the channel form, the **What to send** section picks event kinds, the severity threshold and KEV.

{cards}
- {icon:grid} **Three groups** - my assets, vulnerability world, panel
- {icon:check} **Quick presets** - in one click
- {icon:filter} **Channel threshold** - nothing below it is sent
- {icon:shieldAlert} **KEV** - only for your assets by default

#### Kind groups

Each kind has a one-line explanation.

| Group | Kinds |
|---|---|
| **On my assets** | new scan findings, package vulnerabilities, fix available, opened and closed ports, new services, hardening drops, new subdomains, new cluster applications, domain expiry |
| **New in the vulnerability world** | hot, KEV, CVE radar |
| **Panel** | database backup |

#### Quick presets

They set the boxes and the threshold in one click.

| Preset | What it includes |
|---|---|
| **Urgent only** | high and critical events on assets, hot, KEV on your assets only, a failed backup |
| **Recommended** (for a new channel) | every kind from medium severity, KEV on your assets only |
| **All** | every kind at any severity, every new KEV entry included |

#### Threshold and KEV

- **Send events of at least this severity** is the channel threshold: an event below it is sent neither at once nor in the digest. Kinds that never reach the threshold (closed ports, new subdomains) are marked "below the threshold".
- **KEV**: **only if the CVE is on my assets** (default), **every new KEV entry** or **do not send**. The KEV catalog gets vulnerabilities every day in software you may not run.
- Hot is sent only for CVEs on your assets, the CVE radar only for the words of the watch list. They have no separate choice.

The channel list shows a short summary under the name: the preset name or what is chosen. A long list is collapsed.

{related}
- [Immediately or in a digest](#delivery)
- [Channels](#channels)
- [What to show](#show)

<a id="channels"></a>
### Channels

{keywords: telegram, email, smtp, webhook, hmac, x-kaskan-signature, chat_id, botfather, telegram proxy, test}

Where the panel delivers alerts: Telegram, email or a webhook.

{cards}
- {icon:mail} **Telegram and Email** - a bot or SMTP
- {icon:plug} **Webhook** - signed with HMAC
- {icon:proxy} **Your own API address** - when Telegram is blocked

| Channel | What to enter |
|---|---|
| **Telegram** | a bot token from @BotFather and a chat_id. You do not have to look up the chat_id: send `/start` to the bot and press **Find chat** |
| **Email** | SMTP server, encryption, sender and recipients |
| **Webhook** | an http(s) address. With a secret set, the panel signs the body with HMAC-SHA256 in the `X-Kaskan-Signature` header |

The **Test** button sends a test message, and the log shows what was sent and when.

<a id="telegram-proxy"></a>
#### Your own Telegram API address

If Telegram is not reachable directly, set **Telegram API address** in the channel to your proxy, for example `https://tg-proxy.example.invalid`. Empty means api.telegram.org.

> [!WARNING]
> The bot token is sent to this address. Use only your own trusted proxy over https.

{related}
- [What to send](#notify-what)

<a id="reports"></a>
## Reports

The report builder, formats, a file for an AI agent and the CI check.

<a id="report-builder"></a>
### Report builder

{keywords: report, for management, for operations, for the auditor, html, csv, json, sarif, pdf, sections, period, export}

Choices on the left, a preview of the first page with current numbers on the right. Any user can build a report.

{cards}
- {icon:report} **Audience** - management, operations, auditor
- {icon:list} **Sections** - summary, tasks, passports, appendix
- {icon:package} **Formats** - HTML, CSV, JSON, SARIF, for AI

#### Audience

| Audience | What is included |
|---|---|
| **For management** | a summary and a short passport of each asset, no commands |
| **For the operations team** | the same plus tasks with fix commands |
| **For the auditor** | all of that plus fixes in the period, accepted risks and exceptions |

#### Sections and scope

- Sections: summary (verdict, score, the month in brief, assets), what to do and by when, asset passports, a technical appendix with tasks and findings, fixes in the period, accepted risks and exceptions.
- The report speaks in tasks to fix, like the [Tasks](#tasks) tab: "What to do and by when" lists numbered tasks with what is inside, how to do it and a command (for OS packages and images), where and by when; one action on several assets is one row. The asset row shows "3 tasks" with the P1/P2 vulnerability count in small print. In the passport and the appendix the parts of a task (packages, CVEs, commands) are inside it, tasks below the "to fix" level come after.
- Audience and sections apply to the HTML report.
- Scope: all assets, a group or one asset, for 30 days, 90 days or a year.

> [!NOTE]
> Findings hidden by a display threshold or a pause are not included. The report says so.

#### Formats

| Format | What for |
|---|---|
| **HTML** | a single file that opens offline and prints to PDF |
| **CSV** | a table of findings, cell formulas are neutralized |
| **JSON** | for scripts, the same fields as the API |
| **SARIF** | for code analysis tools (SARIF 2.1.0) |
| **For AI (Markdown)** | a task for an AI agent, see [Hand to AI](#ai-brief) |

{related}
- [Hand to AI](#ai-brief)
- [API and CI](#report-api)

<a id="ai-brief"></a>
### Hand to AI

{keywords: ai, llm, markdown, claude code, codex, ai agent, md, copy to clipboard, redacted}

An `.md` file for an AI agent with server access (Claude Code, Codex and the like) so it fixes the issues.

{cards}
- {icon:report} **Where to get it** - the asset page or Reports
- {icon:list} **What is inside** - rules, passport, tasks
- {icon:lock} **No secrets** - passwords and tokens are cut out

#### Where to get it

- On the asset page - the **Hand to AI** button next to **Report**: **Download .md** or **Copy to clipboard**.
  If the asset has no tasks, there is no button: there is nothing to hand over.
- On the **Reports** page - the **For AI (Markdown)** format for one asset, a group or all assets.

#### What is inside

1. YAML at the top for automation: the number of tasks to fix (`fix_tasks`), the plan by tasks (`plan`) and the steps by priority.
2. Rules for the agent: no reboots or restarts without a human, back up a config before editing it, one step at a time with a check, leave accepted risks alone, never disable checks to get a "green" report, report on every step at the end.
3. The asset passport: address, OS and kernels, collection method, containers with images, exposed ports.
4. The plan by tasks to fix, as on the **Tasks** tab: "1. Update OS packages and reboot: Linux kernel, OS packages: 12 - steps 1-2". The vulnerability count is for reference.
5. P1-P4 steps in the order of the tasks - the groups of the **Tasks** tab: what is wrong (packages "from -> to", CVEs, KEV), why it matters, a fix command and a verification command, whether a reboot or a restart is needed. P4 - one line each.
6. Excluded: accepted risks, false positives and anything hidden by the display threshold - only a count and a "do not touch" list.

> [!NOTE]
> The file has no secrets: asset notes and container env are not taken, passwords and tokens in finding strings become `[REDACTED]`. Strings from scanned systems are marked as data, not instructions.

The file is limited to ~70 KB to fit a model context. For a group, assets go by decreasing urgency, and what did not fit is listed at the end.

#### How to use it

1. Give the file to the agent. An example request: `Fix the issues from kaskan-server-1.md. Follow its rules: reboots and service restarts only after my confirmation. Report on every step at the end.`
2. After the fixes press **Check now** on the asset page or wait for the agent collection.
3. Fixed tasks close by themselves.

{related}
- [Asset tasks](#tasks)
- [Report builder](#report-builder)

<a id="report-api"></a>
### API and CI

{keywords: api, curl, kaskan_token, token, ci, sbom, cyclonedx, spdx, 409, integrations, pipeline}

How to download reports from a script and stop a build with vulnerabilities.

{cards}
- {icon:terminal} **API link** - a ready curl command
- {icon:shieldCheck} **CI check** - 200, 409, 202 or 502

#### API link

**API link** gives a `curl` command that downloads the same report from a script. It needs an API token with the "Read" permission in the `KASKAN_TOKEN` variable (issued in **Settings → API tokens**).

#### Build check in CI

A build sends an image SBOM (CycloneDX or SPDX in JSON), and the panel answers (`curl --fail-with-body` fails the step on any code but 200 and 202):

| Response | Meaning |
|---|---|
| {badge:ok 200} | OK to deploy |
| {badge:critical 409} | stop: there are vulnerabilities of the set priority |
| {badge:muted 202} | still checking |
| {badge:high 502} | could not check: Grype or Trivy failed and the other engine found nothing of the set priority. No verdict is given on incomplete data and the build does not pass (the answer has `error` and a partial `result`) |

A token with the "CI" permission is required. The ready command is in the **Integrations** block.

{related}
- [Personal settings](#settings-personal)

<a id="settings"></a>
## Settings and access

Personal settings, panel settings, roles and permissions.

<a id="settings-personal"></a>
### Personal settings

{keywords: gear, profile, password, 2fa, two-factor, sessions, api tokens, read, ci, theme, language, sign-out when idle, page width}

The gear menu in the top right: settings, the [interface view](#ui-mode) (full or simple), theme, language, sign-out when idle and page width (narrow, medium or the full window - for wide monitors). Theme, language and width are kept in this browser.

{cards}
- {icon:key} **Profile** - password, 2FA, sessions
- {icon:terminal} **API tokens** - for scripts and CI

Administrators also see what needs attention in the gear menu.

#### Profile and security

- Change the password, two-factor authentication (2FA) with an authenticator app, active sessions and ending them.
- Turn 2FA on: the code is asked at sign-in and before sensitive actions.

#### API tokens

| Permission | What it gives |
|---|---|
| **Read** | reports, exports, assets, findings, vulnerabilities and events, read only |
| **CI** | submitting an SBOM for checking |

- A token is shown once.
- Tokens are revoked automatically when the owner gets a new password or role, the account is disabled or 2FA is reset.

{related}
- [Roles and permissions](#roles)
- [API and CI](#report-api)

<a id="ui-mode"></a>
### Interface view

{keywords: interface view, simple view, full view, simplify, security engineer, beginner, student}

There are two interface views: **full** - for security engineers, with every section and detail, and **simple** - for people who need the essentials: what is wrong and what to do.

{cards}
- {icon:shieldAlert} **Full** - every section and detail
- {icon:list} **Simple** - what is wrong and what to do

- To switch: the gear menu ("Interface view") or "Profile and security". In the simple view the header shows a "Simple view → full" chip: one click brings the full view back.
- The view is stored in the account on the server and is the same on every device. Administrators set the view of other users and the view for new users under "Users". Existing users never have their view changed for them.
- The view only changes what is shown. Permissions come from the role: the simple view neither grants nor removes access.

What the simple view changes:

| Where | What is shown | What is hidden or collapsed |
|---|---|---|
| Menu | Overview, assets, findings, reports | vulnerabilities, scans, events, the scan queue in the header (sections still open by link, with a notice) |
| Overview | score and verdict, "What to do" (urgent and important), four tiles, risk by asset | priority counters, the per-asset table, the second task list, the CVE table |
| Asset card | overview, tasks, settings | packages, hardening, containers, snapshot, history - behind "For specialists"; ports and data collection collapsed |
| Finding | what to do, how dangerous in plain words | CVSS, EPSS, KEV, details, evidence and links - under "Details for specialists" |
| Settings | profile, notifications, users | everything else, with the same permissions, in the collapsed "Advanced" group |

{related}
- [Personal settings](#settings-personal)
- [Roles and permissions](#roles)

<a id="settings-panel"></a>
### Panel settings

{keywords: system, panel errors, backups, data retention, notifications, branding, logo, vulnerability sources, collector, what to show}

What administrators and operators set up: panel state, retention, branding, sources.

{cards}
- {icon:activity} **System** - the state of the panel's parts
- {icon:database} **Backups and retention** - how much and where
- {icon:camera} **Branding** - name and logo
- {icon:filter} **What to show** - the default threshold

#### Administrator

| Section | What is there |
|---|---|
| **System** | the state of the panel's parts: database, queue and scanner, vulnerability sources, server collection, backups, notification channels. The **Advanced** block holds manual scope rules and the deep scan window |
| **Panel errors** | failures of the panel itself, not of the systems it checks. Identical errors fold into one row with a counter. An error can be copied for a ticket and marked resolved |
| **Backups** | when the last database backup ran, the files and the off-site copy, how to check and restore. The panel raises an alert when there has been no successful backup for a long time |
| **Data retention** | how long to keep finished jobs, finding history, events, old server snapshots and fixed findings |
| **Notifications** | delivery channels (see [Channels](#channels)) |
| **Branding** | the organization name in the browser tab and the logo in the header, on the sign-in page and in HTML reports |
| **Probe nodes** | machines with another address that check the servers' TCP ports (see [Probe nodes](#probe-nodes)): add a node, the install command, whether it is online, delete |

> [!WARNING]
> Data retention: old records are deleted once a night. They can only be brought back from a backup.

#### Operator and administrator

| Section | What is there |
|---|---|
| **What to show** | the default display threshold (set by an administrator) and all own values of groups and assets: edit, remove, set a group threshold (see [What to show](#show)) |
| **Vulnerability sources** | where CVE data comes from and when each source last updated. An administrator can update a source right away |
| **Collector** | signed `kaskan-agent` builds, the panel's public SSH key and the panel address for `from=` in that key |

The `from=` address is set by an administrator: even a leaked key will not work from another address.

#### Access (administrator)

- **Users and roles** - add a user with a temporary password, change the role, reset the password or 2FA, disable or delete.
- **Audit log** - who did what and when: sign-ins and changes to assets, statuses, users and settings.

{related}
- [Roles and permissions](#roles)
- [What to show](#show)

<a id="roles"></a>
### Roles and permissions

{keywords: role, viewer, operator, administrator, permissions, access, password confirmation, rbac}

Three roles: a viewer looks, an operator works with assets, an administrator runs the panel.

{cards}
- {icon:search} **Viewer** - read only
- {icon:gear} **Operator** - assets, checks, statuses
- {icon:shieldCheck} **Administrator** - everything, access included

| What you can do | Viewer | Operator | Administrator |
|---|---|---|---|
| view assets, findings, vulnerabilities, scans, events, reports | yes | yes | yes |
| own API tokens and profile | yes | yes | yes |
| add, edit and delete assets and groups | - | yes | yes |
| start and cancel checks, manage schedules | - | yes | yes |
| display threshold and pause of assets and groups | - | yes | yes |
| finding statuses, accepting hardening deviations | - | yes | yes |
| upload collector reports, collect data now | - | yes | yes |
| watch list | - | yes | yes |
| approve active scans | - | - | yes |
| connect servers and clusters | - | - | yes |
| notification channels, stopping all scans | - | - | yes |
| users, audit log, panel settings | - | - | yes |

- Active scans of an operator's new assets wait for an administrator's approval.
- Sensitive actions (such as managing users) ask for the password again. The confirmation lasts 10 minutes.

{related}
- [Approval of active scans](#active-scans)
- [Panel settings](#settings-panel)

<a id="security"></a>
## Security

Why the panel cannot harm the systems it checks.

<a id="security-principles"></a>
### How protection works

{keywords: security, read only, untrusted input, cluster secrets, env, passive, active, intrusive templates}

The panel changes nothing on the systems it checks. Below is how that is ensured.

{cards}
- {icon:shieldCheck} **Only looks** - runs no commands
- {icon:plug} **Collector reads** - accepts no commands
- {icon:lock} **Secrets** - values are not stored
- {icon:alert} **Scan data** - untrusted input

| Principle | How it works |
|---|---|
| {icon:shieldCheck} **The panel changes nothing** | it runs no commands and installs nothing without you: an administrator installs the collector with a command they run on the server themselves |
| {icon:plug} **The collector only reads** | package versions, SSH settings, users, the firewall, open ports and the SBOM. SSH keys - as fingerprints only. It accepts no commands: it only asks whether it is time to collect |
| {icon:refresh} **It updates only itself** | and only to a build signed with the release key (see [Agent updates](#agent-update)) |
| {icon:key} **The install does not have to trust the panel** | the installer from the release checks builds with built-in keys and accepts no key from the panel (see [How to verify the installer](#verify-installer)) |
| {icon:lock} **Cluster secrets are not stored** | values of pod environment variables are not kept. A password or token in a pod spec raises the finding "Secret in a plain environment variable" with the variable name, without the value |
| {icon:terminal} **Commands in tasks are text for a person** | the panel shows what to run but never runs it. Review the command and run it yourself |
| {icon:globe} **Passive checks** | public sources (DNS, certificate transparency logs, domain registries), they never reach the asset, so they are always allowed |
| {icon:radar} **Active checks** | scan ports, open pages, check TLS and SSH. Intrusive templates that could change something are excluded. Only for approved assets, special-purpose addresses - never |
| {icon:alert} **Scan data is untrusted input** | everything that comes from the checked systems is shown as text |

{related}
- [Approval of active scans](#active-scans)
- [Network containment](#egress)
- [Panel self-check](#selfcheck)

<a id="requirements"></a>
## System requirements

How many resources the panel needs and what network access.

<a id="sizing"></a>
### Resources

{keywords: cpu, ram, memory, disk, ssd, vcpu, 100 servers, space, check duration, kaskan_mem, sizing}

The figures were measured on a production panel with 2 vCPU and 8 GB of memory, 5 assets.

{cards}
- {icon:server} **Minimum** - 2 vCPU, 4 GB, 30 GB
- {icon:database} **Disk** - what takes space
- {icon:clock} **Time** - how long checks take
- {icon:grid} **100 servers** - how to plan

| | Minimum | Recommended |
|---|---|---|
| Assets | up to 20 | up to 100 |
| CPU | 2 vCPU | 4 vCPU |
| RAM | 4 GB | 8 GB |
| SSD disk | 30 GB | 60-80 GB |
| OS | Linux x86_64 with Docker and Compose v2 | the same |

#### What takes space

| What | How much |
|---|---|
| Images | about 1.8 GB: backend 0.7, scanner 0.55, postgres 0.45, frontend 0.1 |
| Trivy and Grype databases (the `vulndb` volume) | about 10 GB |
| Vulnerability catalog in PostgreSQL (CVE, OSV, KEV, EPSS) | 1.5-2 GB, hardly depends on the number of servers |
| Each server | about 8 thousand package findings on average, 15-25 MB in the database with history and the latest snapshots |
| Backups | as many copies as you keep; one copy is about 150 MB now |

#### Memory

At rest all services together use about 0.8 GB. Peaks:

| Service | Peak |
|---|---|
| matcher (Grype and Trivy) | up to 3 GB |
| feeds while loading OSV and NVD | up to 2 GB |
| scanner with Nuclei | up to 1 GB per concurrent check, the default limit of 3 GB covers 2 checks |

The peaks rarely coincide. Limits: `KASKAN_MEM_MATCHER`, `KASKAN_MEM_FEEDS`, `KASKAN_MEM_SCANNER`, `KASKAN_MEM_BACKEND` and `KASKAN_MEM_DB` (PostgreSQL, 2 GB by default).

#### Check duration

| Check | Time |
|---|---|
| standard external scan of one server | 7-9 minutes |
| deep | 10-20 minutes, in the deep scan window: the all-ports scan takes 1-4 minutes per address |
| passive | seconds |
| matching the packages of one snapshot | up to a minute of CPU time, again only when the packages change |

- Collection from a server (SSH or agent) loads the server itself, not the panel.
- The scanner runs several checks at the same time: 2 by default, up to 5 (**Concurrent scans** in the settings). Two checks of the same asset never run at once.

#### Example: 100 servers

- Package collection by agent or over SSH twice a day: the panel copes with 4 vCPU and 8 GB.
- A standard external scan of all 100 servers takes about 12-15 hours of scanner work when checks run one by one; with two at a time, about half as long.
- So: standard external scans weekly (about 1.5-2 hours a day), passive ones daily, deep ones selectively in the night window. About 25 deep scans fit into the 01:00-05:00 window.
- If you need more, raise the number of concurrent scans (up to 5) together with the scanner memory limit `KASKAN_MEM_SCANNER`.

{related}
- [Network and containment](#network)

<a id="network"></a>
### Network and containment

{keywords: network, internet, egress, firewall, egress-firewall, containment, isolation, docker, bridge, egress-allow, private networks}

Where the panel needs access and how to limit services' egress with host rules.

{cards}
- {icon:network} **Access** - sources, Telegram, agents, SSH
- {icon:shield} **Containment** - each service in its own Docker network
- {icon:lock} **Host rules** - the panel cannot change them

#### What access is needed

- The panel - internet access for vulnerability sources: CVE, NVD, OSV, KEV, EPSS, the Trivy and Grype databases.
- For Telegram - access to api.telegram.org or your own proxy.
- Servers with the agent - HTTPS access to the panel.
- For SSH collection - SSH access from the panel to the servers.

<a id="egress"></a>
#### Network containment

Every service that needs to reach out runs in its own Docker network with a fixed bridge name:

| Service | Bridge |
|---|---|
| scanner | `kaskan-scan` |
| vulnerability sources | `kaskan-feeds` |
| notifications | `kaskan-notify` |
| backend (ownership verification only) | `kaskan-api` |
| frontend | `kaskan-web` |

The database, the matcher and the links between services have no way out at all. Their internal bridges (`kaskan-db`, `kaskan-sapi`, `kaskan-app`) are closed to the host itself by the same rules.

> [!WARNING]
> The scanner keeps the scan scope in its own process, and a compromised container would ignore it. So egress is limited on the host, with rules the panel cannot change.

#### Install the rules

root sets them up from the install directory:

1. `ops/egress-firewall.sh --check` - what will be closed, which resolvers and Docker networks were found.
2. Put the internal networks you scan or send notifications to into `/etc/kaskan/egress-allow.conf`, one network per line: `scanner 10.20.30.0/24`, `notifier 10.0.0.25/32`. The file is owned by root. These lines open forwarding from the containers only: the panel host itself stays closed even if its address is inside the network. A service on the host itself (a published port, a local SMTP server) needs a separate line with the `<role>-host` role: `scanner-host 10.20.30.5/32`.
3. `ops/egress-firewall.sh --install` - the script is copied to `/usr/local/sbin`, the `kaskan-egress-firewall.service` unit applies the rules before Docker starts and again after every Docker start. Run it again after every panel upgrade: the unit and the timer run that copy, and `--check` exits with code 4 while it is outdated.
4. After editing the file: `systemctl restart kaskan-egress-firewall`.

#### What is closed after that

- Closed: private networks, CGNAT, cloud metadata (169.254.169.254), the host itself, other containers' networks and IPv6.
- Open: public addresses and DNS to the host's resolvers. The frontend opens no connections of its own.
- Refusals show in the kernel log: `journalctl -k | grep kaskan-egress`.
- "Allow internal addresses" in the panel works only for networks opened in the file.
- The rules touch only Kaskan's bridges, never other containers on the host.
- To take them off: `ops/egress-firewall.sh --uninstall`.

#### Scanner self-check

At start and every 6 hours the scanner tries to open a connection to cloud metadata (169.254.169.254:80) and to its network gateway (the host, port 9), sending no data. If the connection succeeds or the port answers with a refusal, its bridge has no rules: **Panel errors** gets an "egress firewall is not active" entry. The scanner configures nothing on the host.

#### Scanner exceptions

- The MTA-STS policy (`https://mta-sts.<domain>/.well-known/mta-sts.txt`) - one GET, only if the domain published an `_mta-sts` record itself. The `mta-sts.` host may not be an asset: it is a public file every mail server reads. Public addresses only, no redirects.
- IPv6 is off in the scanner network. The scanner skips AAAA addresses and says so in the job, their earlier findings are not closed. An IPv6-only asset cannot be checked by the external scan.

{related}
- [Resources](#sizing)
- [Security](#security)
