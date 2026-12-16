package main

import (
	"context"
	"fmt"
	"os"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  kaskan-agent collect (--stdout | --out FILE | --upload URL) [--mode M] [--timeout 10m]
  kaskan-agent agent [--config C:\ProgramData\Kaskan\agent.conf]   (as the kaskan-agent service or in a console)
  kaskan-agent install --panel https://PANEL [--verify] [--allow-downgrade]   (as administrator; the token is asked for)
  kaskan-agent uninstall
  kaskan-agent update [--auto] [--panel URL] [--config C:\ProgramData\Kaskan\agent.conf]   (as administrator)
  kaskan-agent auto-update on|off|status [--config C:\ProgramData\Kaskan\agent.conf]
  kaskan-agent update-task install|remove   (as administrator)
  kaskan-agent version

install and uninstall are for Windows Server 2008 R2 SP1 - 2012 R2 (the build for them); Windows Server 2016
and later use install.ps1 from the panel. Self-update: the kaskan-agent-update task (SYSTEM, every 6 hours)
runs "update --auto"; the installers set it up.`)
}

// Команды Linux, которых на Windows нет: узел проверки, помощник кластера.

func cmdCluster(_ context.Context, _ []string) int { return unsupported("cluster") }

func cmdProbe(_ context.Context, _ []string) int { return unsupported("probe") }

func unsupported(cmd string) int {
	fmt.Fprintf(os.Stderr, "kaskan-agent: %q is not available on Windows\n", cmd)
	return 2
}
