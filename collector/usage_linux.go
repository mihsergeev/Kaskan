//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  kaskan-agent collect (--stdout | --out FILE | --upload URL) [--mode M] [--timeout 10m] [--no-sbom]
  kaskan-agent agent --config /etc/kaskan/agent.conf
  kaskan-agent cluster [--secret-dir /etc/kaskan] [--timeout 10m]
  kaskan-agent probe --config /etc/kaskan/probe-NAME.conf
  kaskan-agent update [--auto] [--panel URL] [--config /etc/kaskan/agent.conf | --config-glob '/etc/kaskan/probe*.conf']
  kaskan-agent auto-update on|off|status [--config /etc/kaskan/agent.conf]
  kaskan-agent version`)
}

// install и uninstall - установка самим exe на Windows; на Linux ставит install.sh панели
func cmdInstall(_ context.Context, _ []string) int { return windowsOnly("install") }

func cmdUninstall(_ context.Context, _ []string) int { return windowsOnly("uninstall") }

// update-task - задача планировщика Windows; на Linux самообновление запускает таймер systemd install.sh
func cmdUpdateTask(_ []string) int { return windowsOnly("update-task") }

func windowsOnly(cmd string) int {
	fmt.Fprintf(os.Stderr, "kaskan-agent: %q is for Windows; on Linux use install.sh from the panel\n", cmd)
	return 2
}
