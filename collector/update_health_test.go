//go:build linux

package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSystemdServiceWaitHealthyExecutorStartup(t *testing.T) {
	const (
		executor = "/usr/lib/systemd/systemd-executor"
		agent    = "/usr/local/libexec/kaskan/kaskan-agent"
		other    = "/usr/bin/sleep"
		window   = 30 * time.Millisecond
	)
	tests := []struct {
		name       string
		firstExe   string
		nextExe    string
		restart    bool
		readError  error
		wantError  string
		wantChecks int
	}{
		{name: "transient executor", firstExe: executor, nextExe: agent, wantChecks: 2},
		{name: "persistent executor", firstExe: executor, nextExe: executor, wantError: "service runs " + executor, wantChecks: 2},
		{name: "unexpected executable", firstExe: other, wantError: "service runs " + other, wantChecks: 1},
		{name: "executor starts wrong executable", firstExe: executor, nextExe: other, wantError: "service runs " + other, wantChecks: 2},
		{name: "restart during startup", firstExe: executor, nextExe: agent, restart: true, wantError: "service restarted", wantChecks: 1},
		{name: "executor cannot be verified", firstExe: executor, readError: os.ErrPermission, wantError: "cannot confirm service executable after systemd-executor", wantChecks: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			shows := 0
			show := func() (map[string]string, error) {
				shows++
				restarts := "5"
				if tt.restart && shows > 1 {
					restarts = "6"
				}
				return map[string]string{
					"ActiveState": "active", "SubState": "running",
					"MainPID": "321", "NRestarts": restarts,
				}, nil
			}
			reads := 0
			var confirmed time.Time
			readlink := func(path string) (string, error) {
				if path != "/proc/321/exe" {
					t.Fatalf("read link for wrong PID: %s", path)
				}
				reads++
				if reads == 1 {
					return tt.firstExe, nil
				}
				if tt.nextExe == agent {
					confirmed = time.Now()
				}
				return tt.nextExe, tt.readError
			}

			err := (systemdService{bin: agent}).waitHealthy(ctx, window, show, readlink)
			if tt.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
				if confirmed.IsZero() || time.Since(confirmed) < window || shows < 3 {
					t.Fatal("health monitoring did not run for the full window after exec")
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("wanted %q, got %v", tt.wantError, err)
			}
			if reads < tt.wantChecks || (tt.wantChecks == 1 && reads != 1) {
				t.Fatalf("unexpected number of executable checks: %d", reads)
			}
		})
	}
}
