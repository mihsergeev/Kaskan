//go:build linux

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// Ответы API Docker - синтетические.

func TestImageRepo(t *testing.T) {
	for in, want := range map[string]string{
		"wollomatic/socket-proxy:1.13.1":                      "wollomatic/socket-proxy",
		"docker.io/Tecnativa/docker-socket-proxy@sha256:0123": "tecnativa/docker-socket-proxy",
		"ghcr.io/wollomatic/socket-proxy:1@sha256:abcd":       "ghcr.io/wollomatic/socket-proxy",
		"registry.example.invalid:5000/socket-proxy":          "registry.example.invalid:5000/socket-proxy",
		"lscr.io/linuxserver/socket-proxy":                    "lscr.io/linuxserver/socket-proxy",
	} {
		if got := imageRepo(in); got != want {
			t.Errorf("imageRepo(%q) = %q, want %q", in, got, want)
		}
	}
	if socketProxyKind("example.invalid/wollomatic/socket-proxy:1") != "" {
		t.Fatal("foreign registry copy taken for a known proxy")
	}
}

func TestWollomaticArgs(t *testing.T) {
	got := wollomaticArgs([]string{
		"-loglevel=debug", "-listenip=0.0.0.0", "-allowfrom=caddy", "-allowHEAD=/_ping",
		`-allowGET=/(v[0-9]+\.[0-9]+/)?(_ping|version|info|events|containers/json)`,
		"--allowpost", "/containers/create", "-allowhealthcheck", "-allowPUT=/x", "-loglevel", "info",
		"positional", "--", "-allowDELETE=.*",
	})
	// чужой bool-флаг (-allowhealthcheck) не забирает следующий флаг фильтра, разбор
	// идет до конца: лишний флаг записи безопаснее пропущенного
	want := "listenip=0.0.0.0|allowfrom=caddy|allowHEAD=/_ping|" +
		`allowGET=/(v[0-9]+\.[0-9]+/)?(_ping|version|info|events|containers/json)|allowPOST=/containers/create|` +
		"allowPUT=/x|allowDELETE=.*"
	if strings.Join(got, "|") != want {
		t.Fatalf("args:\n%s\nwant\n%s", strings.Join(got, "|"), want)
	}
	long := wollomaticArgs([]string{"-allowGET=" + strings.Repeat("a", 1000)})
	if len(long) != 1 || len(long[0]) != len("allowGET=")+maxProxyValue {
		t.Fatalf("value not clipped: %d", len(long[0]))
	}
}

const proxyInspectJSON = `{"Id":"5a1c2b3a5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70","Name":"/docker-api",
"Image":"sha256:def456","Args":["-listenip=0.0.0.0","-allowfrom=caddy","-allowGET=/_ping"],
"State":{"Status":"running","Running":true},
"Config":{"Image":"wollomatic/socket-proxy:1.13.1","User":"65534:988",
"Env":["PATH=/usr/bin","SP_ALLOW_HEAD=/_ping","DB_PASSWORD=synthetic-secret"]},
"HostConfig":{"CapDrop":["ALL"],"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges:true"]},
"Mounts":[{"Type":"bind","Source":"/var/run/docker.sock","Destination":"/var/run/docker.sock","RW":false}],
"NetworkSettings":{"Ports":{},"Networks":{"docker-api":{},"app_default":{}}}}`

func TestSocketProxyInspect(t *testing.T) {
	var doc inspectDoc
	if err := json.Unmarshal([]byte(proxyInspectJSON), &doc); err != nil {
		t.Fatal(err)
	}
	c := containerFromInspect(doc)
	if strings.Join(c.CapDrop, ",") != "ALL" || len(c.Ports) != 0 {
		t.Fatalf("cap_drop/ports: %+v", c)
	}
	if len(c.Networks) != 2 || c.Networks[0].Name != "app_default" || c.Networks[1].Name != "docker-api" {
		t.Fatalf("networks: %+v", c.Networks)
	}
	sp := c.SocketProxy
	if sp == nil || sp.Kind != "wollomatic" {
		t.Fatalf("proxy: %+v", sp)
	}
	if strings.Join(sp.Args, "|") != "listenip=0.0.0.0|allowfrom=caddy|allowGET=/_ping" {
		t.Fatalf("args: %v", sp.Args)
	}
	// из окружения - только переключатели прокси, не PATH и не чужие секреты
	if strings.Join(sp.Env, "|") != "SP_ALLOW_HEAD=/_ping" {
		t.Fatalf("env: %v", sp.Env)
	}
	applyInternalNetworks([]Container{c}, []networkDoc{{Name: "docker-api", Internal: true}, {Name: "app_default"}})
	if c.Networks[0].Internal || !c.Networks[1].Internal {
		t.Fatalf("internal: %+v", c.Networks)
	}
	out, _ := json.Marshal(c)
	if strings.Contains(string(out), "synthetic-secret") {
		t.Fatal("secret env leaked into the report")
	}
}

func TestTecnativaEnv(t *testing.T) {
	sp := socketProxyConfig("tecnativa/docker-socket-proxy:0.3",
		[]string{"-f", "/usr/local/etc/haproxy/haproxy.cfg"},
		[]string{"CONTAINERS=1", "POST=0", "EXEC=1", "LOG_LEVEL=info", "API_TOKEN=synthetic-secret", "POST_EXTRA=1",
			"ALLOW_RESTARTS=" + strings.Repeat("1", 40)})
	if sp == nil || sp.Kind != "tecnativa" || len(sp.Args) != 0 {
		t.Fatalf("proxy: %+v", sp)
	}
	if strings.Join(sp.Env, "|") != "CONTAINERS=1|POST=0|EXEC=1|ALLOW_RESTARTS="+strings.Repeat("1", 16) {
		t.Fatalf("env: %v", sp.Env)
	}
}

// У обычного контейнера аргументы и окружение не попадают в отчет вовсе.
func TestPlainContainerNoArgsEnv(t *testing.T) {
	var doc inspectDoc
	if err := json.Unmarshal([]byte(inspectJSON), &doc); err != nil {
		t.Fatal(err)
	}
	doc.Args = []string{"--password=synthetic-secret"}
	doc.Config.Env = []string{"POST=1", "TOKEN=synthetic-secret"}
	c := containerFromInspect(doc)
	if c.SocketProxy != nil {
		t.Fatalf("proxy config for a plain container: %+v", c.SocketProxy)
	}
	out, _ := json.Marshal(c)
	if strings.Contains(string(out), "synthetic-secret") || strings.Contains(string(out), "socket_proxy") {
		t.Fatalf("args/env leaked: %s", out)
	}
	if !strings.Contains(string(out), `"cap_drop":[]`) || !strings.Contains(string(out), `"networks":[]`) {
		t.Fatalf("new fields: %s", out)
	}
}
