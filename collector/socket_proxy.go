//go:build linux

package main

import (
	"strings"
)

// Прокси сокета Docker (socket-proxy) - рекомендуемая защита docker.sock: контейнер
// с сокетом пропускает к демону только разрешенные запросы. Чтобы панель отличила
// такой контейнер от приложения с сокетом, агент читает фильтр прокси - и только
// у образов известных прокси. У остальных контейнеров аргументы и окружение не
// читаются: там бывают секреты.

// socketProxyImages - репозитории образов известных прокси (без тега и дайджеста) -> вид.
// Тот же список - SOCKET_PROXY_IMAGES в backend/app/collector/checks.py.
var socketProxyImages = map[string]string{
	"wollomatic/socket-proxy":               "wollomatic",
	"ghcr.io/wollomatic/socket-proxy":       "wollomatic",
	"tecnativa/docker-socket-proxy":         "tecnativa",
	"ghcr.io/tecnativa/docker-socket-proxy": "tecnativa",
	"linuxserver/socket-proxy":              "linuxserver",
	"lscr.io/linuxserver/socket-proxy":      "linuxserver",
	"ghcr.io/linuxserver/socket-proxy":      "linuxserver",
}

// proxySectionEnv - документированные переключатели tecnativa/docker-socket-proxy и
// linuxserver/socket-proxy (0/1). Другие переменные окружения не собираются.
var proxySectionEnv = map[string]bool{
	"ALLOW_RESTARTS": true, "ALLOW_START": true, "ALLOW_STOP": true, "AUTH": true, "BUILD": true,
	"COMMIT": true, "CONFIGS": true, "CONTAINERS": true, "DELETE": true, "DISTRIBUTION": true,
	"EVENTS": true, "EXEC": true, "GRPC": true, "IMAGES": true, "INFO": true, "NETWORKS": true,
	"NODES": true, "PING": true, "PLUGINS": true, "POST": true, "SECRETS": true, "SERVICES": true,
	"SESSION": true, "SWARM": true, "SYSTEM": true, "TASKS": true, "VERSION": true, "VOLUMES": true,
}

var httpMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
	"CONNECT": true, "TRACE": true, "OPTIONS": true,
}

const (
	maxProxyItems = 40
	maxProxyValue = 300
)

// SocketProxy - фильтр прокси сокета: Args - флаги wollomatic в виде name=value,
// Env - переменные NAME=VALUE из списка разрешений прокси.
type SocketProxy struct {
	Kind string   `json:"kind"`
	Args []string `json:"args"`
	Env  []string `json:"env"`
}

// imageRepo - репозиторий образа без тега, дайджеста и префикса Docker Hub.
func imageRepo(image string) string {
	s := strings.ToLower(strings.TrimSpace(image))
	s, _, _ = strings.Cut(s, "@")
	if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "/") {
		s = s[:i]
	}
	for _, p := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/"} {
		s = strings.TrimPrefix(s, p)
	}
	return s
}

func socketProxyKind(image string) string {
	return socketProxyImages[imageRepo(image)]
}

// wollomaticFlag - каноническое имя флага фильтра wollomatic или "" для прочих флагов.
func wollomaticFlag(name string) string {
	l := strings.ToLower(name)
	switch l {
	case "allowfrom", "listenip":
		return l
	}
	if m := strings.ToUpper(strings.TrimPrefix(l, "allow")); strings.HasPrefix(l, "allow") && httpMethods[m] {
		return "allow" + m
	}
	return ""
}

// wollomaticArgs - флаги фильтра из аргументов процесса: -name=value, --name=value или
// -name value. Прочие флаги и позиционные аргументы пропускаются, но разбор не
// прерывается (пакет flag остановился бы на первом не-флаге): лучше увидеть лишний
// флаг записи, чем пропустить настоящий.
func wollomaticArgs(args []string) []string {
	out := []string{}
	for i := 0; i < len(args) && len(out) < maxProxyItems; i++ {
		a := args[i]
		if len(a) < 2 || a[0] != '-' {
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-"), "=")
		key := wollomaticFlag(name)
		if key == "" {
			// чужой флаг: следующий аргумент не забираем (он может быть флагом фильтра)
			continue
		}
		if !hasVal && i+1 < len(args) {
			// строковый флаг фильтра берет следующий аргумент значением (так делает и flag)
			i++
			val = args[i]
		}
		out = append(out, key+"="+clip(val, maxProxyValue))
	}
	return out
}

// proxyEnv - из окружения только переключатели прокси: SP_ALLOW*/SP_LISTENIP у wollomatic
// (те же флаги переменными), список proxySectionEnv у tecnativa и linuxserver.
func proxyEnv(kind string, env []string) []string {
	out := []string{}
	for _, e := range env {
		name, val, _ := strings.Cut(e, "=")
		ok := false
		switch kind {
		case "wollomatic":
			ok = strings.HasPrefix(name, "SP_ALLOW") || name == "SP_LISTENIP"
			val = clip(val, maxProxyValue)
		default:
			ok = proxySectionEnv[name]
			val = clip(val, 16)
		}
		if ok {
			out = append(out, name+"="+val)
			if len(out) >= maxProxyItems {
				break
			}
		}
	}
	return out
}

func socketProxyConfig(image string, args, env []string) *SocketProxy {
	kind := socketProxyKind(image)
	if kind == "" {
		return nil
	}
	sp := &SocketProxy{Kind: kind, Args: []string{}, Env: proxyEnv(kind, env)}
	if kind == "wollomatic" {
		sp.Args = wollomaticArgs(args)
	}
	return sp
}
