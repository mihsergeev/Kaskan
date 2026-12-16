//go:build linux

package main

// kaskan-agent cluster - служба внутри кластера: регистрируется в панели
// токеном установки из Secret, спрашивает панель «пора ли собирать» и
// присылает снимок кластера. Из ответов панели берет только токен агента,
// collect и poll_seconds - как агент сервера. Кластер не меняет: только GET.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

const (
	defaultSecretDir = "/etc/kaskan"
	maxEnrollAnswer  = 4 << 10
	// предел памяти Go под лимит контейнера в манифесте (256 МБ)
	clusterMemLimit = 192 << 20
)

// clusterConfig - Secret kaskan-agent, смонтированный файлами: адрес панели,
// токен установки и необязательный CA панели
type clusterConfig struct {
	Panel string
	Token string
	CA    []byte
}

func loadClusterConfig(dir string) (clusterConfig, error) {
	var cfg clusterConfig
	panel, err := readFileLimit(filepath.Join(dir, "panel"), 4096)
	if err != nil {
		return cfg, err
	}
	token, err := readFileLimit(filepath.Join(dir, "token"), 4096)
	if err != nil {
		return cfg, err
	}
	cfg.Panel, cfg.Token = strings.TrimSpace(string(panel)), strings.TrimSpace(string(token))
	if ca, err := readFileLimit(filepath.Join(dir, "panel-ca.crt"), 64<<10); err == nil {
		cfg.CA = ca
	} else if !errors.Is(err, os.ErrNotExist) {
		return cfg, err
	}
	return cfg, nil
}

func cmdCluster(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("cluster", flag.ContinueOnError)
	dir := fs.String("secret-dir", defaultSecretDir, "directory with panel, token and optional panel-ca.crt")
	timeout := fs.Duration("timeout", 10*time.Minute, "time limit for one collection")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		usage()
		return 2
	}
	cfg, err := loadClusterConfig(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 2
	}
	kc, err := newInClusterClient()
	if err != nil {
		fmt.Fprintln(os.Stderr, "cluster:", err)
		return 2
	}
	lowerPriority()
	debug.SetMemoryLimit(clusterMemLimit)
	if err := runCluster(ctx, cfg, kc, *timeout); err != nil {
		fmt.Fprintln(os.Stderr, "cluster:", err)
		return 1
	}
	return 0
}

// parseEnrollAnswer - строки key=value ответа на регистрацию. Берутся только
// agent_token и poll_seconds, остальное не читается.
func parseEnrollAnswer(data []byte) (string, int, error) {
	if len(data) > maxEnrollAnswer {
		return "", 0, errors.New("enroll answer too large")
	}
	var token string
	poll := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "agent_token":
			token = strings.TrimSpace(v)
		case "poll_seconds":
			poll, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	if !strings.HasPrefix(token, "ksa_") || !validToken(token) {
		return "", 0, errors.New("the panel did not issue an agent token")
	}
	return token, poll, nil
}

// clusterEnroll - регистрация пода: токен установки, UID kube-system (по нему
// панель узнает тот же кластер после перезапуска пода) и имя пода
func clusterEnroll(ctx context.Context, c *panelClient, kc *k8sClient, host string) (string, int, error) {
	uid, err := kc.clusterUID(ctx)
	if err != nil {
		return "", 0, err
	}
	body, _ := json.Marshal(map[string]string{"mode": "cluster", "hostname": host, "cluster_uid": uid,
		"version": version})
	data, err := c.do(ctx, "/api/collector/enroll", "application/json", body)
	if err != nil {
		return "", 0, err
	}
	return parseEnrollAnswer(data)
}

// collectAndSend - один сбор и отправка. Возвращает текст ошибки для панели или "".
func collectAndSend(ctx context.Context, client *panelClient, kc *k8sClient, timeout time.Duration) string {
	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	doc, err := collectCluster(cctx, kc)
	cancel()
	var gz []byte
	if err == nil {
		gz, err = encodeCluster(doc)
	}
	if err != nil {
		log.Printf("collect: %v", err)
		return clip("collect: "+err.Error(), 300)
	}
	uctx, ucancel := context.WithTimeout(ctx, 5*time.Minute)
	err = client.upload(uctx, gz)
	ucancel()
	if err != nil {
		log.Printf("report: %v", err)
		return clip("report: "+err.Error(), 300)
	}
	pods, _ := doc["pods"].([]any)
	log.Printf("report sent: %d pods, %d bytes, %d ms", len(pods), len(gz), time.Since(start).Milliseconds())
	return ""
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// clusterSleep - пауза цикла (тесты ускоряют)
var clusterSleep = sleepCtx

// enrollBackoff - пауза между попытками регистрации: от 30 секунд до 10 минут
var enrollBackoff = [2]time.Duration{30 * time.Second, 10 * time.Minute}

// runCluster - служба: регистрация, затем опрос раз в poll_seconds и сбор по команде
// панели (по расписанию или по кнопке «Собрать сейчас»). Токен агента живет в
// памяти: после перезапуска пода он регистрируется заново тем же токеном установки,
// и панель пускает его, только если UID kube-system совпал с первой регистрацией.
func runCluster(ctx context.Context, cfg clusterConfig, kc *k8sClient, timeout time.Duration) error {
	enrollClient, err := newPanelClientCA(cfg.Panel, cfg.Token, cfg.CA)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	build, _ := selfBuild(runningBinary(), "")
	log.Printf("kaskan-agent %s (build %s) cluster -> %s", version, shortBuild(build), enrollClient.base.String())
	var client *panelClient
	wait, backoff := 30*time.Second, enrollBackoff[0]
	lastErr := ""
	for {
		if client == nil {
			ectx, cancel := context.WithTimeout(ctx, time.Minute)
			tok, poll, err := clusterEnroll(ectx, enrollClient, kc, host)
			cancel()
			if err != nil {
				log.Printf("enroll: %v", err)
				if !clusterSleep(ctx, backoff) {
					return nil
				}
				backoff = min(backoff*2, enrollBackoff[1])
				continue
			}
			backoff = enrollBackoff[0]
			client = &panelClient{base: enrollClient.base, token: tok, http: enrollClient.http}
			wait = pollWait(wait, pollAnswer{PollSeconds: poll})
			log.Printf("enrolled, poll every %s", wait)
		}
		pctx, cancel := context.WithTimeout(ctx, time.Minute)
		ans, err := client.poll(pctx, pollInfo{Hostname: host, Error: lastErr, Build: build, Arch: runtime.GOARCH})
		cancel()
		switch {
		case isUnauthorized(err):
			// токен отозван: панель переподключила кластер или зарегистрировался другой под
			log.Printf("poll: %v: enrolling again", err)
			client = nil
		case err != nil:
			log.Printf("poll: %v", err)
		case ans.Collect:
			lastErr = collectAndSend(ctx, client, kc, timeout)
		}
		if err == nil {
			wait = pollWait(wait, ans)
		}
		if !clusterSleep(ctx, wait) {
			return nil
		}
	}
}
