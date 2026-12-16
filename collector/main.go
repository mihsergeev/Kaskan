// kaskan-agent - коллектор Kaskan. Только читает: версии пакетов, настройки
// SSH, пользователей, фаервола, слушающие порты и SBOM. Ничего на сервере не
// ставит и не меняет конфигурацию. Команд от панели не принимает. Обновляет
// только себя и только сборкой, подписанной ключом релиза (update.go).
//
//	kaskan-agent collect --stdout              отчет в stdout (режим SSH)
//	kaskan-agent collect --out report.json.gz  отчет в файл (закрытый контур)
//	kaskan-agent collect --upload URL          разовая отправка (токен в KASKAN_TOKEN)
//	kaskan-agent agent --config FILE           служба: отчеты по расписанию панели
//	kaskan-agent cluster [--secret-dir DIR]    помощник в поде Kubernetes: снимок кластера в панель
//	kaskan-agent probe --config FILE           узел проверки: TCP-порты серверов с другого адреса
//	kaskan-agent update [--auto] [--panel URL] проверить и поставить подписанное обновление
//	kaskan-agent auto-update on|off|status     самообновление по таймеру (agent.conf)
//	kaskan-agent update-task install|remove    Windows: задача планировщика самообновления (от SYSTEM)
//	kaskan-agent install --panel URL           Server 2008 R2 SP1 - 2012 R2 (legacy-сборка): поставить exe службой
//	kaskan-agent uninstall                     то же: удалить службу и файлы агента (install_windows.go)
//	kaskan-agent version
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// version задается при сборке: -ldflags "-X main.version=..."
var version = "dev"

func main() {
	hardenDLLSearch() // до всего остального: Windows больше не ищет DLL рядом с exe
	initPlatformPaths()
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	switch os.Args[1] {
	case "collect":
		os.Exit(cmdCollect(ctx, os.Args[2:]))
	case "agent":
		os.Exit(cmdAgent(ctx, os.Args[2:]))
	case "cluster":
		os.Exit(cmdCluster(ctx, os.Args[2:]))
	case "probe":
		os.Exit(cmdProbe(ctx, os.Args[2:]))
	case "update":
		os.Exit(cmdUpdate(ctx, os.Args[2:]))
	case "auto-update":
		os.Exit(cmdAutoUpdate(os.Args[2:]))
	case "update-task":
		os.Exit(cmdUpdateTask(os.Args[2:]))
	case "install":
		os.Exit(cmdInstall(ctx, os.Args[2:]))
	case "uninstall":
		os.Exit(cmdUninstall(ctx, os.Args[2:]))
	case "version", "--version", "-v":
		fmt.Println(version)
	default:
		usage()
		os.Exit(2)
	}
}

func cmdCollect(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	toStdout := fs.Bool("stdout", false, "write gzipped report to stdout")
	out := fs.String("out", "", "write gzipped report to file")
	upload := fs.String("upload", "", "send report to the panel (token in KASKAN_TOKEN)")
	mode := fs.String("mode", "", "connection mode label: ssh, once, file")
	timeout := fs.Duration("timeout", 10*time.Minute, "overall time limit")
	noSBOM := fs.Bool("no-sbom", false, "skip SBOM (faster)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		usage()
		return 2
	}
	targets := 0
	for _, set := range []bool{*toStdout, *out != "", *upload != ""} {
		if set {
			targets++
		}
	}
	if targets != 1 {
		fmt.Fprintln(os.Stderr, "choose exactly one of --stdout, --out, --upload")
		return 2
	}
	if *timeout < 30*time.Second || *timeout > 2*time.Hour {
		fmt.Fprintln(os.Stderr, "--timeout must be between 30s and 2h")
		return 2
	}
	m := *mode
	switch {
	case m == "" && *toStdout:
		m = "ssh"
	case m == "" && *upload != "":
		m = "once"
	case m == "":
		m = "file"
	}
	if !validMode(m) {
		fmt.Fprintln(os.Stderr, "--mode must be one of ssh, once, file")
		return 2
	}
	// SSH и разовая отправка: временные файлы Syft - на tmpfs с пределом в своем пространстве имен
	// монтирования (tmpsandbox_linux.go). Не для --out: файл отчета мог бы уйти в этот /tmp и пропасть
	if (*toStdout || *upload != "") && !*noSBOM {
		if code, handled := runInTmpSandbox(ctx); handled {
			return code
		}
	}
	var client *panelClient
	if *upload != "" {
		var err error
		client, err = newPanelClient(*upload, strings.TrimSpace(os.Getenv("KASKAN_TOKEN")))
		if err != nil {
			fmt.Fprintln(os.Stderr, "upload:", err)
			return 2
		}
	}
	release, err := acquireCollectLock(collectLockPath, collectLockWait(m))
	if err != nil {
		fmt.Fprintln(os.Stderr, "kaskan-agent:", err)
		return 75 // EX_TEMPFAIL: повторить позже
	}
	defer release()
	lowerPriority()
	opt := collectOptions{Mode: m, Timeout: *timeout, NoSBOM: *noSBOM}
	if !*toStdout {
		// в stdout идет сам отчет (сбор по SSH), туда ход не пишем
		began := time.Now()
		opt.Progress = func(i, n int, name string) {
			fmt.Fprintf(os.Stderr, "kaskan-agent: [%d/%d] %s (%s)\n", i, n, name, time.Since(began).Round(time.Second))
		}
	}
	r := collect(ctx, opt)
	gz, err := encodeReport(r)
	if err != nil {
		fmt.Fprintln(os.Stderr, "encode:", err)
		return 1
	}
	switch {
	case *toStdout:
		if _, err := os.Stdout.Write(gz); err != nil {
			return 1
		}
	case *out != "":
		// O_EXCL: не перезаписываем существующий файл и не идем по чужой ссылке
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "out:", err)
			return 1
		}
		_, werr := f.Write(gz)
		cerr := f.Close()
		if werr != nil || cerr != nil {
			fmt.Fprintln(os.Stderr, "out: write failed")
			return 1
		}
		fmt.Fprintf(os.Stderr, "report: %s (%d bytes, %d packages)\n", *out, len(gz), len(r.Packages))
	default:
		uctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		fmt.Fprintf(os.Stderr, "kaskan-agent: sending report (%d KB)\n", (len(gz)+1023)/1024)
		if err := client.upload(uctx, gz); err != nil {
			fmt.Fprintln(os.Stderr, "upload:", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "report sent: %d bytes, %d packages, %d ms\n", len(gz), len(r.Packages), r.DurationMs)
	}
	return 0
}

func validMode(m string) bool { return m == "ssh" || m == "once" || m == "file" }

func cmdAgent(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "agent config (panel url and token)")
	timeout := fs.Duration("timeout", 15*time.Minute, "time limit for one collection")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		usage()
		return 2
	}
	cfg, err := loadAgentConfig(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		logStartError("config: " + err.Error())
		return 2
	}
	lowerPriority()
	checkServiceTmp()
	if err := serveAgent(ctx, cfg, *cfgPath, *timeout); err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		return 1
	}
	return 0
}
