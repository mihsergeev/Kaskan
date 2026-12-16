//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"strings"
)

const maxPackages = 20000

// parseDpkgStatus разбирает /var/lib/dpkg/status: только установленные пакеты.
// Поле Source нужно для сопоставления с трекером Debian: уязвимости там
// описаны по исходному пакету, а не по бинарному.
func parseDpkgStatus(data []byte) []Package {
	var out []Package
	for _, stanza := range bytes.Split(data, []byte("\n\n")) {
		fields := map[string]string{}
		var last string
		for _, line := range strings.Split(string(stanza), "\n") {
			if line == "" {
				continue
			}
			if line[0] == ' ' || line[0] == '\t' {
				continue // продолжение многострочного поля (Description, Conffiles)
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			last = k
			fields[k] = strings.TrimSpace(v)
		}
		_ = last
		if fields["Package"] == "" || !strings.HasSuffix(fields["Status"], " installed") {
			continue
		}
		p := Package{
			Name: clip(fields["Package"], 200), Version: clip(fields["Version"], 200),
			Arch: clip(fields["Architecture"], 32), Type: "deb",
		}
		if src := fields["Source"]; src != "" {
			name, ver, _ := strings.Cut(src, " ")
			p.Source = clip(name, 200)
			p.SourceVersion = clip(strings.Trim(strings.TrimSpace(ver), "()"), 200)
		}
		out = append(out, p)
		if len(out) >= maxPackages {
			break
		}
	}
	return out
}

// parseApkInstalled разбирает /lib/apk/db/installed (Alpine).
func parseApkInstalled(data []byte) []Package {
	var out []Package
	for _, stanza := range bytes.Split(data, []byte("\n\n")) {
		var p Package
		for _, line := range strings.Split(string(stanza), "\n") {
			if len(line) < 2 || line[1] != ':' {
				continue
			}
			v := line[2:]
			switch line[0] {
			case 'P':
				p.Name = clip(v, 200)
			case 'V':
				p.Version = clip(v, 200)
			case 'A':
				p.Arch = clip(v, 32)
			case 'o':
				p.Source = clip(v, 200)
			}
		}
		if p.Name != "" {
			p.Type = "apk"
			out = append(out, p)
		}
		if len(out) >= maxPackages {
			break
		}
	}
	return out
}

// parseRpmQuery разбирает вывод rpm -qa с форматом NAME\tEVR\tARCH\tSOURCERPM.
func parseRpmQuery(data []byte) []Package {
	var out []Package
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 3 || f[0] == "" || f[0] == "gpg-pubkey" {
			continue
		}
		ver := strings.TrimPrefix(f[1], "(none):")
		ver = strings.TrimPrefix(ver, "0:")
		p := Package{Name: clip(f[0], 200), Version: clip(ver, 200), Arch: clip(f[2], 32), Type: "rpm"}
		if len(f) > 3 && f[3] != "(none)" {
			p.Source = clip(strings.TrimSuffix(f[3], ".src.rpm"), 200)
		}
		out = append(out, p)
		if len(out) >= maxPackages {
			break
		}
	}
	return out
}

// parseSnapList разбирает вывод `snap list` (Name Version Rev Tracking Publisher Notes).
func parseSnapList(data []byte) []Package {
	var out []Package
	sc := bufio.NewScanner(bytes.NewReader(data))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		out = append(out, Package{Name: clip(f[0], 200), Version: clip(f[1], 200), Type: "snap"})
	}
	return out
}

func collectPackages(ctx context.Context, r *Report) {
	if data, err := readSmall("var/lib/dpkg/status", 256<<20); err == nil {
		r.Packages = append(r.Packages, parseDpkgStatus(data)...)
	}
	if data, err := readSmall("lib/apk/db/installed", 256<<20); err == nil {
		r.Packages = append(r.Packages, parseApkInstalled(data)...)
	}
	if exists("usr/bin/rpm") && (exists("var/lib/rpm") || exists("usr/lib/sysimage/rpm")) {
		out, err := runTool(ctx, 60, "rpm", "-qa", "--qf", `%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n`)
		if err != nil {
			r.addErr("rpm", err)
		}
		r.Packages = append(r.Packages, parseRpmQuery(out)...)
	}
	if exists("usr/bin/snap") && exists("run/snapd.socket") {
		if out, err := runTool(ctx, 30, "snap", "list"); err == nil {
			r.Packages = append(r.Packages, parseSnapList(out)...)
		}
	}
	if len(r.Packages) > maxPackages {
		r.Packages = r.Packages[:maxPackages]
	}
}
