//go:build linux

package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Факты для оценки защищенности (проверки в духе CIS считает панель).
// Только чтение: права и владельцы файлов, значения настроек. Содержимое
// файлов в отчет не попадает - кроме отдельных значений параметров.

type FileStat struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	Mode   string `json:"mode"` // восьмеричные права, например "0640"
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	Group  string `json:"group"`
	Dir    bool   `json:"dir"`
}

type Hardening struct {
	Files           []FileStat        `json:"files"`
	LoginDefs       map[string]string `json:"login_defs"`
	UseraddInactive string            `json:"useradd_inactive"`
	PwQuality       map[string]string `json:"pwquality"`
	PamPwQuality    bool              `json:"pam_pwquality"`
	PamFaillock     bool              `json:"pam_faillock"`
	DisabledModules []string          `json:"disabled_modules"`
	LoadedModules   []string          `json:"loaded_modules"`
	AuditRules      int               `json:"audit_rules"`
	CoreHardZero    bool              `json:"core_hard_zero"`
	CoredumpStorage string            `json:"coredump_storage"`
	Tmout           int               `json:"tmout"`
	SudoUsePty      bool              `json:"sudo_use_pty"`
	SudoLogfile     bool              `json:"sudo_logfile"`
	GrubPassword    string            `json:"grub_password"` // set | none | "" (не прочитан)
	IssueOSInfo     bool              `json:"issue_os_info"`
	CronAllow       bool              `json:"cron_allow"`
	AtAllow         bool              `json:"at_allow"`
}

var hardeningFiles = []string{
	"/etc/passwd", "/etc/passwd-", "/etc/group", "/etc/group-", "/etc/shadow", "/etc/shadow-",
	"/etc/gshadow", "/etc/gshadow-", "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/crontab",
	"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.d",
	"/boot/grub/grub.cfg", "/boot/grub2/grub.cfg", "/root",
}

// Редкие файловые системы и сетевые протоколы, которые CIS советует отключать.
var watchedModules = []string{"cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "udf", "usb_storage",
	"dccp", "sctp", "rds", "tipc"}

var loginDefsKeys = map[string]bool{
	"PASS_MAX_DAYS": true, "PASS_MIN_DAYS": true, "PASS_WARN_AGE": true, "UMASK": true,
	"ENCRYPT_METHOD": true, "SHA_CRYPT_MIN_ROUNDS": true, "YESCRYPT_COST_FACTOR": true,
}

var pwqualityKeys = map[string]bool{
	"minlen": true, "minclass": true, "dcredit": true, "ucredit": true, "lcredit": true, "ocredit": true,
	"maxrepeat": true, "dictcheck": true, "enforce_for_root": true,
}

func modName(s string) string { return strings.ReplaceAll(strings.TrimSpace(s), "-", "_") }

func groupNames() map[int]string {
	out := map[int]string{}
	data, err := readSmall("etc/group", 4<<20)
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) >= 3 {
			if gid, err := strconv.Atoi(f[2]); err == nil {
				out[gid] = f[0]
			}
		}
	}
	return out
}

func statFiles() []FileStat {
	groups := groupNames()
	out := make([]FileStat, 0, len(hardeningFiles))
	for _, p := range hardeningFiles {
		fs := FileStat{Path: p}
		if fi, err := os.Lstat(hostPath(p)); err == nil {
			fs.Exists = true
			fs.Dir = fi.IsDir()
			perm := uint32(fi.Mode().Perm())
			if fi.Mode()&os.ModeSetuid != 0 {
				perm |= 0o4000
			}
			if fi.Mode()&os.ModeSetgid != 0 {
				perm |= 0o2000
			}
			if fi.Mode()&os.ModeSticky != 0 {
				perm |= 0o1000
			}
			fs.Mode = "0" + strconv.FormatUint(uint64(perm), 8)
			if len(fs.Mode) > 5 {
				fs.Mode = fs.Mode[1:]
			}
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				fs.UID, fs.GID = int(st.Uid), int(st.Gid)
				fs.Group = clip(groups[fs.GID], 32)
			}
		}
		out = append(out, fs)
	}
	return out
}

// keyValues - строки «КЛЮЧ ЗНАЧЕНИЕ» или «ключ = значение», без комментариев.
func keyValues(data []byte, want map[string]bool, out map[string]string) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.Replace(line, "=", " ", 1)
		f := strings.Fields(line)
		if len(f) >= 2 && want[f[0]] {
			out[f[0]] = clip(f[1], 64)
		}
	}
}

// globFiles - файлы по шаблону относительно корня хоста (не больше limit).
func globFiles(pattern string, limit int) []string {
	matches, _ := filepath.Glob(hostPath(pattern))
	sort.Strings(matches)
	if len(matches) > limit {
		matches = matches[:limit]
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		rel, err := filepath.Rel(rootDir, m)
		if err == nil {
			out = append(out, rel)
		}
	}
	return out
}

func fileContains(paths []string, needles ...string) bool {
	for _, p := range paths {
		data, err := readSmall(p, 1<<20)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "#") {
				continue
			}
			for _, n := range needles {
				if strings.Contains(line, n) {
					return true
				}
			}
		}
	}
	return false
}

// parseModprobe - модули, отключенные через «install X /bin/false» или «blacklist X».
func parseModprobe(data []byte, out map[string]bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "blacklist" {
			out[modName(f[1])] = true
		}
		if len(f) >= 3 && f[0] == "install" {
			cmd := strings.Join(f[2:], " ")
			if strings.HasSuffix(cmd, "/bin/false") || strings.HasSuffix(cmd, "/bin/true") {
				out[modName(f[1])] = true
			}
		}
	}
}

func loadedModules(data []byte) map[string]bool {
	out := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) > 0 {
			out[modName(f[0])] = true
		}
	}
	return out
}

// countAuditRules - строки правил auditd без комментариев и служебных -D/-b/-e/-f.
func countAuditRules(data []byte) int {
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if f := strings.Fields(line); f[0] == "-D" || f[0] == "-b" || f[0] == "-e" || f[0] == "-f" ||
			f[0] == "--backlog_wait_time" {
			continue
		}
		n++
	}
	return n
}

// coreHardZero - «* hard core 0» в limits.conf или limits.d.
func coreHardZero(data []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 4 && f[0] == "*" && f[1] == "hard" && f[2] == "core" && f[3] == "0" {
			return true
		}
	}
	return false
}

// tmoutValue - наименьшее TMOUT=N из профилей оболочки (0 - не задан).
func tmoutValue(data []byte) int {
	best := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		for _, part := range strings.FieldsFunc(line, func(r rune) bool { return r == ';' || r == ' ' || r == '\t' }) {
			if v, ok := strings.CutPrefix(part, "TMOUT="); ok {
				if n, err := strconv.Atoi(strings.Trim(v, `"'`)); err == nil && n > 0 && (best == 0 || n < best) {
					best = n
				}
			}
		}
	}
	return best
}

func collectHardening(r *Report) {
	h := &r.Hardening
	h.Files = statFiles()

	h.LoginDefs = map[string]string{}
	if data, err := readSmall("etc/login.defs", 1<<20); err == nil {
		keyValues(data, loginDefsKeys, h.LoginDefs)
	}
	ua := map[string]string{}
	if data, err := readSmall("etc/default/useradd", 1<<20); err == nil {
		keyValues(data, map[string]bool{"INACTIVE": true}, ua)
	}
	h.UseraddInactive = ua["INACTIVE"]

	h.PwQuality = map[string]string{}
	for _, p := range append([]string{"etc/security/pwquality.conf"}, globFiles("etc/security/pwquality.conf.d/*.conf", 50)...) {
		if data, err := readSmall(p, 1<<20); err == nil {
			keyValues(data, pwqualityKeys, h.PwQuality)
		}
	}
	pam := []string{"etc/pam.d/common-password", "etc/pam.d/common-auth", "etc/pam.d/system-auth",
		"etc/pam.d/password-auth"}
	h.PamPwQuality = fileContains(pam, "pam_pwquality.so", "pam_cracklib.so")
	h.PamFaillock = fileContains(pam, "pam_faillock.so", "pam_tally2.so")

	disabled := map[string]bool{}
	for _, pat := range []string{"etc/modprobe.d/*.conf", "lib/modprobe.d/*.conf", "usr/lib/modprobe.d/*.conf"} {
		for _, p := range globFiles(pat, 200) {
			if data, err := readSmall(p, 1<<20); err == nil {
				parseModprobe(data, disabled)
			}
		}
	}
	loaded := map[string]bool{}
	if data, err := readSmall("proc/modules", 4<<20); err == nil {
		loaded = loadedModules(data)
	}
	h.DisabledModules, h.LoadedModules = []string{}, []string{}
	for _, m := range watchedModules {
		if disabled[m] {
			h.DisabledModules = append(h.DisabledModules, m)
		}
		if loaded[m] {
			h.LoadedModules = append(h.LoadedModules, m)
		}
	}

	for _, p := range append(globFiles("etc/audit/rules.d/*.rules", 200), "etc/audit/audit.rules") {
		if data, err := readSmall(p, 4<<20); err == nil {
			n := countAuditRules(data)
			if p == "etc/audit/audit.rules" {
				// собранный файл дублирует rules.d: берем большее
				if n > h.AuditRules {
					h.AuditRules = n
				}
				continue
			}
			h.AuditRules += n
		}
	}

	for _, p := range append([]string{"etc/security/limits.conf"}, globFiles("etc/security/limits.d/*.conf", 100)...) {
		if data, err := readSmall(p, 1<<20); err == nil && coreHardZero(data) {
			h.CoreHardZero = true
		}
	}
	cd := map[string]string{}
	for _, p := range append([]string{"etc/systemd/coredump.conf"}, globFiles("etc/systemd/coredump.conf.d/*.conf", 50)...) {
		if data, err := readSmall(p, 1<<20); err == nil {
			keyValues(data, map[string]bool{"Storage": true}, cd)
		}
	}
	h.CoredumpStorage = cd["Storage"]

	for _, p := range append([]string{"etc/profile", "etc/bash.bashrc", "etc/bashrc"}, globFiles("etc/profile.d/*.sh", 200)...) {
		if data, err := readSmall(p, 1<<20); err == nil {
			if n := tmoutValue(data); n > 0 && (h.Tmout == 0 || n < h.Tmout) {
				h.Tmout = n
			}
		}
	}

	for _, f := range sudoersFiles() {
		data, err := readSmall(f, 1<<20)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if !strings.HasPrefix(line, "Defaults") {
				continue
			}
			if strings.Contains(line, "use_pty") && !strings.Contains(line, "!use_pty") {
				h.SudoUsePty = true
			}
			if strings.Contains(line, "logfile=") {
				h.SudoLogfile = true
			}
		}
	}

	for _, p := range []string{"boot/grub/grub.cfg", "boot/grub2/grub.cfg"} {
		data, err := readSmall(p, 8<<20)
		if err != nil {
			continue
		}
		h.GrubPassword = "none"
		if bytes.Contains(data, []byte("password_pbkdf2")) || bytes.Contains(data, []byte("set superusers")) {
			h.GrubPassword = "set"
		}
		break
	}

	for _, p := range []string{"etc/issue", "etc/issue.net"} {
		if data, err := readSmall(p, 64<<10); err == nil {
			for _, esc := range []string{`\v`, `\r`, `\m`, `\s`} {
				if bytes.Contains(data, []byte(esc)) {
					h.IssueOSInfo = true
				}
			}
		}
	}
	h.CronAllow = exists("etc/cron.allow")
	h.AtAllow = exists("etc/at.allow")
}
