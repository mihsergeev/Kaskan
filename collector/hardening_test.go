//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Подменный корень хоста с синтетическими файлами настроек.
func TestCollectHardening(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string, mode os.FileMode) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/group", "root:x:0:\nshadow:x:42:\n", 0o644)
	write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n", 0o644)
	write("etc/shadow", "root:!:1::::::\n", 0o604)
	write("etc/login.defs", "# comment\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS 0\nUMASK\t\t022\nENCRYPT_METHOD YESCRYPT\n", 0o644)
	write("etc/default/useradd", "INACTIVE=30\n", 0o644)
	write("etc/security/pwquality.conf", "# minlen = 8\nminlen = 14\n", 0o644)
	write("etc/security/pwquality.conf.d/50-local.conf", "minclass=4\n", 0o644)
	write("etc/pam.d/common-password", "password requisite pam_pwquality.so retry=3\n", 0o644)
	write("etc/pam.d/common-auth", "# auth required pam_faillock.so\nauth [success=1 default=ignore] pam_unix.so\n", 0o644)
	write("etc/modprobe.d/cis.conf", "install cramfs /bin/false\nblacklist usb-storage\ninstall sctp /bin/true\n", 0o644)
	write("proc/modules", "sctp 450560 4 - Live 0x0\nnf_tables 380928 1 - Live 0x0\n", 0o444)
	write("etc/audit/rules.d/50-kaskan.rules", "-D\n-b 8192\n-w /etc/passwd -p wa -k identity\n-a always,exit -F arch=b64 -S execve\n", 0o640)
	write("etc/security/limits.d/core.conf", "*  hard  core  0\n", 0o644)
	write("etc/systemd/coredump.conf.d/off.conf", "[Coredump]\nStorage=none\n", 0o644)
	write("etc/profile.d/tmout.sh", "readonly TMOUT=900 ; export TMOUT\n", 0o644)
	write("etc/bash.bashrc", "TMOUT=1800\n", 0o644)
	write("etc/sudoers", "Defaults\tuse_pty\nDefaults logfile=\"/var/log/sudo.log\"\nroot ALL=(ALL) ALL\n", 0o440)
	write("boot/grub/grub.cfg", "set superusers=\"admin\"\npassword_pbkdf2 admin grub.pbkdf2.sha512.10000.synthetic\n", 0o600)
	write("etc/issue.net", "Ubuntu \\n \\l\n", 0o644)
	write("etc/issue", "\\S \\r\n", 0o644)
	write("etc/cron.allow", "root\n", 0o600)
	old := rootDir
	rootDir = dir
	defer func() { rootDir = old }()

	var r Report
	collectHardening(&r)
	h := r.Hardening
	byPath := map[string]FileStat{}
	for _, f := range h.Files {
		byPath[f.Path] = f
	}
	if f := byPath["/etc/shadow"]; !f.Exists || f.Mode != "0604" {
		t.Fatalf("shadow stat: %+v", f)
	}
	if byPath["/etc/gshadow"].Exists {
		t.Fatal("missing file reported as existing")
	}
	if h.LoginDefs["PASS_MAX_DAYS"] != "99999" || h.LoginDefs["UMASK"] != "022" || h.UseraddInactive != "30" {
		t.Fatalf("login.defs: %+v %q", h.LoginDefs, h.UseraddInactive)
	}
	if h.PwQuality["minlen"] != "14" || h.PwQuality["minclass"] != "4" || !h.PamPwQuality || h.PamFaillock {
		t.Fatalf("pam: %+v %v %v", h.PwQuality, h.PamPwQuality, h.PamFaillock)
	}
	if strings.Join(h.DisabledModules, ",") != "cramfs,usb_storage,sctp" || strings.Join(h.LoadedModules, ",") != "sctp" {
		t.Fatalf("modules: %v %v", h.DisabledModules, h.LoadedModules)
	}
	if h.AuditRules != 2 || !h.CoreHardZero || h.CoredumpStorage != "none" || h.Tmout != 900 {
		t.Fatalf("audit/core/tmout: %d %v %q %d", h.AuditRules, h.CoreHardZero, h.CoredumpStorage, h.Tmout)
	}
	if !h.SudoUsePty || !h.SudoLogfile || h.GrubPassword != "set" || !h.IssueOSInfo || !h.CronAllow || h.AtAllow {
		t.Fatalf("sudo/grub/issue/cron: %+v", h)
	}
}

func TestContainerLimits(t *testing.T) {
	var c inspectDoc
	c.HostConfig.Memory = 512 << 20
	limit := int64(200)
	c.HostConfig.PidsLimit = &limit
	c.HostConfig.CpuShares = 1024
	out := containerFromInspect(c)
	if out.MemoryLimit != 512<<20 || out.PidsLimit != 200 || out.CPULimited || out.Healthcheck {
		t.Fatalf("limits: %+v", out)
	}
	unlimited := int64(-1)
	c.HostConfig.PidsLimit = &unlimited
	c.HostConfig.NanoCpus = 500_000_000
	if out = containerFromInspect(c); out.PidsLimit != 0 || !out.CPULimited {
		t.Fatalf("limits 2: %+v", out)
	}
}
