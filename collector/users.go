//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	maxAccounts = 5000
	maxKeys     = 2000
	maxSudo     = 500
)

type passwdEntry struct {
	name  string
	uid   int
	home  string
	shell string
}

func parsePasswd(data []byte) []passwdEntry {
	var out []passwdEntry
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) < 7 || f[0] == "" || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], "+") {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		out = append(out, passwdEntry{name: clip(f[0], 64), uid: uid, home: f[5], shell: clip(f[6], 128)})
		if len(out) >= maxAccounts {
			break
		}
	}
	return out
}

// parseShadow возвращает для каждого пользователя только состояние пароля.
// Хэш дальше этой функции не уходит.
func parseShadow(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.SplitN(sc.Text(), ":", 3)
		if len(f) < 2 || f[0] == "" {
			continue
		}
		out[f[0]] = passwordState(f[1])
	}
	return out
}

func passwordState(field string) string {
	switch {
	case field == "":
		return "empty"
	case strings.HasPrefix(field, "!") || strings.HasPrefix(field, "*"):
		if field == "*" || field == "!" || field == "!!" || field == "!*" {
			return "none"
		}
		return "locked"
	default:
		return "set"
	}
}

func loginShell(shell string) bool {
	base := filepath.Base(shell)
	switch base {
	case "", "nologin", "false", "sync", "halt", "shutdown", "true":
		return false
	}
	return true
}

func parseGroups(data []byte, interesting map[string]bool) map[string][]string {
	out := map[string][]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) < 4 || !interesting[f[0]] {
			continue
		}
		var members []string
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				members = append(members, clip(m, 64))
			}
		}
		out[f[0]] = uniqueSorted(members, 200)
	}
	return out
}

// Группы, членство в которых равно root или близко к нему.
var privilegedGroups = map[string]bool{
	"sudo": true, "wheel": true, "admin": true, "docker": true, "lxd": true, "libvirt": true, "disk": true, "root": true,
}

// parseSudoers ищет правила с NOPASSWD. Комментарии, Defaults и алиасы не берем.
func parseSudoers(file string, data []byte) []SudoRule {
	var out []SudoRule
	var cont string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasSuffix(line, "\\") {
			cont += strings.TrimSuffix(line, "\\") + " "
			continue
		}
		line = cont + line
		cont = ""
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "@") {
			continue
		}
		if strings.HasPrefix(line, "Defaults") {
			continue
		}
		if strings.Contains(line, "NOPASSWD") {
			out = append(out, SudoRule{File: clip(file, 200), Rule: clip(sudoRuleText(strings.Join(strings.Fields(line), " ")), 300)})
		}
	}
	return out
}

// auditSudoRule - правило учетки сбора по SSH (install.sh do_ssh): панель узнает его по полному
// тексту с аргументами (AUDIT_RULE в backend/app/collector/checks.py) и не считает находкой
const auditSudoRule = "kaskan-audit ALL=(root) NOPASSWD: /usr/local/libexec/kaskan/kaskan-agent collect --stdout --mode ssh"

// sudoArgsMark - чем заменены аргументы команды в правиле
const sudoArgsMark = "<args>"

// sudoRuleText - правило без аргументов команд: в них бывают пароли и токены (mysql -pСЕКРЕТ,
// curl -H "Authorization: ..."), а панели для находки нужны кто, от чьего имени и какие программы.
// Остаются пользователи, хосты, (runas), теги вида NOPASSWD: и пути команд; аргументы - пометкой
// <args>. Шаблон * и "" (ровно без аргументов) остаются как есть: это не секрет, а смысл правила.
// Правило самой панели (auditSudoRule) не трогается.
func sudoRuleText(rule string) string {
	if rule == auditSudoRule {
		return rule
	}
	head, cmds, ok := strings.Cut(rule, "=")
	if !ok {
		return rule
	}
	specs := splitSudoList(cmds)
	for i, spec := range specs {
		specs[i] = sudoCmndNoArgs(spec)
	}
	lead := ""
	if strings.HasPrefix(cmds, " ") {
		lead = " "
	}
	return head + "=" + lead + strings.Join(specs, ", ")
}

// splitSudoList - список команд по запятым; \, (экранированная запятая) - внутри аргумента
func splitSudoList(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case ',':
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// sudoCmndNoArgs - один элемент списка команд: «(root) NOPASSWD: /usr/bin/x args» -> «(root) NOPASSWD: /usr/bin/x <args>».
// У sudoedit аргументы - редактируемые файлы, они остаются.
func sudoCmndNoArgs(spec string) string {
	f := strings.Fields(spec)
	i := 0
	// (runas), теги (NOPASSWD:, SETENV:), опции (CWD=, TIMEOUT=, ROLE=...) и дайджест sha256:...
	for i < len(f) {
		w := f[i]
		switch {
		case strings.HasPrefix(w, "("):
			for i < len(f) && !strings.HasSuffix(f[i], ")") {
				i++
			}
			i++
			continue
		case strings.HasSuffix(w, ":") && w == strings.ToUpper(w):
			i++
			continue
		case strings.Contains(w, "=") && !strings.HasPrefix(w, "/"):
			i++
			continue
		case strings.HasPrefix(w, "sha224:") || strings.HasPrefix(w, "sha256:") ||
			strings.HasPrefix(w, "sha384:") || strings.HasPrefix(w, "sha512:"):
			i++
			continue
		}
		break
	}
	if i+1 >= len(f) || f[i] == "sudoedit" {
		return strings.Join(f, " ")
	}
	if args := f[i+1:]; len(args) == 1 && (args[0] == "*" || args[0] == `""`) {
		return strings.Join(f, " ")
	}
	return strings.Join(f[:i+1], " ") + " " + sudoArgsMark
}

// sudoersFiles - /etc/sudoers и файлы из /etc/sudoers.d, которые sudo реально читает
// (без точек в имени и без ~ на конце).
func sudoersFiles() []string {
	files := []string{"etc/sudoers"}
	entries, err := os.ReadDir(hostPath("etc/sudoers.d"))
	if err == nil {
		for _, e := range entries {
			n := e.Name()
			if e.IsDir() || strings.Contains(n, ".") || strings.HasSuffix(n, "~") {
				continue
			}
			files = append(files, "etc/sudoers.d/"+n)
		}
	}
	return files
}

var keyTypes = map[string]bool{
	"ssh-rsa": true, "ssh-dss": true, "ssh-ed25519": true, "ssh-ed448": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
	"sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
	"ssh-rsa-cert-v01@openssh.com": true, "ssh-ed25519-cert-v01@openssh.com": true,
	"ecdsa-sha2-nistp256-cert-v01@openssh.com": true,
}

// splitOptions отделяет опции ключа (могут содержать пробелы в кавычках).
func splitOptions(line string) (string, string) {
	inQuote := false
	for i, c := range line {
		switch {
		case c == '"':
			inQuote = !inQuote
		case (c == ' ' || c == '\t') && !inQuote:
			return line[:i], strings.TrimSpace(line[i:])
		}
	}
	return line, ""
}

func optionNames(opts string) []string {
	var names []string
	inQuote := false
	start := 0
	for i := 0; i <= len(opts); i++ {
		if i < len(opts) && opts[i] == '"' {
			inQuote = !inQuote
			continue
		}
		if i == len(opts) || (opts[i] == ',' && !inQuote) {
			part := opts[start:i]
			name, _, _ := strings.Cut(part, "=")
			if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
				names = append(names, clip(name, 40))
			}
			start = i + 1
		}
	}
	return uniqueSorted(names, 20)
}

// parseAuthorizedKeys возвращает тип, отпечаток SHA256 и комментарий каждого ключа.
// Сами ключи и значения опций (команды, адреса) не передаются.
func parseAuthorizedKeys(user, file string, data []byte) []AuthorizedKey {
	var out []AuthorizedKey
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var opts string
		first, rest := splitOptions(line)
		if !keyTypes[first] {
			opts = first
			line = rest
		}
		f := strings.Fields(line)
		if len(f) < 2 || !keyTypes[f[0]] {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(f[1])
		if err != nil {
			continue
		}
		sum := sha256.Sum256(blob)
		k := AuthorizedKey{
			User: user, File: clip(file, 200), Type: f[0],
			Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
			Options:     []string{},
		}
		if len(f) > 2 {
			k.Comment = clip(strings.Join(f[2:], " "), 100)
		}
		if opts != "" {
			k.Options = optionNames(opts)
		}
		out = append(out, k)
	}
	return out
}

// keyFiles раскрывает AuthorizedKeysFile из sshd -T для пользователя.
func keyFiles(pattern string, u passwdEntry) []string {
	if pattern == "" {
		pattern = ".ssh/authorized_keys .ssh/authorized_keys2"
	}
	var out []string
	for _, p := range strings.Fields(pattern) {
		if p == "none" {
			continue
		}
		p = strings.NewReplacer("%%", "%", "%h", u.home, "%u", u.name, "%U", strconv.Itoa(u.uid)).Replace(p)
		if !strings.HasPrefix(p, "/") {
			p = filepath.Join(u.home, p)
		}
		out = append(out, filepath.Clean(p))
	}
	return out
}

func collectUsers(ctx context.Context, r *Report) {
	u := &r.Users
	u.UID0, u.EmptyPassword = []string{}, []string{}
	data, err := readSmall("etc/passwd", 16<<20)
	if err != nil {
		r.addErr("passwd", err)
		return
	}
	entries := parsePasswd(data)
	shadow := map[string]string{}
	if sdata, err := readSmall("etc/shadow", 16<<20); err == nil {
		shadow = parseShadow(sdata)
	} else {
		r.addErr("shadow", err)
	}
	for _, e := range entries {
		state, ok := shadow[e.name]
		if !ok {
			state = "unknown"
		}
		acc := Account{Name: e.name, UID: e.uid, Shell: e.shell, Login: loginShell(e.shell), Password: state}
		u.Accounts = append(u.Accounts, acc)
		if e.uid == 0 {
			u.UID0 = append(u.UID0, e.name)
		}
		if state == "empty" {
			u.EmptyPassword = append(u.EmptyPassword, e.name)
		}
	}
	if gdata, err := readSmall("etc/group", 16<<20); err == nil {
		u.PrivilegedGroups = parseGroups(gdata, privilegedGroups)
	}
	for _, f := range sudoersFiles() {
		if sdata, err := readSmall(f, 4<<20); err == nil {
			u.SudoNopasswd = append(u.SudoNopasswd, parseSudoers("/"+f, sdata)...)
		}
		if len(u.SudoNopasswd) >= maxSudo {
			u.SudoNopasswd = u.SudoNopasswd[:maxSudo]
			break
		}
	}
	pattern := ""
	if r.SSH.Config != nil {
		pattern = r.SSH.Config["authorizedkeysfile"]
	}
	seenFiles := map[string]bool{}
	skippedKeys := 0
	defer func() {
		if skippedKeys > 0 {
			r.addErr("authorized_keys", fmt.Errorf("%d files skipped: not owned by the user or root, "+
				"a link to a file the user cannot read, on a virtual or network filesystem or behind an automount point "+
				"that is not mounted, or not read in %s",
				skippedKeys, userFileTimeout))
		}
	}()
	for _, e := range entries {
		if e.home == "" || e.home == "/" || e.home == "/nonexistent" {
			continue
		}
		for _, f := range keyFiles(pattern, e) {
			if seenFiles[f] {
				continue
			}
			seenFiles[f] = true
			// файл, его каталоги и ссылки - в руках пользователя (readUserFile). Файл в домашнем каталоге
			// читается, только если и ссылки из него ведут внутрь этого каталога
			home := ""
			if pathWithin(f, filepath.Clean(e.home)) {
				home = strings.TrimPrefix(filepath.Clean(e.home), "/")
			}
			kdata, err := readUserFile(ctx, strings.TrimPrefix(f, "/"), 4<<20, home, uint32(e.uid))
			if err != nil {
				if errors.Is(err, errSpecialFS) || errors.Is(err, errBadOwner) || errors.Is(err, errOutsideOfHome) ||
					errors.Is(err, context.DeadlineExceeded) {
					skippedKeys++
				}
				continue
			}
			u.AuthorizedKeys = append(u.AuthorizedKeys, parseAuthorizedKeys(e.name, f, kdata)...)
			if len(u.AuthorizedKeys) >= maxKeys {
				u.AuthorizedKeys = u.AuthorizedKeys[:maxKeys]
				return
			}
		}
	}
	sort.SliceStable(u.AuthorizedKeys, func(i, j int) bool { return u.AuthorizedKeys[i].User < u.AuthorizedKeys[j].User })
}

func uidNames(r *Report) map[int]string {
	m := map[int]string{}
	for _, a := range r.Users.Accounts {
		if _, ok := m[a.UID]; !ok {
			m[a.UID] = a.Name
		}
	}
	return m
}
