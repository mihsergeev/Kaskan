//go:build linux

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// Отчет уходит в панель; если панель взломана, все из отчета у атакующего.
// Поэтому секреты сервера в отчет не попадают. Данные синтетические.

const secretMarker = "S3cr3t-Synth3tic"

// В inspect у Docker есть Env, Cmd, Entrypoint, Args и все метки - там часто
// пароли. Коллектор берет из inspect только настройки безопасности.
func TestDockerInspectDropsSecrets(t *testing.T) {
	doc := `{"Id":"4f1c2b3a5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70","Name":"/db",
"Image":"sha256:abc123","Path":"/entrypoint.sh","Args":["--password=` + secretMarker + `"],
"State":{"Status":"running","Running":true,"Pid":4242},
"Config":{"Image":"example.invalid/db:16","User":"999",
 "Env":["POSTGRES_PASSWORD=` + secretMarker + `","AWS_SECRET_ACCESS_KEY=` + secretMarker + `"],
 "Cmd":["postgres","-c","password=` + secretMarker + `"],"Entrypoint":["/entrypoint.sh"],
 "Labels":{"com.docker.compose.project":"ops","traefik.http.middlewares.auth.basicauth.users":"admin:` + secretMarker + `"},
 "Healthcheck":{"Test":["CMD-SHELL","pg_isready -U app -p ` + secretMarker + `"]}},
"HostConfig":{"Privileged":false,"NetworkMode":"bridge","RestartPolicy":{"Name":"always"}},
"Mounts":[],"NetworkSettings":{"Ports":{}},"GraphDriver":{"Data":null}}`
	var d inspectDoc
	if err := json.Unmarshal([]byte(doc), &d); err != nil {
		t.Fatal(err)
	}
	c := containerFromInspect(d)
	if !c.Healthcheck || c.Compose != "ops" {
		t.Fatalf("container: %+v", c)
	}
	if out := mustJSON(t, c); strings.Contains(out, secretMarker) {
		t.Fatalf("secret leaked into report: %s", out)
	}
}

func TestRedactURLUserinfo(t *testing.T) {
	in := `{"components":[{"name":"lib","properties":[
{"name":"syft:metadata:directURLOrigin:url","value":"git+https://ci:` + secretMarker + `@git.example.invalid/team/lib.git"},
{"name":"syft:metadata:resolved","value":"https://npm-token-` + secretMarker + `@registry.example.invalid/a/-/a-1.0.0.tgz"},
{"name":"amp","value":"https://u:p&` + secretMarker + `@x.example.invalid/"},
{"name":"plain","value":"https://registry.example.invalid/a/-/a-1.0.0.tgz"},
{"name":"mail","value":"ops@example.invalid"},
{"name":"scp","value":"git@github.com:org/repo.git"}]}]}`
	out := string(redactURLUserinfo([]byte(in)))
	if strings.Contains(out, secretMarker) {
		t.Fatalf("credentials left: %s", out)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("invalid json after redaction: %s", out)
	}
	for _, keep := range []string{
		"git+https://git.example.invalid/team/lib.git", "https://registry.example.invalid/a/-/a-1.0.0.tgz",
		"https://x.example.invalid/", "ops@example.invalid", "git@github.com:org/repo.git",
	} {
		if !strings.Contains(out, keep) {
			t.Errorf("lost %q: %s", keep, out)
		}
	}
}

func TestRedactURLQuery(t *testing.T) {
	in := `{"components":[{"name":"lib","purl":"pkg:npm/lib@1.0.0?vcs_url=git%2Bhttps","properties":[
{"name":"syft:metadata:resolved","value":"https://registry.example.invalid/a/-/a-1.0.0.tgz?token=` + secretMarker + `"},
{"name":"frag","value":"git+https://git.example.invalid/team/lib.git#access_token=` + secretMarker + `"},
{"name":"esc","value":"https://x.example.invalid/p&q?sig=` + secretMarker + `\"x&y=1"},
{"name":"text","value":"see https://docs.example.invalid/a?k=` + secretMarker + ` for details"},
{"name":"plain","value":"https://registry.example.invalid/b/-/b-2.0.0.tgz"}]}],
"externalReferences":[{"type":"vcs","url":"https://git.example.invalid/c.git#main"}]}`
	if !json.Valid([]byte(in)) {
		t.Fatalf("bad test input: %s", in)
	}
	out := string(redactURLQuery([]byte(in)))
	if strings.Contains(out, secretMarker) {
		t.Fatalf("query left: %s", out)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("invalid json after redaction: %s", out)
	}
	for _, keep := range []string{
		`"pkg:npm/lib@1.0.0?vcs_url=git%2Bhttps"`, `"https://registry.example.invalid/a/-/a-1.0.0.tgz"`,
		`"git+https://git.example.invalid/team/lib.git"`, `"https://x.example.invalid/p&q"`,
		`"see https://docs.example.invalid/a for details"`, `"https://registry.example.invalid/b/-/b-2.0.0.tgz"`,
		`"https://git.example.invalid/c.git"`,
	} {
		if !strings.Contains(out, keep) {
			t.Errorf("lost %s: %s", keep, out)
		}
	}
}

// -ldflags Go-бинарника (-X main.apiKey=...) не идут в отчет: Syft 1.58 настройки сборки в CycloneDX не пишет, а
// агент еще и убирает их из метаданных (на случай, если новая версия Syft начнет), платформа и ревизия остаются
func TestSBOMDropsGoLdflags(t *testing.T) {
	for _, meta := range []any{
		pkg.GolangBinaryBuildinfoEntry{MainModule: "example.invalid/app", BuildSettings: pkg.KeyValues{
			{Key: "-ldflags", Value: "-X main.apiKey=" + secretMarker}, {Key: "GOOS", Value: "linux"},
			{Key: "CGO_LDFLAGS", Value: "-L/opt/" + secretMarker}, {Key: "vcs.revision", Value: "0123abcd"},
		}},
		&pkg.GolangBinaryBuildinfoEntry{MainModule: "example.invalid/app", BuildSettings: pkg.KeyValues{
			{Key: "-gcflags", Value: secretMarker}, {Key: "GOOS", Value: "linux"}, {Key: "vcs.revision", Value: "0123abcd"},
		}},
	} {
		p := pkg.Package{Name: "example.invalid/app", Version: "v1.2.3", Type: pkg.GoModulePkg, Metadata: meta}
		p.SetID()
		id := p.ID()
		s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(p)}}
		redactGoBuildSettings(s)
		got := s.Artifacts.Packages.Package(id)
		if got == nil {
			t.Fatal("package lost or its ID changed")
		}
		m, ok := got.Metadata.(pkg.GolangBinaryBuildinfoEntry)
		if !ok {
			t.Fatalf("metadata %T", got.Metadata)
		}
		var keys []string
		for _, kv := range m.BuildSettings {
			keys = append(keys, kv.Key)
		}
		if strings.Join(keys, " ") != "GOOS vcs.revision" || m.MainModule != "example.invalid/app" {
			t.Fatalf("build settings %v, main module %q", keys, m.MainModule)
		}
		doc, count, err := encodeSBOM(s)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(doc), secretMarker) || !strings.Contains(string(doc), "example.invalid/app") {
			t.Fatalf("sbom: %s", doc)
		}
		if count[string(pkg.GoModulePkg)] != 1 {
			t.Errorf("package count %v", count)
		}
	}
}
