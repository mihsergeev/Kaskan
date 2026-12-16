//go:build go1.23

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"os"
	"testing"

	"golang.org/x/crypto/x509roots/fallback/bundle"
)

const legacyRootsHeader = "# Mozilla roots for the legacy Windows build (legacy_go120.go), generated from\n" +
	"# golang.org/x/crypto/x509roots/fallback/bundle (version and hash: go.mod, go.sum).\n" +
	"# Roots with a distrust-after date are left out: Go 1.20 cannot apply that constraint.\n" +
	"# Regenerate: KASKAN_UPDATE_ROOTS=1 go test -run TestLegacyRootsBundle .\n"

// isrgRootX1 - SHA-256 корня Let's Encrypt ISRG Root X1 (на чистом 2008 R2 его нет в хранилище Windows)
const isrgRootX1 = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"

// TestLegacyRootsBundle - legacy_roots.pem байт в байт тот, что получается из закрепленного модуля: правка руками
// или устаревший файл после обновления модуля - провал теста
func TestLegacyRootsBundle(t *testing.T) {
	var want bytes.Buffer
	want.WriteString(legacyRootsHeader)
	n, isrg := 0, false
	for r := range bundle.Roots() {
		if r.Constraint != nil {
			continue
		}
		sum := sha256.Sum256(r.Certificate)
		isrg = isrg || hex.EncodeToString(sum[:]) == isrgRootX1
		if err := pem.Encode(&want, &pem.Block{Type: "CERTIFICATE", Bytes: r.Certificate}); err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n < 100 || !isrg {
		t.Fatalf("bundle: %d roots, ISRG Root X1 %v", n, isrg)
	}
	if os.Getenv("KASKAN_UPDATE_ROOTS") == "1" {
		if err := os.WriteFile("legacy_roots.pem", want.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile("legacy_roots.pem")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatal("legacy_roots.pem differs from golang.org/x/crypto/x509roots/fallback: " +
			"KASKAN_UPDATE_ROOTS=1 go test -run TestLegacyRootsBundle .")
	}
}
