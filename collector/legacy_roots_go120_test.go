//go:build !go1.21

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"testing"
)

// TestLegacyRootsParse - Go 1.20 разбирает все встроенные корни, ISRG Root X1 среди них, и проверка в
// legacy-клиенте включена (VerifyConnection вместо системной)
func TestLegacyRootsParse(t *testing.T) {
	rest, n, isrg := legacyRootsPEM, 0, false
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatalf("root %d: %v", n, err)
		}
		sum := sha256.Sum256(c.Raw)
		isrg = isrg || hex.EncodeToString(sum[:]) == "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"
		n++
	}
	if n < 100 || !isrg {
		t.Fatalf("%d roots, ISRG Root X1 %v", n, isrg)
	}
	cfg := &tls.Config{}
	applyLegacyTLS(cfg, "panel.example.invalid")
	if cfg.VerifyConnection == nil || !cfg.InsecureSkipVerify {
		t.Fatal("legacy TLS verification is not set")
	}
	if c := newHTTPClient(nil, "panel.example.invalid").Transport.(*http.Transport); c.TLSClientConfig.VerifyConnection == nil ||
		c.TLSHandshakeTimeout != legacyHandshakeTimeout {
		t.Fatal("the legacy client does not use the built-in roots")
	}
	// свой CA (кластер) - обычная проверка с ним, без встроенных корней
	if c := newHTTPClient(x509.NewCertPool(), "panel.example.invalid").Transport.(*http.Transport); c.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("custom roots must keep the standard verification")
	}
}
