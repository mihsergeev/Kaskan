//go:build !go1.21

package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Legacy-сборка (Go 1.20) предлагает панели только TLS 1.2 с ECDHE и AEAD: Go 1.20 по умолчанию предлагал еще обмен
// ключами RSA без PFS, CBC и 3DES. С сервером, у которого есть только такие наборы, соединения быть не должно.
// Вживую на Server 2022 (27.12.2026) так же: ClientHello с шестью наборами, отказ серверам RSA и CBC
func TestLegacyClientOffersOnlyECDHEAEAD(t *testing.T) {
	want := map[uint16]bool{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: true, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: true,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: true, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: true,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: true, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: true,
	}
	start := func(cfg *tls.Config) (*httptest.Server, *http.Client) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		srv.TLS = cfg
		srv.StartTLS()
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		return srv, newHTTPClient(pool, "127.0.0.1")
	}
	var mu sync.Mutex
	var versions, suites []uint16
	srv, client := start(&tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		versions, suites = append([]uint16(nil), h.SupportedVersions...), append([]uint16(nil), h.CipherSuites...)
		mu.Unlock()
		return nil, nil
	}})
	resp, err := client.Get(srv.URL)
	srv.Close()
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(versions) != 1 || versions[0] != tls.VersionTLS12 {
		t.Errorf("offered versions %x, want only TLS 1.2", versions)
	}
	if len(suites) == 0 {
		t.Fatal("no cipher suites offered")
	}
	for _, s := range suites {
		if !want[s] {
			t.Errorf("offered %s: only ECDHE with AEAD is allowed", tls.CipherSuiteName(s))
		}
	}
	for _, only := range [][]uint16{
		{tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256},
	} {
		srv, client := start(&tls.Config{CipherSuites: only, MaxVersion: tls.VersionTLS12})
		if resp, err := client.Get(srv.URL); err == nil {
			resp.Body.Close()
			t.Errorf("connected to a server with only %s", tls.CipherSuiteName(only[0]))
		}
		srv.Close()
	}
}
