package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// testChain - CA и сертификат сервера panel.example.invalid, подписанный им
func testChain(t *testing.T, notAfter time.Time) (ca, leaf *x509.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "panel"},
		DNSNames: []string{"panel.example.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ = x509.ParseCertificate(der)
	return ca, leaf
}

func TestVerifyPanelCert(t *testing.T) {
	ca, leaf := testChain(t, time.Now().Add(12*time.Hour))
	cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, ServerName: "panel.example.invalid"}
	const name = "panel.example.invalid"
	withCA := x509.NewCertPool()
	withCA.AddCert(ca)
	empty := x509.NewCertPool()
	called := false
	sysOK := func(*x509.Certificate, x509.VerifyOptions) error { called = true; return nil }
	sysFail := func(*x509.Certificate, x509.VerifyOptions) error { return errors.New("UntrustedRoot") }
	sysHang := func(*x509.Certificate, x509.VerifyOptions) error { time.Sleep(time.Second); return nil }

	// встроенные корни подходят: хранилище ОС не спрашивается
	if err := verifyPanelCert(cs, name, withCA, sysOK, time.Second); err != nil || called {
		t.Fatalf("builtin roots: %v, system called %v", err, called)
	}
	// корня нет среди встроенных - запасной путь через хранилище ОС (корпоративный CA)
	if err := verifyPanelCert(cs, name, empty, sysOK, time.Second); err != nil || !called {
		t.Fatalf("system fallback: %v, called %v", err, called)
	}
	// не доверяют ни те, ни другие: ошибка доверия, а не сети
	err := verifyPanelCert(cs, name, empty, sysFail, time.Second)
	var trust panelTrustError
	if !errors.As(err, &trust) || !strings.Contains(err.Error(), "UntrustedRoot") {
		t.Fatalf("both fail: %v", err)
	}
	// хранилище ОС молчит (автообновление корней): своя ошибка за wait, а не таймаут рукопожатия
	start := time.Now()
	err = verifyPanelCert(cs, name, empty, sysHang, 100*time.Millisecond)
	if !errors.As(err, &trust) || !strings.Contains(err.Error(), "no answer in 100ms") || time.Since(start) > 900*time.Millisecond {
		t.Fatalf("system hangs: %v after %s", err, time.Since(start))
	}
	// чужое имя: хранилище ОС не спрашивается, ошибка имени
	called = false
	err = verifyPanelCert(cs, "other.example.invalid", withCA, sysOK, time.Second)
	var host x509.HostnameError
	if !errors.As(err, &host) || called {
		t.Fatalf("wrong name: %v, called %v", err, called)
	}
	// панель по IP: SNI нет и cs.ServerName пуст (Go 1.20 и 1.27), имя все равно сверяется с адресом из конфига
	noSNI := cs
	noSNI.ServerName = ""
	if err := verifyPanelCert(noSNI, "192.0.2.10", withCA, sysOK, time.Second); !errors.As(err, &host) {
		t.Fatalf("certificate for another name accepted for an IP panel: %v", err)
	}
	if err := verifyPanelCert(noSNI, "", withCA, sysOK, time.Second); err == nil {
		t.Fatal("certificate accepted without a name to check")
	}
	// просроченный сертификат
	ca2, old := testChain(t, time.Now().Add(-time.Minute))
	pool2 := x509.NewCertPool()
	pool2.AddCert(ca2)
	err = verifyPanelCert(tls.ConnectionState{PeerCertificates: []*x509.Certificate{old}, ServerName: "panel.example.invalid"},
		name, pool2, sysOK, time.Second)
	var invalid x509.CertificateInvalidError
	if !errors.As(err, &invalid) {
		t.Fatalf("expired: %v", err)
	}
	if err := verifyPanelCert(tls.ConnectionState{}, name, withCA, sysOK, time.Second); err == nil {
		t.Fatal("no certificate accepted")
	}
	// ошибки доверия установщик называет ошибками сертификата, а не недоступностью панели
	for _, in := range []error{
		panelTrustError{builtin: errors.New("x"), system: errors.New("y")},
		x509.UnknownAuthorityError{},
	} {
		got := installPanelError(&wrapErr{in}, "https://panel.example.invalid").Error()
		if !strings.Contains(got, "not trusted") || strings.Contains(got, "unreachable") {
			t.Fatalf("%T: %s", in, got)
		}
	}
	if got := installPanelError(&wrapErr{host}, "https://panel.example.invalid").Error(); !strings.Contains(got, "does not fit") {
		t.Fatalf("hostname: %s", got)
	}
}

// wrapErr - как *url.Error у http.Client: ошибка рукопожатия обернута
type wrapErr struct{ err error }

func (w *wrapErr) Error() string { return "Get \"https://panel.example.invalid/x\": " + w.err.Error() }
func (w *wrapErr) Unwrap() error { return w.err }
