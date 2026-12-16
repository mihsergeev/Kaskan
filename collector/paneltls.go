package main

// Проверка сертификата панели в legacy-сборке (Windows Server 2008 R2 SP1 - 2012 R2). На чистом 2008 R2 в
// хранилище корней нет ISRG Root X1, а автообновление корней Windows (CryptoAPI) идет десятки секунд и все
// равно отвечает «недоверенный корень» - внутри TLS-рукопожатия это выглядело как таймаут сети. Поэтому цепочка
// сначала проверяется встроенным набором корней Mozilla (legacy_roots.pem, тот же, что в
// golang.org/x/crypto/x509roots/fallback) средствами Go, без CryptoAPI. Хранилище Windows - только запасной путь
// (корпоративный CA, TLS-инспекция) и с собственным ограничением времени, чтобы отказ доверия не превращался в
// таймаут рукопожатия.

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// panelTrustError - сертификат панели не прошел проверку ни встроенными корнями, ни хранилищем Windows
type panelTrustError struct{ builtin, system error }

func (e panelTrustError) Error() string {
	return fmt.Sprintf("the panel's TLS certificate is not trusted: built-in Mozilla roots: %v; Windows root store: %v",
		e.builtin, e.system)
}

// verifyPanelCert - проверка цепочки сервера для tls.Config.VerifyConnection (при InsecureSkipVerify: проверка
// здесь целиком). name - host из адреса панели в конфиге: имя сверяется с ним, а не с cs.ServerName, который для
// адреса-IP пуст (SNI не шлется), и тогда x509 не проверял бы имя вовсе. roots - встроенные корни; system -
// проверка хранилищем ОС (x509.Certificate.Verify без Roots), не дольше wait.
func verifyPanelCert(cs tls.ConnectionState, name string, roots *x509.CertPool,
	system func(*x509.Certificate, x509.VerifyOptions) error, wait time.Duration) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("the panel sent no TLS certificate")
	}
	if name == "" {
		return errors.New("no panel host name to check the TLS certificate against")
	}
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	leaf := cs.PeerCertificates[0]
	opts := x509.VerifyOptions{DNSName: name, Intermediates: inter, Roots: roots}
	_, err := leaf.Verify(opts)
	if err == nil {
		return nil
	}
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &hostErr) || errors.As(err, &invalid) {
		return err // имя или срок не те - хранилище ОС этого не исправит
	}
	if system == nil {
		return panelTrustError{builtin: err, system: errors.New("not used")}
	}
	opts.Roots = nil
	done := make(chan error, 1)
	go func() { done <- system(leaf, opts) }()
	select {
	case serr := <-done:
		if serr == nil {
			return nil
		}
		return panelTrustError{builtin: err, system: serr}
	case <-time.After(wait):
		return panelTrustError{builtin: err, system: fmt.Errorf("no answer in %s (the automatic root "+
			"update of Windows is slow or unreachable)", wait)}
	}
}

func systemVerify(c *x509.Certificate, opts x509.VerifyOptions) error {
	_, err := c.Verify(opts)
	return err
}
