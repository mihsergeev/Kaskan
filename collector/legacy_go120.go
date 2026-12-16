//go:build !go1.21

package main

import (
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"sync"
	"time"
)

// legacyToolchain - агент собран Go 1.20 (legacy-сборка для Windows Server 2008 R2 SP1 - 2012 R2, legacy.mod).
// Исправлений безопасности для Go 1.20 больше нет: HTTP-клиент такой сборки сужен до того, что нужно агенту
// (newHTTPClient), принятые уязвимости стандартной библиотеки - vuln-accepted-legacy.txt.
const legacyToolchain = true

// legacyRootsPEM - корни Mozilla из golang.org/x/crypto/x509roots/fallback (версия и хэш - go.mod и go.sum
// обычной сборки; совпадение файла с модулем проверяет TestLegacyRootsBundle)
//
//go:embed legacy_roots.pem
var legacyRootsPEM []byte

var (
	legacyRootsOnce sync.Once
	legacyRootPool  *x509.CertPool
)

// legacySystemWait - сколько ждать проверки хранилищем Windows (запасной путь, paneltls.go). Рукопожатие
// legacy-сборки ждет дольше (legacyHandshakeTimeout), чтобы отказ доверия пришел своей ошибкой.
const (
	legacySystemWait       = 20 * time.Second
	legacyHandshakeTimeout = 45 * time.Second
)

// applyLegacyTLS - сертификат панели проверяется встроенными корнями, затем хранилищем Windows (paneltls.go).
// Только когда своих корней (CA кластера) не задано. host - из адреса панели (имя в сертификате сверяется с ним).
func applyLegacyTLS(cfg *tls.Config, host string) {
	legacyRootsOnce.Do(func() {
		legacyRootPool = x509.NewCertPool()
		legacyRootPool.AppendCertsFromPEM(legacyRootsPEM)
	})
	pool := legacyRootPool
	// проверка не отключается: она целиком в VerifyConnection (имя, срок, цепочка)
	cfg.InsecureSkipVerify = true //nolint:gosec
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		return verifyPanelCert(cs, host, pool, systemVerify, legacySystemWait)
	}
}
