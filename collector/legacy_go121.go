//go:build go1.21

package main

import "crypto/tls"

// legacyToolchain - см. legacy_go120.go: обычная сборка (Go 1.21+)
const legacyToolchain = false

const legacyHandshakeTimeout = 0

// applyLegacyTLS - только для legacy-сборки (legacy_go120.go)
func applyLegacyTLS(*tls.Config, string) {}
