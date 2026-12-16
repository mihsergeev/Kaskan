package main

import "encoding/json"

// Разделы отчета, которых на Windows нет: Docker и containerd, hardening Linux, владельцы и
// целостность файлов SBOM, правила nftables/iptables. Их типы с логикой сбора живут в файлах
// Linux; здесь - пустые заглушки, чтобы общий Report собирался и на Windows. В JSON они дают
// то же, что пустые разделы: nil-указатели и пустые срезы опускаются или пусты, hardening - {}.

type Hardening struct{}

type FileOwners struct{}

type FileIntegrity struct{}

type Binaries struct{}

type PortAccess struct{}

type FirewallInput struct{}

type DockerDaemon struct{}

type Container struct{}

type ImageSBOM struct{}

type fwRaw struct{}

// reportRawDocs - готовые SBOM в отчете (common.go, writeReportJSON); у Windows SBOM нет
func reportRawDocs(r *Report) []*json.RawMessage { return []*json.RawMessage{&r.SBOM} }
