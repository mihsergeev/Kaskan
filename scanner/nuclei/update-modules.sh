#!/bin/sh
# Как получены go.mod и go.sum рядом: исходники тега Nuclei (тот же архив и SHA-256, что в
# scanner/Dockerfile) плюс точечные обновления уязвимых модулей до исправленных версий.
# Только патч- и минорные версии; после обновления сборка и go test -short должны проходить
# так же, как на исходном go.mod. Запуск - в образе GO_IMAGE из scanner/Dockerfile, с сетью
# (модули сверяются с sum.golang.org):
#
#   docker run --rm -v "$PWD/src:/src" -v "$PWD/scanner/nuclei:/out" -w /src GO_IMAGE \
#     sh /out/update-modules.sh
#
# где src - распакованный архив тега. Результат - /out/go.mod и /out/go.sum.
# При новом теге Nuclei: обновить NUCLEI_VERSION и NUCLEI_SRC_SHA256, проверить, какие модули
# все еще уязвимы (vulncheck.sh рядом и самопроверка панели), поправить список ниже и пересобрать файлы.
set -eu
export GOTOOLCHAIN=local GOFLAGS=-mod=mod
go mod download
go mod verify
go get \
	github.com/andybalholm/brotli@v1.2.7 \
	github.com/getkin/kin-openapi@v0.149.0 \
	github.com/go-git/go-git/v5@v5.19.2 \
	github.com/go-jose/go-jose/v4@v4.1.6 \
	github.com/gobwas/ws@v1.6.1 \
	github.com/klauspost/compress@v1.20.2 \
	github.com/moby/sys/user@v0.4.1 \
	go.opentelemetry.io/otel@v1.47.0 \
	go.opentelemetry.io/otel/trace@v1.47.0 \
	golang.org/x/crypto@v0.60.0 \
	golang.org/x/mod@v0.43.0 \
	golang.org/x/net@v0.64.0 \
	golang.org/x/text@v0.44.0 \
	google.golang.org/grpc@v1.83.2
go mod tidy
go mod verify
cp go.mod go.sum /out/
