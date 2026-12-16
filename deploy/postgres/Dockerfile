# PostgreSQL 19 (вышел 19.11.2026). Пиним по дайджесту: плавающий тег молча
# переносит базу на другую сборку.
FROM postgres:19.0-alpine3.24@sha256:8b0ff4cdf221f0c53d7fcda681d3b461be725c492cd881c5ec9c0ad25023f188 AS db
# libxml2 - точечно, по точной версии из подписанного репозитория Alpine (исправление CVE
# появилось в -r3; -r3 из репозитория уже удален, поэтому -r5), без общего upgrade. Убрать
# ARG и apk add, когда базовый образ получит эту версию.
#
# Без gosu: официальный entrypoint вызывает его, только когда стартует от root, чтобы
# выдать каталог данных пользователю postgres и сбросить права. Образ сразу запускается от
# postgres (uid/gid 70), а gosu (Go 1.24.6 и x/sys 0.1.0 с десятками CVE) удален. Каталог
# данных на хосте должен принадлежать uid 70: для новой установки его выдает разовый
# сервис db-init в compose.yml, у существующей базы файлы уже принадлежат postgres.
ARG LIBXML2_VERSION=2.13.9-r5
RUN apk add --no-cache "libxml2=${LIBXML2_VERSION}" \
    && rm /usr/local/bin/gosu

# --- SBOM для самопроверки панели (backend/app/selfcheck) ---
# Trivy - та же версия и те же SHA-256, что в backend/Dockerfile (ops/check-consistency.py
# сверяет). Скачивается с проверкой суммы, анализ образа - без сети. Бэкенд читает SBOM
# через pg_read_file: другого канала к контейнеру базы у него нет.
FROM db AS sbom
ARG TARGETARCH=amd64
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_SHA256_AMD64=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG TRIVY_SHA256_ARM64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3
WORKDIR /tmp/sbom
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) T=Linux-64bit; TS=$TRIVY_SHA256_AMD64 ;; \
      arm64) T=Linux-ARM64; TS=$TRIVY_SHA256_ARM64 ;; \
      *) echo "unsupported arch $TARGETARCH"; exit 1 ;; \
    esac; \
    for i in 1 2 3; do \
      wget -q -T 60 -O trivy.tgz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${T}.tar.gz" && break; \
      rm -f trivy.tgz; sleep 5; \
    done; \
    echo "$TS  trivy.tgz" | sha256sum -c -; \
    tar -xzf trivy.tgz trivy; \
    rm trivy.tgz
RUN --network=none ./trivy rootfs --quiet --offline-scan --cache-dir /tmp/sbom/cache --format cyclonedx \
       --skip-dirs /proc --skip-dirs /sys --skip-dirs /dev --skip-dirs /tmp \
       --output /tmp/sbom/db.cdx.json /

FROM db
COPY --from=sbom /tmp/sbom/db.cdx.json /usr/share/kaskan/sbom/db.cdx.json
USER postgres
