# PostgreSQL 19 (вышел 19.11.2026). Пиним по дайджесту: плавающий тег молча
# переносит базу на другую сборку.
FROM postgres:19.0-alpine3.24@sha256:aa5f1dbf672ed8bedc75f350272ce9614808adb0891aeed17ddcc7178b210cb4 AS db
# busybox - точечно, по точной версии из подписанного репозитория Alpine (исправление
# CVE-2026-140044 в 1.37.0-r32; -r32 из репозитория уже удален, поэтому -r34), без общего
# upgrade. Убрать ARG и apk add, когда базовый образ получит эту версию.
#
# Без gosu: официальный entrypoint вызывает его, только когда стартует от root, чтобы
# выдать каталог данных пользователю postgres и сбросить права. Образ сразу запускается от
# postgres (uid/gid 70), а gosu (Go 1.24.6 и x/sys 0.1.0 с десятками CVE) удален. Каталог
# данных на хосте должен принадлежать uid 70: для новой установки его выдает разовый
# сервис db-init в compose.yml, у существующей базы файлы уже принадлежат postgres.
ARG BUSYBOX_VERSION=1.37.0-r34
RUN apk add --no-cache "busybox=${BUSYBOX_VERSION}" "busybox-binsh=${BUSYBOX_VERSION}" \
      "ssl_client=${BUSYBOX_VERSION}" \
    && rm /usr/local/bin/gosu

# --- SBOM для самопроверки панели (backend/app/selfcheck) ---
# Trivy - та же версия и те же SHA-256, что в backend/Dockerfile (ops/check-consistency.py
# сверяет). Скачивается с проверкой суммы, анализ образа - без сети. Бэкенд читает SBOM
# через pg_read_file: другого канала к контейнеру базы у него нет.
FROM db AS sbom
ARG TARGETARCH=amd64
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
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
