# PostgreSQL 19 (вышел 19.11.2026). Пиним по дайджесту: плавающий тег молча
# переносит базу на другую сборку.
FROM postgres:19.0-alpine3.25@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8 AS db
# busybox - точечно из подписанного репозитория Alpine, без общего upgrade: в базе 1.38.0-r9, а
# CVE-2026-38753, CVE-2026-124747 и CVE-2026-38755 исправлены в -r10..-r13. Не pkg=версия: Alpine
# держит в репозитории только последнюю сборку ветки, и точная ревизия ломает сборку с нуля после
# следующего выпуска (так 1.37.0-r34 сменилась на -r35). Ставим текущую сборку и проверяем нижнюю
# границу BUSYBOX_MIN. Убрать ARG и apk add, когда базовый образ получит эту версию (или новее).
#
# Без gosu: официальный entrypoint вызывает его, только когда стартует от root, чтобы
# выдать каталог данных пользователю postgres и сбросить права. Образ сразу запускается от
# postgres (uid/gid 70), а gosu (Go 1.24.6 и x/sys 0.1.0 с десятками CVE) удален. Каталог
# данных на хосте должен принадлежать uid 70: для новой установки его выдает разовый
# сервис db-init в compose.yml, у существующей базы файлы уже принадлежат postgres.
ARG BUSYBOX_MIN=1.38.0-r13
RUN apk add --no-cache --upgrade busybox busybox-binsh ssl_client \
    && for p in busybox busybox-binsh ssl_client; do \
         v=$(apk info -v 2>/dev/null | sed -n "s/^$p-\([0-9].*\)$/\1/p"); \
         [ -n "$v" ] && [ "$(apk version -t "$v" "$BUSYBOX_MIN")" != "<" ] \
           || { echo "$p ${v:-?} < $BUSYBOX_MIN" >&2; exit 1; }; \
       done \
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
