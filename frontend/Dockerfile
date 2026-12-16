FROM node:26.15.0-alpine3.24@sha256:5ad993aa6dbdfde1ee44f2e9d3cfba127e9985815965d4269b7ade77b54a8392 AS build
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY index.html tsconfig*.json vite.config.ts ./
COPY scripts ./scripts
COPY public ./public
COPY src ./src
RUN npm run lint && npm run check-i18n && npm test && npm run build

FROM nginx:1.31.11-alpine3.24@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8 AS web
# zlib и busybox - точечно, по точной версии из подписанного репозитория Alpine (исправления
# CVE в zlib 1.4-r0 и в busybox 1.37.0-r32, CVE-2026-140044; -r32 из репозитория уже удален,
# поэтому -r34), без общего upgrade: SBOM ниже снимается уже с ними. Убрать ARG и пакет из
# apk add, когда базовый образ nginx получит эту версию (или новее).
ARG ZLIB_VERSION=1.4-r0
ARG BUSYBOX_VERSION=1.37.0-r34
RUN apk add --no-cache "zlib=${ZLIB_VERSION}" "busybox=${BUSYBOX_VERSION}" \
      "busybox-binsh=${BUSYBOX_VERSION}" "ssl_client=${BUSYBOX_VERSION}"
COPY nginx.conf /etc/nginx/nginx.conf
COPY security-headers.conf gzip.conf /etc/nginx/
# адрес бэкенда, токен своего прокси и закрытие порта SBOM от сети caddy (nginx.conf, include из /tmp)
COPY --chmod=0755 kaskan-edge.sh /docker-entrypoint.d/40-kaskan-edge.sh
RUN rm -f /etc/nginx/conf.d/default.conf
COPY --from=build /build/dist /usr/share/nginx/html

# --- SBOM для самопроверки панели (backend/app/selfcheck) ---
# Trivy - та же версия и те же SHA-256, что в backend/Dockerfile (ops/check-consistency.py
# сверяет). Скачивается с проверкой суммы, сам анализ - без сети. Состав образа nginx и
# npm-зависимости интерфейса из package-lock.json (без devDependencies: в сборку они не входят).
FROM web AS sbom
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
COPY package.json package-lock.json /tmp/sbom/lock/
RUN --network=none mkdir -p /tmp/sbom/out \
    && ./trivy rootfs --quiet --offline-scan --cache-dir /tmp/sbom/cache --format cyclonedx \
       --skip-dirs /proc --skip-dirs /sys --skip-dirs /dev --skip-dirs /tmp \
       --output /tmp/sbom/out/frontend.cdx.json / \
    && ./trivy fs --quiet --offline-scan --cache-dir /tmp/sbom/cache --format cyclonedx \
       --output /tmp/sbom/out/frontend-npm.cdx.json /tmp/sbom/lock

FROM web
# бэкенд забирает SBOM с внутреннего порта 8081 (nginx.conf), наружу он не публикуется
COPY --from=sbom /tmp/sbom/out/ /usr/share/kaskan/sbom/
# uid 101 - пользователь nginx из базового образа
USER 101
EXPOSE 8080
CMD ["nginx", "-g", "daemon off;"]
