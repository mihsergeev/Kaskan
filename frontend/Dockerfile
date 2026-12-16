FROM node:26.12.0-alpine3.24@sha256:6f08a523443ddedf52941874c203475b0ad503e859ad70cb26ab8be9a517dbd5 AS build
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY index.html tsconfig*.json vite.config.ts ./
COPY scripts ./scripts
COPY public ./public
COPY src ./src
RUN npm run lint && npm run check-i18n && npm test && npm run build

FROM nginx:1.31.10-alpine3.24@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae AS web
# zlib - точечно, по точной версии из подписанного репозитория Alpine (исправление CVE в
# 1.4-r0), без общего upgrade: SBOM ниже снимается уже с ним. Убрать ARG и apk add, когда
# базовый образ nginx получит эту версию (или новее).
ARG ZLIB_VERSION=1.4-r0
RUN apk add --no-cache "zlib=${ZLIB_VERSION}"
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
