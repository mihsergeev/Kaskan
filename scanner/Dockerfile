# Сканер: отдельный контейнер без доступа к базе и ключам панели.
#
# Инструменты закреплены по точной версии и SHA-256. Для шаблонов Nuclei и testssl.sh суммы
# архивов тегов зафиксированы при добавлении версии (testssl.sh своих сумм не публикует).
# Сканеры сами бывают целью атак на цепочку поставки (Trivy, март 2026),
# поэтому обновление версии - только вместе с обновлением суммы и ревью.
ARG PY_BASE=python:3.14.11-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
# тот же образ Go, что у коллектора (lab.py, .github/workflows/ci.yml)
ARG GO_IMAGE=golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868
ARG NUCLEI_VERSION=3.11.1

# --- Nuclei из исходников ---
# Релизный бинарник v3.11.1 собран Go 1.26.5 и несет github.com/andybalholm/brotli v1.2.0
# (CVE-2026-111497, в KEV), а также уязвимые x/net, x/crypto, grpc, go-jose, go-git, otel и
# stdlib 1.26.5. Релиза новее нет, поэтому собираем тот же тег сами: архив исходников по
# SHA-256, свежий Go и go.mod/go.sum из nuclei/ с точечно обновленными модулями (только
# патч- и минорные версии, как они получены - nuclei/update-modules.sh).
# go.sum фиксирует хэш каждого модуля: скачанное сверяется с ним, сеть нужна только для
# go mod download, сама сборка идет без сети. Флаги - как в .goreleaser.yml релиза.
FROM ${GO_IMAGE} AS nuclei
ARG NUCLEI_VERSION
ARG NUCLEI_SRC_SHA256=64c6e21eb8cd141d39cbb0241228fb40fd4370dbe39dc9f13e1069c718b711f9
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOEXPERIMENT=greenteagc
WORKDIR /src
RUN wget -q -T 60 -O /tmp/src.tar.gz \
      "https://github.com/projectdiscovery/nuclei/archive/refs/tags/v${NUCLEI_VERSION}.tar.gz" \
    && echo "${NUCLEI_SRC_SHA256}  /tmp/src.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/src.tar.gz --strip-components=1 \
    && rm /tmp/src.tar.gz
COPY nuclei/go.mod nuclei/go.sum ./
RUN go mod download && go mod verify
RUN --network=none \
    go build -trimpath -pgo=auto -ldflags "-s -w" -o /opt/bin/nuclei ./cmd/nuclei \
    && /opt/bin/nuclei -version -disable-update-check

FROM ${PY_BASE} AS tools
ARG NUCLEI_VERSION
ARG TEMPLATES_VERSION=10.5.2
ARG TEMPLATES_SHA256=016b7abbf931d4d1a851a5a568e44510dc61691dc8a5202e3b24e701515ec574
ARG TESTSSL_VERSION=3.2.5
ARG TESTSSL_SHA256=23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN curl -fsSL -o templates.tar.gz \
      "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${TEMPLATES_VERSION}.tar.gz" \
    && echo "${TEMPLATES_SHA256}  templates.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/nuclei-templates \
    && tar -xzf templates.tar.gz -C /opt/nuclei-templates --strip-components=1 \
    && curl -fsSL -o testssl.tar.gz \
      "https://github.com/testssl/testssl.sh/archive/refs/tags/v${TESTSSL_VERSION}.tar.gz" \
    && echo "${TESTSSL_SHA256}  testssl.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/testssl \
    && tar -xzf testssl.tar.gz -C /opt/testssl --strip-components=1 \
    && rm -rf /opt/nuclei-templates/.github /opt/testssl/.git* \
    && printf 'nuclei=%s\ntemplates=%s\ntestssl=%s\n' "${NUCLEI_VERSION}" "${TEMPLATES_VERSION}" "${TESTSSL_VERSION}" > /opt/tool-versions

# Trivy только для SBOM образа (самопроверка панели, backend/app/selfcheck): в рабочий образ
# не попадает. Та же версия и те же SHA-256, что в backend/Dockerfile (ops/check-consistency.py).
FROM tools AS trivy
ARG TARGETARCH=amd64
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) T=Linux-64bit; TS=$TRIVY_SHA256_AMD64 ;; \
      arm64) T=Linux-ARM64; TS=$TRIVY_SHA256_ARM64 ;; \
      *) echo "unsupported arch $TARGETARCH"; exit 1 ;; \
    esac; \
    curl -fsSL -o trivy.tgz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${T}.tar.gz"; \
    echo "$TS  trivy.tgz" | sha256sum -c -; \
    mkdir -p /opt/sbom-tools; \
    tar -xzf trivy.tgz -C /opt/sbom-tools trivy; \
    rm trivy.tgz

# --- зависимости Python: их ставит pip сборочной стадии, в рабочий образ идет только venv ---
FROM ${PY_BASE} AS pydeps
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
# pip базового образа (26.2.2) несет вендорные urllib3 2.7.0 и msgpack 1.1.2 с уязвимостями:
# и для сборки ставим 26.3 по точной версии и SHA-256 колеса с PyPI.
ARG PIP_VERSION=26.3
ARG PIP_SHA256=f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13
RUN echo "pip==${PIP_VERSION} --hash=sha256:${PIP_SHA256}" > /tmp/pip.req \
    && pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/pip.req \
    && rm /tmp/pip.req \
    && python -m venv --without-pip /opt/venv
COPY requirements.lock /tmp/
RUN pip --python /opt/venv/bin/python install --no-cache-dir --require-hashes --only-binary=:all: \
      -r /tmp/requirements.lock

FROM pydeps AS pydeps-dev
COPY requirements-dev.lock /tmp/
RUN pip --python /opt/venv/bin/python install --no-cache-dir --require-hashes --only-binary=:all: \
      -r /tmp/requirements-dev.lock

FROM ${PY_BASE} AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/srv \
    PATH=/opt/venv/bin:/opt/bin:/opt/testssl:$PATH \
    HOME=/tmp \
    KASKAN_NUCLEI_TEMPLATES=/opt/nuclei-templates
# Зависимости testssl.sh: bash, ps, hexdump, dig; ssh - сбор коллектором по
# SSH. Пакеты Debian подписаны, база закреплена по дайджесту.
# login.defs и passwd (shadow) - точечно, по точной версии из подписанного репозитория
# (исправление CVE-2026-150246 в 1:4.17.5-0+deb13u1), без общего upgrade. Убрать ARG и строку
# пакетов, когда базовый образ получит эту версию (или новее).
# pip рабочему образу не нужен: удаляем его и колесо ensurepip вместе с вендорными
# setuptools 70.3.0 (pkg_resources), urllib3 и msgpack. Код и зависимости их не импортируют.
ARG SHADOW_VERSION=1:4.17.5-0+deb13u1
RUN apt-get update && apt-get install -y --no-install-recommends \
      bsdextrautils procps bind9-dnsutils ca-certificates openssh-client \
      "login.defs=${SHADOW_VERSION}" "passwd=${SHADOW_VERSION}" \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall -q -y pip setuptools wheel \
    && rm -rf "$(python -c 'import ensurepip, os; print(os.path.dirname(ensurepip.__file__))')/_bundled"
COPY --from=nuclei /opt/bin/nuclei /opt/bin/nuclei
COPY --from=tools /opt/nuclei-templates /opt/nuclei-templates
COPY --from=tools /opt/testssl /opt/testssl
COPY --from=tools /opt/tool-versions /opt/tool-versions
COPY --from=pydeps /opt/venv /opt/venv
WORKDIR /srv
COPY kaskan_scanner ./kaskan_scanner

FROM base AS test
COPY --from=pydeps-dev /opt/venv /opt/venv
COPY pyproject.toml ./
COPY tests ./tests
CMD ["sh", "-c", "ruff check kaskan_scanner tests && pytest -q"]

FROM base AS app
RUN useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin scanner \
    && python -m compileall -q /srv/kaskan_scanner \
    && mkdir -p /data/nuclei && chown 10001:10001 /data/nuclei
# /data/nuclei - общий том со свежими шаблонами (пишет feeds, uid 10001; сканер только читает)
USER 10002
CMD ["python", "-m", "kaskan_scanner.main"]

# --- SBOM образа для самопроверки панели: пакеты Debian, Python из lock-файла, модули Go
# в Nuclei. Анализ без сети; шаблоны и testssl.sh - не пакеты, их версии в /opt/tool-versions.
# Nuclei собран из архива тега (без git), версии главного модуля в buildinfo нет: ее
# проставляет sbomfix из того же /opt/tool-versions, иначе движки считают модуль уязвимым
# ко всем CVE Nuclei.
FROM app AS sbom
USER root
COPY --from=trivy /opt/sbom-tools/trivy /tmp/sbom/trivy
RUN --network=none /tmp/sbom/trivy rootfs --quiet --offline-scan --cache-dir /tmp/sbom/cache --format cyclonedx \
       --skip-dirs /proc --skip-dirs /sys --skip-dirs /dev --skip-dirs /tmp \
       --skip-dirs /opt/nuclei-templates --skip-dirs /opt/testssl \
       --output /tmp/sbom/scanner.cdx.json / \
    && python -m kaskan_scanner.sbomfix /tmp/sbom/scanner.cdx.json /opt/tool-versions

# рабочий образ: SBOM сканер отправляет бэкенду при старте (kaskan_scanner/main.py)
FROM app AS runtime
COPY --from=sbom /tmp/sbom/scanner.cdx.json /usr/share/kaskan/sbom/scanner.cdx.json
