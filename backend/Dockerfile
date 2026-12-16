# База пинуется по дайджесту: плавающий тег незаметно переносит сборку на
# другой образ, и проверенное перестает совпадать с выкаченным.
ARG PY_BASE=python:3.14.10-slim-trixie@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b

# --- движки сопоставления: Trivy и Grype по точной версии и SHA-256 ---
# Суммы взяты из официальных *_checksums.txt релизов; подпись sigstore этих
# файлов проверена cosign при добавлении версии (выпущены релизными workflow
# aquasecurity/trivy и anchore/grype). Trivy 0.69.4 был скомпрометирован
# (GHSA-69fq-xp46-6x23): версия меняется только вместе с суммами и ревью.
FROM ${PY_BASE} AS tools
ARG TARGETARCH=amd64
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_SHA256_AMD64=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG TRIVY_SHA256_ARM64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3
ARG GRYPE_VERSION=0.121.3
ARG GRYPE_SHA256_AMD64=e9da18cc1429e786722e32161288103600efffd8e483c90761f90485bd1bec85
ARG GRYPE_SHA256_ARM64=b7815598d48da78bfd16f5b98ef28e1bb09c03d34fc8c3e350f99b6ccb3c7cba
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) T=Linux-64bit; TS=$TRIVY_SHA256_AMD64; G=linux_amd64; GS=$GRYPE_SHA256_AMD64 ;; \
      arm64) T=Linux-ARM64; TS=$TRIVY_SHA256_ARM64; G=linux_arm64; GS=$GRYPE_SHA256_ARM64 ;; \
      *) echo "unsupported arch $TARGETARCH"; exit 1 ;; \
    esac; \
    curl -fsSL -o trivy.tgz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${T}.tar.gz"; \
    echo "$TS  trivy.tgz" | sha256sum -c -; \
    curl -fsSL -o grype.tgz "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_${G}.tar.gz"; \
    echo "$GS  grype.tgz" | sha256sum -c -; \
    mkdir -p /opt/bin; \
    tar -xzf trivy.tgz -C /opt/bin trivy; \
    tar -xzf grype.tgz -C /opt/bin grype; \
    printf 'trivy=%s\ngrype=%s\n' "$TRIVY_VERSION" "$GRYPE_VERSION" > /opt/bin/engine-versions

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
# Зависимости строго из lock-файла с хэшами: дерево не резолвится заново при
# сборке, и подмененный по пути пакет не установится.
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
    PATH=/opt/venv/bin:$PATH

WORKDIR /srv
# libzstd1 - точечно, по точной версии из подписанного репозитория Debian (исправление CVE в
# +deb13u1), без общего upgrade: SBOM снимается уже с этим пакетом. Убрать ARG и этот
# apt-get, когда базовый образ получит эту версию (или новее).
# pip рабочему образу не нужен: удаляем его и колесо ensurepip вместе с вендорными
# setuptools 70.3.0 (pkg_resources), urllib3 и msgpack. Код и зависимости их не импортируют.
ARG LIBZSTD_VERSION=1.5.7+dfsg-1+deb13u1
RUN apt-get update && apt-get install -y --no-install-recommends "libzstd1=${LIBZSTD_VERSION}" \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall -q -y pip setuptools wheel \
    && rm -rf "$(python -c 'import ensurepip, os; print(os.path.dirname(ensurepip.__file__))')/_bundled"
COPY --from=pydeps /opt/venv /opt/venv
COPY --from=tools /opt/bin/trivy /opt/bin/grype /usr/local/bin/
COPY --from=tools /opt/bin/engine-versions /usr/local/share/kaskan-engine-versions
COPY alembic.ini ./
COPY alembic ./alembic
COPY app ./app
# VEX для компонентов самой панели (app/selfcheck/vex.py): «не затронуто» с обоснованием
COPY security ./security

# --- тесты: тот же образ плюс dev-зависимости, тоже по хэшам ---
FROM base AS test
COPY --from=pydeps-dev /opt/venv /opt/venv
COPY pyproject.toml ./
COPY tests ./tests
CMD ["sh", "-c", "ruff check app tests alembic && pytest -q"]

# --- рабочий образ ---
FROM base AS runtime
# Не root: дыра в приложении иначе сразу дает uid 0. Байткод собираем здесь,
# пока есть права на /srv, рабочий контейнер запускается с read-only корнем.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin kaskan \
    && python -m compileall -q /srv/app /srv/alembic \
    && mkdir -p /work /nuclei /vulndb && chown 10001:10001 /work /nuclei /vulndb
# SBOM образа для самопроверки панели (app/selfcheck): пакеты Debian, Python из lock-файла,
# модули Go в Trivy и Grype. Тот же закрепленный Trivy, без сети: для CycloneDX базы
# уязвимостей не нужны, а --network=none гарантирует, что сборка ничего не докачает.
RUN --network=none mkdir -p /usr/share/kaskan/sbom \
    && trivy rootfs --quiet --offline-scan --cache-dir /tmp/trivy-sbom --format cyclonedx \
       --skip-dirs /proc --skip-dirs /sys --skip-dirs /dev --skip-dirs /tmp \
       --output /usr/share/kaskan/sbom/backend.cdx.json / \
    && rm -rf /tmp/trivy-sbom
# /work, /nuclei и /vulndb - именованные тома сервиса feeds: владелец берется отсюда
USER 10001
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-access-log --no-proxy-headers"]
