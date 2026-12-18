# Grepmarx single-container image (Alpine).
#
# Stages:
#   frontend  build of the page scripts (TypeScript, Vite): Node only at build time
#   base  runtime + scan toolchain (opengrep, depscan/cdxgen, AppInspector, scc), redis, postgresql
#   dev   VS Code devcontainer: non-root user, sudo, Claude Code deps; the source is bind-mounted
#   app   self-contained image: redis + postgresql + gunicorn + celery under supervisord
#
# Build from the repository root:
#   docker build -f docker/alpine/Dockerfile --target app -t grepmarx:alpine .
#   docker run -p 5000:5000 -v grepmarx-data:/var/lib/grepmarx grepmarx:alpine

ARG PYTHON_VERSION=3.15
ARG ALPINE_VERSION=3.23

FROM node:24-alpine AS frontend
WORKDIR /build
COPY package.json package-lock.json tsconfig.json vite.config.ts ./
RUN npm ci --no-audit --no-fund
COPY frontend frontend
RUN npm run build


############################################################################
FROM python:${PYTHON_VERSION}-alpine${ALPINE_VERSION} AS base

ARG TARGETARCH
ARG OPENGREP_VERSION=v2.1.0
# sha256 of the release assets (no checksum file is published; signatures are .sig/.cert for cosign);
# keep version and checksums in sync with the main Dockerfile
ARG OPENGREP_SHA256_AMD64=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974
ARG OPENGREP_SHA256_ARM64=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092
ARG CDXGEN_VERSION=12.9.3

# System packages:
# - services: redis, postgresql, supervisor
# - depscan / cdxgen toolchains: node, java, maven, gradle, go, composer
# - AppInspector: .NET 9 runtime (the vendored glibc launcher can't run on musl, the .dll can)
# - build deps for Python wheels without musllinux builds
RUN apk add --no-cache \
        bash curl git openssh-client tini file \
        supervisor redis postgresql17 postgresql17-contrib \
        nodejs npm openjdk21-jdk maven gradle go composer \
        dotnet9-runtime \
        build-base libffi-dev postgresql17-dev libxml2-dev libxslt-dev

# Opengrep: the 2.x Linux build is statically linked, so it runs on musl
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
        amd64) asset=opengrep_linux_x86;     sum="${OPENGREP_SHA256_AMD64}" ;; \
        arm64) asset=opengrep_linux_aarch64; sum="${OPENGREP_SHA256_ARM64}" ;; \
        *) echo "unsupported arch ${TARGETARCH}"; exit 1 ;; \
    esac; \
    curl -fsSL -o /usr/local/bin/opengrep \
        "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/${asset}"; \
    echo "${sum}  /usr/local/bin/opengrep" | sha256sum -c -; \
    chmod 755 /usr/local/bin/opengrep; \
    opengrep --version

RUN npm install -g "@cyclonedx/cdxgen@${CDXGEN_VERSION}" && npm cache clean --force

# The source is bind-mounted in dev, so these wrappers point inside the working directory
RUN printf '#!/bin/sh\nexec dotnet "$PWD/app/third-party/app-inspector/ApplicationInspector_linux_1.9.32/ApplicationInspector.CLI.dll" "$@"\n' \
        > /usr/local/bin/appinspector \
    && chmod 755 /usr/local/bin/appinspector

ENV GREPMARX_OPENGREP=/usr/local/bin/opengrep \
    GREPMARX_APPLICATION_INSPECTOR=/usr/local/bin/appinspector \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    VIRTUAL_ENV=/opt/venv \
    PATH=/opt/venv/bin:$PATH \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    FLASK_APP=run.py

# Python dependencies in a venv (writable by the dev user so upgrades can be tested in place)
COPY requirements.txt requirements-pgsql.txt /tmp/req/
RUN python -m venv /opt/venv \
    && pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r /tmp/req/requirements-pgsql.txt

COPY docker/alpine/supervisord.conf /etc/grepmarx/supervisord.conf
COPY docker/alpine/services.sh /usr/local/bin/grepmarx-services
RUN chmod 755 /usr/local/bin/grepmarx-services


############################################################################
FROM base AS dev

ARG USERNAME=dev
ARG USER_UID=1000
ARG USER_GID=1000

# Claude Code on musl needs libgcc/libstdc++ and the system ripgrep.
# chromium + font-noto: headless browser for tools/ui-check (puppeteer-core)
RUN apk add --no-cache sudo shadow less vim htop jq ripgrep libgcc libstdc++ sqlite \
        chromium font-noto \
    && addgroup -g "${USER_GID}" "${USERNAME}" \
    && adduser -D -s /bin/bash -u "${USER_UID}" -G "${USERNAME}" "${USERNAME}" \
    && echo "${USERNAME} ALL=(ALL) NOPASSWD: ALL" > "/etc/sudoers.d/${USERNAME}" \
    && chmod 0440 "/etc/sudoers.d/${USERNAME}" \
    && chown -R "${USERNAME}:${USERNAME}" /opt/venv \
    && mkdir -p "/home/${USERNAME}/.claude" /var/lib/grepmarx \
    && chown -R "${USERNAME}:${USERNAME}" "/home/${USERNAME}/.claude" /var/lib/grepmarx

# VDB_HOME: depscan's vulnerability database (~4.6 GB) in the state volume, so it
# survives container rebuilds. 
# VDB_AGE_HOURS to not download new DB every 2 days by default.
ENV USE_BUILTIN_RIPGREP=0 \
    GREPMARX_STATE_DIR=/var/lib/grepmarx \
    VDB_AGE_HOURS="1000000" \
    VDB_HOME=/var/lib/grepmarx/vdb

USER ${USERNAME}


############################################################################
FROM base AS app

RUN apk add --no-cache su-exec \
    && addgroup -S grepmarx && adduser -S -G grepmarx -h /opt/grepmarx grepmarx \
    && mkdir -p /var/lib/grepmarx

WORKDIR /opt/grepmarx
COPY run.py gunicorn-cfg.py ./
COPY app app
COPY --from=frontend /build/app/base/static/dist app/base/static/dist
COPY migrations migrations
# Project sources / rules live in the state volume
RUN ln -s /var/lib/grepmarx/data data \
    && chown -R grepmarx:grepmarx /opt/grepmarx /var/lib/grepmarx

ENV GREPMARX_STATE_DIR=/var/lib/grepmarx \
    DEBUG=False

VOLUME /var/lib/grepmarx
EXPOSE 5000

ENTRYPOINT ["/sbin/tini", "-g", "--", "/usr/local/bin/grepmarx-services"]
CMD ["all"]
