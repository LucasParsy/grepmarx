# Frontend bundles (frontend/src/*.ts → app/base/static/dist/): Node is only needed here
FROM node:24-alpine AS frontend
WORKDIR /build
COPY package.json package-lock.json tsconfig.json vite.config.ts ./
RUN npm ci --no-audit --no-fund
COPY frontend frontend
RUN npm run build

FROM nikolaik/python-nodejs:python3.15-nodejs26-slim

WORKDIR /opt/grepmarx

ENV FLASK_APP run.py

RUN apt-get update

# Supervisord install & configuration
RUN apt-get install -y supervisor
RUN mkdir -p /var/log/supervisor
COPY supervisord-docker.conf /etc/supervisor/conf.d/supervisord.conf

# Copy required files into the container
COPY entrypoint.sh run.py gunicorn-cfg.py requirements.txt requirements-pgsql.txt ./
COPY .env-docker .env
COPY nginx nginx
COPY app app
COPY --from=frontend /build/app/base/static/dist app/base/static/dist
COPY migrations migrations
RUN mkdir data

# Install dependencies
RUN pip install --upgrade pip
RUN pip install --no-cache-dir -r requirements-pgsql.txt

# Opengrep (SAST): pinned release, with checksums
ARG TARGETARCH
ARG OPENGREP_VERSION=v2.1.0
ARG OPENGREP_SHA256_AMD64=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974
ARG OPENGREP_SHA256_ARM64=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092
RUN set -eux; \
    apt-get install -y curl; \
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
ENV GREPMARX_OPENGREP=/usr/local/bin/opengrep

# Dependency scan (cdxgen / depscan) requirements
RUN apt-get update && apt-get install -y npm openjdk-21-jdk maven gradle golang composer && apt-get clean
RUN npm install -g @cyclonedx/cdxgen@12.9.3

# Application Inspector dependencies (dotnet runtime)
RUN apt-get install wget
RUN wget https://packages.microsoft.com/config/debian/13/packages-microsoft-prod.deb -O packages-microsoft-prod.deb
RUN dpkg -i packages-microsoft-prod.deb
RUN rm packages-microsoft-prod.deb
RUN apt-get update
RUN apt-get install -y dotnet-runtime-9.0

# Downloaded packages cleaning
RUN apt-get clean && rm -rf /var/lib/apt/lists/*

EXPOSE 5000
#EXPOSE 443

RUN chmod u+x ./entrypoint.sh
ENTRYPOINT ["./entrypoint.sh"]
