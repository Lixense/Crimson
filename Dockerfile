# syntax=docker/dockerfile:1.7
#
# Production container image for CrimsonBrowser (Python 3.12 + Node 22).
# Designed for concurrent Linux VPS and Kubernetes automation workloads with
# virtual headed displays (Xvfb), persistent anti-detect profiles, and
# commercial CDN / license-key auto-download support.
#
# Recommended runtime flags:
#   docker run --rm --shm-size=2g \
#     -e CRIMSON_LICENSE_KEY="$CRIMSON_LICENSE_KEY" \
#     -e CRIMSON_DOWNLOAD_URL="$CRIMSON_DOWNLOAD_URL" \
#     -v crimson_profiles:/data/profiles \
#     -v crimson_cache:/data/cache \
#     crimsonbrowser:latest

FROM ubuntu:24.04

LABEL org.opencontainers.image.title="CrimsonBrowser" \
      org.opencontainers.image.description="Engine-level anti-detect Chromium with Python & TypeScript SDKs" \
      org.opencontainers.image.source="https://github.com/Lixense/Crimson" \
      org.opencontainers.image.licenses="MIT"

ARG DEBIAN_FRONTEND=noninteractive
ARG NODE_VERSION=22.16.0
ARG PNPM_VERSION=10.33.4

# 1. Runtime Chromium, Xvfb, fontconfig, and Python 3.12 dependencies.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      dbus \
      dbus-x11 \
      fontconfig \
      fonts-liberation \
      libasound2t64 \
      libatk-bridge2.0-0 \
      libatk1.0-0t64 \
      libatspi2.0-0t64 \
      libcairo2 \
      libcups2t64 \
      libdrm2 \
      libgbm1 \
      libgtk-3-0 \
      libnspr4 \
      libnss3 \
      libpango-1.0-0 \
      libxcomposite1 \
      libxdamage1 \
      libxfixes3 \
      libxkbcommon0 \
      libxrandr2 \
      libxshmfence1 \
      python3 \
      python3-pip \
      python3-venv \
      tini \
      unzip \
      xauth \
      xvfb \
      xz-utils \
      zstd \
    && rm -rf /var/lib/apt/lists/*

# 2. Install Node.js 22 (>= 22.15 for native zstd support) and pnpm via Corepack.
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) node_arch="x64" ;; \
      arm64) node_arch="arm64" ;; \
      *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${node_arch}.tar.xz" -o /tmp/node.tar.xz; \
    tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1; \
    rm -f /tmp/node.tar.xz; \
    corepack enable; \
    corepack prepare "pnpm@${PNPM_VERSION}" --activate; \
    node --version; \
    pnpm --version

# 3. Copy Python and TypeScript SDK trees (typescript/scripts/copy-files.mjs
#    reads shared data files from ../python/src/crimson/).
WORKDIR /opt/crimson
COPY python/ /opt/crimson/python/
COPY typescript/ /opt/crimson/typescript/

# 4. Install Python SDK (crimsonbrowser + geoip extra) in an isolated venv.
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir "/opt/crimson/python[geoip]"

# 5. Build TypeScript SDK (crimsonbrowser) and expose its compiled dist/.
RUN cd /opt/crimson/typescript \
    && pnpm install \
    && pnpm build \
    && chmod +x /opt/crimson/typescript/dist/__main__.js

# 6. Create non-root crimson user (UID 10001 avoids Ubuntu 24.04's UID 1000 user)
#    and persistent profile/cache mount points.
RUN useradd --create-home --shell /bin/bash --uid 10001 crimson \
    && mkdir -p \
         /app \
         /data/profiles \
         /data/cache \
         /home/crimson/.config/crimson \
         /home/crimson/.cache/crimson \
    && chown -R crimson:crimson /app /data /home/crimson /opt/crimson

# 7. Entrypoint: ensures runtime dirs exist, dispatches `crimson` subcommands
#    (defaulting to `crimson doctor`), or execs any user command directly.
RUN cat <<'EOF' > /usr/local/bin/crimson-entrypoint
#!/usr/bin/env bash
set -euo pipefail

mkdir -p "${HOME}/.config/crimson" "${CRIMSON_PROFILES_DIR:-/data/profiles}" "${XDG_CACHE_HOME:-/data/cache}" 2>/dev/null || true

if [ "$#" -eq 0 ]; then
  exec crimson doctor
fi

case "$1" in
  doctor|fetch|sync|set|active|list|remove|version|path|test|server|gpu-setup|gpu-xorg-config|--help|-h)
    exec crimson "$@"
    ;;
  *)
    exec "$@"
    ;;
esac
EOF
RUN chmod 0755 /usr/local/bin/crimson-entrypoint

ENV PATH="/opt/venv/bin:/usr/local/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    NODE_ENV=production \
    NODE_PATH="/opt/crimson/typescript/node_modules" \
    CRIMSON_PROFILES_DIR="/data/profiles" \
    XDG_CACHE_HOME="/data/cache" \
    CRIMSON_LICENSE_KEY="" \
    CRIMSON_DOWNLOAD_URL=""

VOLUME ["/data/profiles", "/data/cache"]

USER crimson
WORKDIR /app
STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/crimson-entrypoint"]
CMD ["doctor"]
