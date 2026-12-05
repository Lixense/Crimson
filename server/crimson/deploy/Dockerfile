# syntax=docker/dockerfile:1

FROM rust:1.85-bookworm AS builder
WORKDIR /build

# Cache dependencies first for fast rebuilds.
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && \
    echo 'fn main() {}' > src/main.rs && \
    echo '' > src/lib.rs && \
    cargo build --release && \
    rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs && \
    cargo build --release --locked 2>/dev/null || cargo build --release

FROM debian:bookworm-slim AS runtime
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin crimson && \
    mkdir -p /data /binaries && \
    chown -R crimson:crimson /data /binaries

COPY --from=builder /build/target/release/crimson-server /usr/local/bin/crimson-server

USER crimson
WORKDIR /data
ENV BIND_ADDR=0.0.0.0:8787 \
    DATABASE_PATH=/data/crimson.db \
    CRIMSON_BINARIES_DIR=/binaries \
    RUST_LOG=crimson_server=info,tower_http=info

EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8787/health || exit 1

ENTRYPOINT ["/usr/local/bin/crimson-server"]
CMD ["serve"]
