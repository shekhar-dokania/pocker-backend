# syntax=docker/dockerfile:1

FROM rust:1.86-bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY crates ./crates

RUN cargo build --release --bin poker-serverd -p poker-server && \
    cargo build --release -p poker-sim && \
    strip /app/target/release/poker-serverd /app/target/release/poker-sim || true

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 poker

WORKDIR /app
COPY --from=builder /app/target/release/poker-serverd /usr/local/bin/poker-serverd
COPY --from=builder /app/target/release/poker-sim /usr/local/bin/poker-sim
COPY --from=builder /app/migrations /app/migrations

USER poker
EXPOSE 8443

ENV POKER_BIND_ADDR=0.0.0.0:8443 \
    POKER_LOG_JSON=true \
    POKER_RUN_MIGRATIONS=true \
    RUST_LOG=info,poker_server=info,poker_pg=info,poker_infra=info

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsSk https://127.0.0.1:8443/healthz || curl -fsS http://127.0.0.1:8443/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/poker-serverd"]
