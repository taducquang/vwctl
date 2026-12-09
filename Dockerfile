FROM rust:1-bookworm AS builder
WORKDIR /app

# Build dependencies first for better layer caching.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && printf 'pub fn _dummy() {}\n' > src/lib.rs \
    && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src target/release/.fingerprint/vwctl-* target/release/deps/vwctl* target/release/deps/libvwctl* target/release/vwctl

COPY src ./src
RUN touch src/lib.rs src/main.rs \
    && cargo build --release --locked \
    && ./target/release/vwctl --version

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --home-dir /data --shell /usr/sbin/nologin vwctl \
    && mkdir -p /data/.config/vwctl \
    && chown -R vwctl:vwctl /data

COPY --from=builder /app/target/release/vwctl /usr/local/bin/vwctl

USER vwctl
WORKDIR /data
ENV VW_CONFIG_DIR=/data/.config/vwctl \
    VW_MCP_HTTP=0.0.0.0:8080 \
    VW_MCP_HTTP_PATH=/mcp \
    VW_MCP_DISABLE_EXEC=true

EXPOSE 8080
ENTRYPOINT ["vwctl"]
CMD ["mcp"]
