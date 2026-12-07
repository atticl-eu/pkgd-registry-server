# syntax=docker/dockerfile:1.7

# Build stage
FROM rust:1.95-alpine AS builder
WORKDIR /app

# Install only the native toolchain needed for musl builds (all TLS uses rustls, no OpenSSL needed)
RUN --mount=type=cache,target=/var/cache/apk \
    apk add musl-dev gcc lld

ENV CARGO_INCREMENTAL=0 \
    CARGO_NET_GIT_FETCH_WITH_CLI=true \
    RUSTFLAGS="-C link-arg=-fuse-ld=lld"

# Pre-build dependencies with persistent BuildKit caches so Cargo.lock edits only recompile changed crates
COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/app/target,sharing=locked \
    mkdir src && echo "fn main() {}" > src/main.rs && touch src/lib.rs && \
    cargo build --release --locked && \
    rm -rf src

# Copy Rust source code and SQL migrations and build the real binary
COPY migrations ./migrations
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/app/target,sharing=locked \
    touch src/lib.rs src/main.rs && \
    cargo build --release --locked && \
    cp /app/target/release/pkgd-registry-server /usr/local/bin/pkgd-registry-server

# Docs build stage (runs in parallel with Rust builder under BuildKit)
FROM node:22-alpine AS docs-builder
WORKDIR /app/docs
COPY docs/package.json docs/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --prefer-offline --no-audit --no-fund
COPY docs ./
RUN npm run build

# Runtime stage
FROM alpine:3.21
WORKDIR /app

# Install minimal runtime dependencies and create non-root user
RUN --mount=type=cache,target=/var/cache/apk \
    apk add ca-certificates libgcc && \
    addgroup -S pkgd && \
    adduser -S -G pkgd -h /app pkgd && \
    mkdir -p /app/storage && \
    chown -R pkgd:pkgd /app

# Copy compiled binary from builder
COPY --from=builder /usr/local/bin/pkgd-registry-server /usr/local/bin/pkgd-registry-server

# Copy templates, docs build, and install script with target ownership directly (avoids extra chown layer)
COPY --chown=pkgd:pkgd templates /app/templates
COPY --from=docs-builder --chown=pkgd:pkgd /app/docs/build /app/docs/build
COPY --chown=pkgd:pkgd install.sh /app/install.sh

# Set default environment variables
ENV DATABASE_URL="postgres://postgres:postgres@db:5432/pkgd_registry" \
    RUST_LOG="info,pkgd_registry_server=debug,tower_http=info" \
    RUST_BACKTRACE=1

# Run as non-root user
USER pkgd

# Expose the port the server listens on
EXPOSE 9999

# Run the binary with full path
ENTRYPOINT ["/usr/local/bin/pkgd-registry-server"]
