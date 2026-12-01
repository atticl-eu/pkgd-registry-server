# Build stage
FROM rust:1.95-alpine AS builder
WORKDIR /app

# Install system dependencies
RUN apk add --no-cache musl-dev pkgconfig openssl-dev gcc

# Create a dummy project to cache dependencies
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && touch src/lib.rs && \
    cargo build --release && \
    rm -rf src

# Copy only Rust source code and build the real binary
COPY src ./src
RUN touch src/lib.rs src/main.rs && cargo build --release

# Docs build stage
FROM node:22-alpine AS docs-builder
WORKDIR /app/docs
COPY docs/package.json docs/package-lock.json ./
RUN npm ci
COPY docs ./
RUN npm run build

# Runtime stage
FROM alpine:latest
WORKDIR /app

# Install runtime dependencies
RUN apk add --no-cache ca-certificates libgcc libstdc++ openssl

# Copy compiled binary from builder
COPY --from=builder /app/target/release/pkgd-registry-server /usr/local/bin/

# Copy templates, docs build, and install script directly into runtime stage so edits don't invalidate Rust build
COPY templates /app/templates
COPY --from=docs-builder /app/docs/build /app/docs/build
COPY install.sh /app/install.sh

# Ensure storage directory exists
RUN mkdir -p /app/storage

# Set default environment variables
ENV DATABASE_URL="postgres://postgres:postgres@db:5432/pkgd_registry"
ENV RUST_LOG="info,pkgd_registry_server=debug,tower_http=info"
ENV RUST_BACKTRACE=1

# Expose the port the server listens on
EXPOSE 9999

# Run the binary with full path
ENTRYPOINT ["/usr/local/bin/pkgd-registry-server"]
