# syntax=docker/dockerfile:1.7
FROM rust:1.95-alpine AS builder
ARG TARGETPLATFORM

# build-base + make: tikv-jemalloc-sys compiles jemalloc from source.
RUN apk add --no-cache build-base make musl-dev pkgconf openssl-dev openssl-libs-static

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src

ENV OPENSSL_STATIC=1
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/app/target,sharing=locked \
    case "$TARGETPLATFORM" in \
      "linux/amd64"|"") export RUSTFLAGS="-C target-cpu=x86-64-v3" ;; \
    esac && \
    cargo build --release --locked && \
    cp target/release/certstream-server-rust /usr/local/bin/certstream-server-rust

FROM alpine:3.22

RUN apk add --no-cache ca-certificates curl

COPY --from=builder /usr/local/bin/certstream-server-rust /usr/local/bin/
COPY packaging/docker-healthcheck.sh /usr/local/bin/docker-healthcheck

# The default state file is relative, so the working directory must be writable.
# /config.yaml is where images up to 1.7.7 looked; mounts there keep working.
RUN mkdir -p /app /var/lib/certstream && \
    ln -s /config.yaml /app/config.yaml && \
    chown 65534:65534 /app /var/lib/certstream

WORKDIR /app
USER 65534:65534

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 CMD ["docker-healthcheck"]

CMD ["certstream-server-rust"]
