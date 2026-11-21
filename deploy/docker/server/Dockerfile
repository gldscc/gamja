# syntax=docker/dockerfile:1
# Change the complete tag+digest together when upgrading the build toolchain.
ARG RUST_IMAGE=rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c
ARG RUNTIME_IMAGE=debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
FROM ${RUST_IMAGE} AS build
WORKDIR /source
COPY Cargo.toml Cargo.lock ./
COPY apps ./apps
COPY crates ./crates
RUN cargo build --locked --release --package gamja \
    && install -D -m 0755 target/release/gamja /out/gamja \
    && strip /out/gamja

FROM ${RUNTIME_IMAGE} AS runtime
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 gamja \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /var/lib/gamja --shell /usr/sbin/nologin gamja \
    && install -d -o 10001 -g 10001 -m 0750 /var/lib/gamja/data /var/lib/gamja/data/spool /var/lib/gamja/registry-spool /run/gamja \
    && install -d -m 0755 /etc/gamja
# Bound freed-workspace retention; deployments can override this standard glibc setting.
ENV GLIBC_TUNABLES=glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=131072:glibc.malloc.trim_threshold=131072
COPY --from=build /out/gamja /usr/local/bin/gamja
COPY deploy/docker/server/native.toml /etc/gamja/native.toml
USER 10001:10001
EXPOSE 9400 9000 2049 9090 5000
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/gamja"]
CMD ["native", "serve", "/etc/gamja/native.toml"]
