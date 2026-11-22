# syntax=docker/dockerfile:1
ARG RUST_IMAGE=rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c
ARG RUNTIME_IMAGE=debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
FROM ${RUST_IMAGE} AS build
RUN apt-get update && apt-get install --yes --no-install-recommends libclang-dev pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /source
COPY Cargo.toml Cargo.lock ./
COPY apps ./apps
COPY crates ./crates
COPY drivers/block/connect.c drivers/block/control.h drivers/block/map.c drivers/block/map.h ./drivers/block/
RUN cargo build --locked --release --package gamja-block-csi \
    && install -D -m 0755 target/release/gamja-block-csi /out/gamja-block-csi \
    && cc -O2 -Wall -Wextra -Werror drivers/block/connect.c drivers/block/map.c -lssl -lcrypto -o /out/gamja-kernel-attach \
    && strip /out/gamja-block-csi

FROM ${RUNTIME_IMAGE}
RUN apt-get update && apt-get install --yes --no-install-recommends libssl3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/gamja-block-csi /usr/local/bin/gamja-block-csi
COPY --from=build /out/gamja-kernel-attach /usr/local/bin/gamja-kernel-attach
ENTRYPOINT ["/usr/local/bin/gamja-block-csi"]
