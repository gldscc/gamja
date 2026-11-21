# syntax=docker/dockerfile:1
ARG RUST_IMAGE=rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c
ARG RUNTIME_IMAGE=debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
FROM ${RUST_IMAGE} AS build
WORKDIR /source
COPY Cargo.toml Cargo.lock ./
COPY apps ./apps
COPY crates ./crates
RUN cargo build --locked --release --package control-plane \
    && install -D -m 0755 target/release/control-plane /out/control-plane \
    && strip /out/control-plane

FROM ${RUNTIME_IMAGE}
RUN install -d -o 10001 -g 10001 -m 0750 /state
COPY --from=build /out/control-plane /usr/local/bin/control-plane
USER 10001:10001
EXPOSE 9444
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/control-plane"]
CMD ["serve", "/etc/gamja-control/server.json"]
