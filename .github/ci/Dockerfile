# Pin to the Rust 1.99.1 Debian Bookworm image pre-cached on the m1pro-ci runner.
FROM rust:1.99.1-bookworm@sha256:e566673f94ee3013baae79d08125b5ca1e66e9be2db8d4e07f2e4f81b5b99807

ARG NEXTEST_VERSION=0.9.152
ARG HELM_VERSION=4.3.1
ARG DOCKER_COMPOSE_VERSION=2.40.3
ARG NODE_VERSION=22.23.5
ARG NODE_SHA256=2babb9eb5264860d540849f4b064a6fbdebcdc323657d9d382ce23d313fd5e09

RUN rustup component add rustfmt clippy

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        lld \
        python3 \
        ruby \
        openssl \
        curl \
        ca-certificates \
        xz-utils \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    arch="$(uname -m)"; \
    if [ "${arch}" != "aarch64" ]; then \
        echo "Expected Linux aarch64 container, got ${arch}" >&2; \
        exit 1; \
    fi; \
    curl -fsSL "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${NEXTEST_VERSION}/cargo-nextest-${NEXTEST_VERSION}-aarch64-unknown-linux-gnu.tar.gz" \
        | tar -xz -C /usr/local/bin cargo-nextest; \
    chmod 0755 /usr/local/bin/cargo-nextest; \
    curl -fsSL "https://get.helm.sh/helm-v${HELM_VERSION}-linux-arm64.tar.gz" \
        | tar -xz --strip-components=1 -C /usr/local/bin linux-arm64/helm; \
    chmod 0755 /usr/local/bin/helm; \
    curl -fsSL "https://github.com/docker/compose/releases/download/v${DOCKER_COMPOSE_VERSION}/docker-compose-linux-aarch64" \
        -o /usr/local/bin/docker-compose; \
    chmod 0755 /usr/local/bin/docker-compose; \
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-arm64.tar.xz" \
        -o /tmp/node.tar.xz; \
    echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/node.tar.xz --strip-components=1 -C /usr/local; \
    rm -f /tmp/node.tar.xz

RUN set -eux; \
    cargo fmt --version; \
    cargo clippy --version; \
    cargo nextest --version; \
    helm version; \
    docker-compose version; \
    node --version; \
    python3 --version; \
    python3 -c 'import tomllib'; \
    ruby --version; \
    ruby -e 'require "yaml"; require "json"'; \
    openssl version; \
    ld.lld --version; \
    printf 'int main(void) { return 0; }\n' | cc -fuse-ld=lld -x c - -o /tmp/lld-smoke; \
    rm -f /tmp/lld-smoke

WORKDIR /workspace
