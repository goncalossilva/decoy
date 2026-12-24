FROM rust:1.100.1-slim-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake ca-certificates curl unzip
WORKDIR /build
# Official Bitwarden Clients OSS release, Linux x86-64.
RUN test "$(dpkg --print-architecture)" = amd64 \
    && curl --fail --location --proto '=https' -o bw.zip \
       https://github.com/bitwarden/clients/releases/download/cli-v2026.11.2/bw-oss-linux-2026.11.2.zip \
    && echo 'c03ed7f6612a39e9850b53db9154358e301679a162b06f31acd428be3fa6bd88  bw.zip' | sha256sum -c - \
    && unzip -p bw.zip bw > bw && chmod 755 bw
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --locked && cp target/release/decoy /build/decoy

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --user-group --home-dir /var/lib/decoy --create-home decoy \
    && install -d -o decoy -g decoy -m 0755 /etc/decoy
COPY --from=build /build/bw /build/decoy /usr/local/bin/
USER decoy
WORKDIR /var/lib/decoy
ENV DECOY_STATE_DIR=/var/lib/decoy/state
ENTRYPOINT ["decoy"]
