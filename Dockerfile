# PHANTOM core Rust binaries (`phantom-api` and `phantom-worker`).

FROM rust:1-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY apps ./apps
RUN cargo build --release --locked --bin phantom-api --bin phantom-worker

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10002 phantom \
    && useradd --system --no-create-home --uid 10002 --gid 10002 phantom

COPY --from=build /src/target/release/phantom-api /usr/local/bin/phantom-api
COPY --from=build /src/target/release/phantom-worker /usr/local/bin/phantom-worker

USER phantom
WORKDIR /app
CMD ["phantom-api", "serve"]
