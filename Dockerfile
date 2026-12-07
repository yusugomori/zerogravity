FROM rust:1-slim-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates/protocol crates/protocol
COPY crates/relay crates/relay
COPY crates/mac/Cargo.toml crates/mac/Cargo.toml
RUN mkdir -p crates/mac/src \
    && printf 'fn main() {}\n' > crates/mac/src/main.rs \
    && : > crates/mac/src/lib.rs \
    && cargo build --locked --release -p zgy-relay

FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /srv
COPY --from=build /build/target/release/zgy-relay /srv/zgy-relay
USER 65532:65532
ENTRYPOINT ["/srv/zgy-relay"]
