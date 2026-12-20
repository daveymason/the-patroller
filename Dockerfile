# syntax=docker/dockerfile:1
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml ./
COPY crates ./crates
RUN RUSTFLAGS="-C target-feature=+crt-static" cargo build --release -p patroller-cli

FROM scratch
COPY --from=build /src/target/release/patroller /patroller
ENTRYPOINT ["/patroller"]
