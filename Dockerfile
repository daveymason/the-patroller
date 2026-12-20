# syntax=docker/dockerfile:1
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml ./
COPY crates ./crates
RUN TARGET=$(rustc -vV | awk '/^host:/ {print $2}') && \
    RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target "$TARGET" -p patroller-cli && \
    cp "target/${TARGET}/release/patroller" /usr/local/bin/patroller

FROM scratch
COPY --from=build /usr/local/bin/patroller /patroller
ENTRYPOINT ["/patroller"]
