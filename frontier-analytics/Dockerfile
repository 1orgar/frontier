FROM alpine:3.21 AS builder

RUN apk add --no-cache rustup build-base musl-dev && \
    rustup-init -y --profile minimal --default-toolchain stable

ENV PATH="/root/.cargo/bin:${PATH}"

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && touch src/lib.rs && echo "fn main() {}" > src/main.rs && \
    cargo build --release --locked --bin frontier-analytics && \
    rm -rf src target/release/deps/frontier_analytics* target/release/deps/libfrontier_analytics* target/release/deps/frontier-analytics* target/release/frontier-analytics*

COPY src ./src
RUN rm -rf target/release/.fingerprint/frontier* && \
    touch src/lib.rs src/main.rs && \
    cargo build --release --locked --bin frontier-analytics

FROM alpine:3.21

RUN apk add --no-cache ca-certificates curl

COPY --from=builder /src/target/release/frontier-analytics /usr/local/bin/frontier-analytics

EXPOSE 9910

ENTRYPOINT ["/usr/local/bin/frontier-analytics"]
