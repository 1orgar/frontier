FROM alpine:3.21 AS builder

RUN apk add --no-cache rustup build-base musl-dev && \
    rustup-init -y --profile minimal --default-toolchain stable

ENV PATH="/root/.cargo/bin:${PATH}"

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && touch src/lib.rs && echo "fn main() {}" > src/main.rs && \
    cargo build --release --locked --bin frontier-mcp && \
    rm -rf src target/release/deps/frontier_mcp* target/release/deps/libfrontier_mcp* target/release/deps/frontier-mcp* target/release/frontier-mcp*

COPY src ./src
RUN rm -rf target/release/.fingerprint/frontier* && \
    touch src/lib.rs src/main.rs && \
    cargo build --release --locked --bin frontier-mcp

FROM alpine:3.21

RUN apk add --no-cache ca-certificates curl

COPY --from=builder /src/target/release/frontier-mcp /usr/local/bin/frontier-mcp

EXPOSE 9920

ENTRYPOINT ["/usr/local/bin/frontier-mcp"]
