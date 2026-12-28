FROM alpine:3.21 AS builder

RUN apk add --no-cache rustup build-base musl-dev && \
    rustup-init -y --profile minimal --default-toolchain stable

ENV PATH="/root/.cargo/bin:${PATH}"

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && touch src/lib.rs && echo "fn main() {}" > src/main.rs && \
    cargo build --release --locked --bin frontier && \
    rm -rf src target/release/deps/frontier* target/release/deps/libfrontier* target/release/frontier*

COPY src ./src
RUN rm -rf target/release/.fingerprint/frontier* && \
    touch src/lib.rs src/main.rs && \
    cargo build --release --locked --bin frontier

FROM alpine:3.21

RUN apk add --no-cache nftables ca-certificates curl

COPY --from=builder /src/target/release/frontier /usr/local/bin/frontier

EXPOSE 9104

ENTRYPOINT ["/usr/local/bin/frontier"]
CMD ["-config", "/etc/frontier/config.yaml"]
