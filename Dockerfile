# Multi-stage distroless build running as non-root UID 65532 (Kubernetes baseline/restricted Pod Security compatible)
FROM rust:1.98-bookworm AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY src ./src

RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/atlens /usr/local/bin/atlens

USER 65532:65532
EXPOSE 3100
ENTRYPOINT ["/usr/local/bin/atlens"]
CMD ["serve", "--bind", "0.0.0.0:3100"]
