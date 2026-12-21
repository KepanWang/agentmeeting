FROM rust:1-slim AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY crates ./crates
COPY server ./server
RUN cargo build --release --bin agentmeeting-signaling

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/agentmeeting-signaling /usr/local/bin/agentmeeting-signaling
ENV AGENTMEETING_BIND=0.0.0.0:8080
EXPOSE 8080
CMD ["agentmeeting-signaling"]
