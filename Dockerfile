# Caddy binary of the image is used to validate and reload the configuration:
# take the same image as the Caddy server (same modules).
ARG CADDY_IMAGE=ghcr.io/c4software/caddy-ovh-crowdsec:latest

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY static static
RUN cargo build --release --locked

FROM ${CADDY_IMAGE}
COPY --from=build /src/target/release/caddy-sites-ui /usr/local/bin/caddy-sites-ui
# STATE_DIR: session key and logouts, out of the Caddy configuration
RUN mkdir -p /state && chmod 700 /state
ENV CONF_DIR=/etc/caddy STATE_DIR=/state LOG_DIR=/logs GEO_DIR=/geo LISTEN=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT []
CMD ["caddy-sites-ui"]
