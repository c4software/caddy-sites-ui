# Caddy binary of the image is used to validate and reload the configuration:
# take the same image as the Caddy server (same modules).
ARG CADDY_IMAGE=ghcr.io/c4software/caddy-ovh-crowdsec:latest

# The page's CSS: Tailwind's classes compiled once, no CDN at run time
# (on the machine that builds: the CSS is the same for every platform)
FROM --platform=$BUILDPLATFORM alpine:3 AS css
ARG TAILWIND=4.3.5
RUN apk add --no-cache curl libstdc++ libgcc
RUN case "$(uname -m)" in \
      aarch64|arm64) arch=arm64; sum=564dad3028c029b0c69042c66a7a79873ed7289b73fcb7b37973fbf79cb9a32f ;; \
      x86_64|amd64) arch=x64; sum=bb050edd13f15006d872a9bb1772b908618a8df6806d30bf095cba26a09e640b ;; \
      *) echo "Tailwind: no binary for $(uname -m)" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o /usr/local/bin/tailwindcss "https://github.com/tailwindlabs/tailwindcss/releases/download/v${TAILWIND}/tailwindcss-linux-${arch}-musl" \
    && echo "$sum  /usr/local/bin/tailwindcss" | sha256sum -c - \
    && chmod +x /usr/local/bin/tailwindcss
WORKDIR /src
COPY static static
COPY web web
RUN tailwindcss -i web/tailwind.css -o static/css/tailwind.css --minify

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
# Dependencies alone first: this layer is cached until Cargo.lock changes
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src target/release/deps/caddy_sites_ui* target/release/caddy-sites-ui*
COPY src src
COPY --from=css /src/static static
# Sources keep their checkout dates, older than the layer above: dated now so
# that cargo builds them (and not the stand-in main of that layer)
RUN find src static -exec touch {} + && cargo build --release --locked

FROM ${CADDY_IMAGE}
COPY --from=build /src/target/release/caddy-sites-ui /usr/local/bin/caddy-sites-ui
# The central's: git for its backups, ssh for a forge (it wants its user named),
# Apprise to send its alerts
RUN apk add --no-cache git openssh-client-default openssh-keygen apprise \
    && adduser -D -H -h /state -s /sbin/nologin -u 10001 caddy-sites-ui
# STATE_DIR: session key and logouts, out of the Caddy configuration
# (the central's: it runs as 10001)
RUN mkdir -p /state && chown 10001:10001 /state && chmod 700 /state
ENV CONF_DIR=/etc/caddy STATE_DIR=/state LOG_DIR=/logs GEO_DIR=/geo LISTEN=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT []
CMD ["caddy-sites-ui"]
