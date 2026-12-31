# Static Linux builds of tripvex-server and tripvex-agent (musl), and a
# minimal server image: one static binary, no shell, no package manager,
# non-root.
#
#   docker build -t tripvex-server .                       # server image, compiled here
#   docker build --target binaries --output dist .         # just the binaries
#
# The published image (ghcr.io/malak333/tripvex-server) is the
# `server-prebuilt` stage: the same image around the release's own binaries,
# which CI has already built and tested, laid out as
# imagebin/<amd64|arm64>/tripvex-server. Nothing is compiled or emulated.

FROM rust:1.100-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p tripvex-server -p tripvex-agent \
 && mkdir -p /out \
 && cp target/release/tripvex-server target/release/tripvex-agent /out/ \
 && /out/tripvex-server version && /out/tripvex-agent version

FROM scratch AS binaries
COPY --from=build /out/ /

# An empty folder to give to the server's account.
FROM scratch AS state
WORKDIR /state

# What both server images share.
FROM scratch AS server-base
LABEL org.opencontainers.image.title="tripvex-server" \
      org.opencontainers.image.description="Tripvex breach alert server" \
      org.opencontainers.image.source="https://github.com/malak333/tripvex" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
COPY --from=state --chown=65532:65532 /state /var/lib/tripvex-server
USER 65532:65532
EXPOSE 8443
VOLUME ["/var/lib/tripvex-server"]
ENTRYPOINT ["/usr/bin/tripvex-server"]
CMD ["run", "--config", "/etc/tripvex/server.toml"]

FROM server-base AS server-prebuilt
ARG TARGETARCH
COPY --chmod=0755 --chown=0:0 imagebin/${TARGETARCH}/tripvex-server /usr/bin/tripvex-server

# Last, so that a plain `docker build .` gives this one.
FROM server-base AS server
COPY --from=build --chown=0:0 /out/tripvex-server /usr/bin/tripvex-server
