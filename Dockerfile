# syntax=docker/dockerfile:1
#
# Static Linux builds of tripvex-server and tripvex-agent (musl), and a
# minimal server image: one static binary, no shell, no package manager,
# non-root.
#
#   docker build -t tripvex-server .                       # server image
#   docker build --target binaries --output dist .         # just the binaries

FROM rust:1.95-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p tripvex-server -p tripvex-agent \
 && mkdir -p /out /state \
 && cp target/release/tripvex-server target/release/tripvex-agent /out/ \
 && /out/tripvex-server version && /out/tripvex-agent version

FROM scratch AS binaries
COPY --from=build /out/ /

FROM scratch AS server
LABEL org.opencontainers.image.title="tripvex-server" \
      org.opencontainers.image.description="Tripvex breach alert server" \
      org.opencontainers.image.source="https://github.com/malak333/excubitor"
COPY --from=build /out/tripvex-server /usr/bin/tripvex-server
COPY --from=build --chown=65532:65532 /state /var/lib/tripvex-server
USER 65532:65532
EXPOSE 8443
VOLUME ["/var/lib/tripvex-server"]
ENTRYPOINT ["/usr/bin/tripvex-server"]
CMD ["run", "--config", "/etc/tripvex/server.toml"]
