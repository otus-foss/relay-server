# The relay as one static binary on a distroless base. Both base images are pinned by digest;
# Dependabot updates them. Build with BuildKit: the builder runs on the build machine and
# cross-compiles, so no emulation is needed for other platforms.

FROM --platform=$BUILDPLATFORM golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS build

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev

ENV CGO_ENABLED=0 \
    GOTOOLCHAIN=local \
    GOFLAGS=-buildvcs=false

WORKDIR /src
COPY go.mod go.su[m] ./
RUN go mod download
COPY . .
RUN --mount=type=cache,target=/root/.cache/go-build \
    GOOS="$TARGETOS" GOARCH="$TARGETARCH" \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/otus-relay ./cmd/otus-relay

# The state directory, made here because the final image has no shell. A new named volume
# copies it, with its owner, on first use.
RUN mkdir -p /out/state/acme /out/state/keys && chmod -R 0700 /out/state

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG VERSION=dev

LABEL org.opencontainers.image.title="Otus relay server" \
      org.opencontainers.image.description="Blind HTTPS CONNECT relay that hides the IP address of Otus Mail users from image hosts" \
      org.opencontainers.image.source="https://github.com/otus-foss/relay-server" \
      org.opencontainers.image.url="https://github.com/otus-foss/relay-server" \
      org.opencontainers.image.documentation="https://github.com/otus-foss/relay-server/blob/main/docs/self-hosting.md" \
      org.opencontainers.image.vendor="Otus" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}"

COPY --from=build /out/otus-relay /usr/local/bin/otus-relay
COPY --from=build --chown=65532:65532 /out/state /var/lib/otus-relay
COPY LICENSE /usr/share/doc/otus-relay/LICENSE

USER 65532:65532
EXPOSE 443
VOLUME /var/lib/otus-relay

# Distroless has no curl, so the binary checks its own /healthz.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/otus-relay", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/otus-relay"]
