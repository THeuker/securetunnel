# syntax=docker/dockerfile:1
# One image for every role: the control plane (with or without an embedded
# edge), a remote edge and a connector. The web console is built and
# committed already, so this needs only Go.
#   docker build --build-arg VERSION=v0.1.0 -t securetunnel .

FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X github.com/THeuker/securetunnel/internal/version.Version=${VERSION}" -o /out/st ./cmd/st \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/st /usr/local/bin/st
# State: the database with the CA and keys, ACME certificates, or an
# enrolled edge's or connector's state. Owned by the nonroot user (65532).
COPY --from=build --chown=65532:65532 /out/data /data
WORKDIR /data
VOLUME ["/data"]
USER nonroot
# HTTPS and QUIC for browsers and connectors, HTTP for redirects and ACME,
# and the control plane's API.
EXPOSE 443/tcp 443/udp 80/tcp 9443/tcp
# One check for every role: "st health" looks in /data (the working
# directory) for a connector's status or an edge's address, and otherwise
# asks the control plane on its local port.
HEALTHCHECK --interval=30s --timeout=6s --start-period=20s CMD ["st", "health"]
ENTRYPOINT ["st"]
CMD ["server", "-config", "/etc/securetunnel/server.yaml"]
