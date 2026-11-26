# Security Goblin container image (CLI name: aegis).
#
# Build:   docker build -t security-goblin:local .
# Release: docker build --build-arg RELEASE=1 \
#            --build-arg GO_IMAGE=golang:1.27.4-trixie@sha256:<digest> \
#            --build-arg VERSION=v1.0.0 -t security-goblin:v1.0.0 .
#
# GO_IMAGE defaults to a tag so local builds work. A tag can move, so release
# builds MUST pin the builder by digest; RELEASE=1 refuses a builder reference
# without "@sha256:". Record the digest in the release evidence.
ARG GO_IMAGE=golang:1.27.4-trixie

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG GO_IMAGE
ARG RELEASE=0
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
RUN case "$GO_IMAGE" in \
      *@sha256:*) ;; \
      *) if [ "$RELEASE" = 1 ]; then echo "RELEASE=1 needs GO_IMAGE pinned by @sha256 digest" >&2; exit 1; fi ;; \
    esac
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=$VERSION" -o /out/aegis ./cmd/aegis
# Empty directories for /data and /tmp. COPY --from does not keep the
# builder's ownership, and copying a directory's contents does not carry
# the directory's own mode, so both are copied as entries of a parent
# directory, which keeps their modes: /tmp 1777 (BuildKit's --chmod drops
# the sticky bit), /data 0700 with its owner from --chown. --chmod on a
# copied directory is not used: older BuildKit (buildx 0.13, as packaged
# with Debian 13's docker.io) ignores it and /data came out 0755.
RUN mkdir -p /out/datafs/data /out/rootfs/tmp && chmod 0700 /out/datafs/data && chmod 1777 /out/rootfs/tmp
COPY LICENSE /out/licenses/LICENSE
COPY internal/kit/LICENSE-BIP39 /out/licenses/LICENSE-BIP39

FROM scratch
# CA roots for outbound HTTPS (webhook delivery, paired siblings). Nothing
# else from the builder image is copied.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/licenses /licenses
# /tmp: root, 1777 (world-writable with the sticky bit). /data: owned by
# the runtime user, mode 0700; the store refuses a data directory it does
# not own or that is open to group or others, and a new named volume copies
# this owner and mode. Checked on real builds with docker export, with
# buildx 0.13 and 0.37.
COPY --from=build /out/rootfs/ /
COPY --from=build --chown=65532:65532 /out/datafs/ /
COPY --from=build /out/aegis /aegis

# Inside the container the listener binds every interface: the container is
# the boundary. Exposure is decided by the host port publish. Publish to
# 127.0.0.1 or a LAN address, or put a TLS reverse proxy in front; never
# publish 8743 to the internet.
#
# Syslog over UDP and TCP listen on 5514 out of the box, so a device can
# send as soon as it has a source (Settings > Sources); messages from any
# address no enabled source allows are refused and counted. Turn one off
# with an empty value (AEGIS_SYSLOG_UDP=""). Syslog over TLS (6514) needs a
# certificate, so it stays off until AEGIS_SYSLOG_TLS and a certificate are
# set (docs/configuration.md).
ENV AEGIS_DATA_DIR=/data \
    AEGIS_LISTEN=0.0.0.0:8743 \
    AEGIS_MASTER_KEY_FILE=/run/secrets/aegis_master_key \
    AEGIS_SYSLOG_UDP=:5514 \
    AEGIS_SYSLOG_TCP=:5514
VOLUME /data
# Web UI and HTTP ingest; syslog UDP, syslog TCP, syslog over TLS (off
# until configured).
EXPOSE 8743/tcp 5514/udp 5514/tcp 6514/tcp
USER 65532:65532

# scratch has no shell or curl, so the binary checks itself: "aegis
# healthcheck" asks GET /healthz on the local listener (loopback, TLS aware,
# no credentials, no other host) and exits 0 or 1. It is a liveness check
# on purpose: a full or stopped detection engine does not make the container
# unhealthy, because a restart frees no storage and drops queued events.
# Monitor detection with "aegis healthcheck --detection" (docs/operations.md).
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["/aegis", "healthcheck"]
ENTRYPOINT ["/aegis", "serve"]
