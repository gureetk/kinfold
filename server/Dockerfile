# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The server and kinfold-web in one image, for deploy/compose. Both are built here from this
# directory with the Go toolchain go.mod names, every module checked against go.sum, and copied
# onto a distroless base that has CA certificates and no shell. They run as a user without
# privileges (65532), and the server keeps everything in /var/lib/kinfold, a volume.
#
# Each base image is pinned by its digest: a tag can be moved, a digest can't. To update one,
# look up the new tag's digest (`docker buildx imagetools inspect IMAGE:TAG`) and change both.

FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN go build -o /out/usr/local/bin/kinfold ./cmd/kinfold && \
    go build -o /out/usr/local/bin/kinfold-web ./cmd/kinfold-web && \
    install -d -m 0700 /out/var/lib/kinfold /out/var/backups/kinfold

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/usr/local/bin/ /usr/local/bin/
COPY --from=build --chown=65532:65532 /out/var/ /var/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/kinfold"]
CMD ["serve", "--listen", "0.0.0.0:8080"]
