# check=error=true

FROM --platform=$BUILDPLATFORM dhi.io/golang:1.27.5-debian13-dev@sha256:4f8f4c151b5db4a1500c6bdce24baba3b83a1893876d2388b29834592abd0dea AS base
WORKDIR /src

FROM base AS dev
COPY --link . .
CMD ["sh", "-c", "go test ./...; exec sleep infinity"]

FROM base AS lint
RUN --mount=type=bind,target=. \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build <<EOF
set -eu
go mod verify
unformatted="$(gofmt -l .)"
if [ -n "$unformatted" ]; then
    echo "gofmt needed:" >&2
    echo "$unformatted" >&2
    exit 1
fi
go vet ./...
EOF

FROM base AS test
RUN --mount=type=bind,target=. \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go test -race ./...

FROM base AS vulncheck
RUN --mount=type=bind,target=. \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go tool govulncheck -test ./...

FROM base AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN --mount=type=bind,target=. \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /out/seam ./cmd/seam

FROM scratch AS binaries
COPY --link --from=build /out/seam /

# release-checksums gathers the four release binaries and writes SHA256SUMS for
# them. The release-binaries target in docker-bake.hcl supplies each binary as a
# build context named seam-<os>-<arch>, so build this with
# `docker buildx bake release-binaries`.
FROM base AS release-checksums
WORKDIR /out
COPY --link --from=seam-linux-amd64 /seam seam-linux-amd64
COPY --link --from=seam-linux-arm64 /seam seam-linux-arm64
COPY --link --from=seam-darwin-amd64 /seam seam-darwin-amd64
COPY --link --from=seam-darwin-arm64 /seam seam-darwin-arm64
RUN sha256sum seam-* > SHA256SUMS

FROM scratch AS release-binaries
COPY --link --from=release-checksums /out/ /

FROM base AS ccadb-sync
RUN --mount=type=bind,target=. \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build <<EOF
set -eu
mkdir /out
go run ./cmd/ccadb-sync > /out/ccadb.json
EOF

FROM scratch AS ccadb
COPY --link --from=ccadb-sync /out/ccadb.json /

FROM dhi.io/static:20250419-debian13@sha256:a8b4393a4c9022a9cd165ccb713bb5bb9cd6c847e5e93015c9b37c82cd6ef83c AS image
COPY --link --from=build /out/seam /seam
ENTRYPOINT ["/seam"]
