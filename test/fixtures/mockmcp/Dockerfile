# The sample MCP server of the local stack. The build context is the root of the repository:
#   docker compose -f deploy/compose/compose.yaml build mock-mcp
# It speaks over its standard input and output, and nothing in this image knows of Gatehouse or of its bridge.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY test/fixtures ./test/fixtures
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly \
    go build -trimpath -ldflags='-s -w' -o /out/usr/local/bin/mockmcp ./test/fixtures/mockmcp

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/ /
# 10001 and not the user of the product, as the other samples.
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/mockmcp"]
