# The sample internal API of the local stack. The build context is the root of the repository:
#   docker compose -f deploy/compose/compose.yaml build mock-api
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY test/fixtures ./test/fixtures
# Only the standard library is used, so nothing is downloaded.
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOPROXY=off \
    go build -trimpath -ldflags='-s -w' -o /out/usr/local/bin/mockapi ./test/fixtures/mockapi \
 && mkdir /out/state

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
# 10001 and not the user of the product: the volume with the certificate is shared, and its key is for this program only.
COPY --from=build --chown=10001:10001 /out/ /
USER 10001:10001
VOLUME /state
EXPOSE 8080 8443
ENTRYPOINT ["/usr/local/bin/mockapi"]
