# The two images of Gatehouse. Both hold the same programs, run as user 65532 and have no shell and no package manager.
#   gatehouse   for the gateway and the executor
#   datanode    the same, and git
# Build through Compose, which has BuildKit without the buildx plugin: docker compose -f deploy/compose/compose.yaml build
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS="-mod=readonly -trimpath -buildvcs=false"
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
# gatehouse-worker is a program of its own, because a small one starts faster and gives stored code less to attack. It is left out
# while its source does not exist. Without gatehouse there is nothing to ship, so that is an error.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    mkdir -p /out/usr/local/bin; \
    for program in gatehouse gatehouse-worker; do \
      if [ "$program" = gatehouse-worker ] && [ ! -d "cmd/$program" ]; then echo "cmd/$program does not exist: left out"; continue; fi; \
      go build -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o "/out/usr/local/bin/$program" "./cmd/$program"; \
    done
# A new volume takes its owner from the directory in the image, so the directories have to exist here.
RUN mkdir -p /out/certs/gateway /out/certs/executor /out/certs/datanode /out/certs/server /out/var/lib/gatehouse \
 && chmod 0700 /out/certs/* /out/var/lib/gatehouse

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS gatehouse
COPY --from=build --chown=65532:65532 /out/certs /certs
COPY --from=build /out/usr /usr
USER 65532:65532
EXPOSE 8080 7443 9090
ENTRYPOINT ["/usr/local/bin/gatehouse"]
CMD ["serve"]

# A root file system with git and the libraries it needs, and nothing that could start anything else.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS git
# ">=", because Alpine keeps only the newest build of a package: an exact version fails on the day of the next fix. 2.56.1 is the
# first release without the six vulnerabilities of November 2026. alpine-release tells scanners which distribution this is.
# hadolint ignore=DL3018
RUN mkdir -p /root-fs/etc/apk /root-fs/tmp \
 && cp -a /etc/apk/keys /etc/apk/repositories /root-fs/etc/apk/ \
 && apk add --root /root-fs --initdb --no-cache --no-scripts alpine-release ca-certificates-bundle "git>=2.56.1-r0" \
 && chmod 1777 /root-fs/tmp \
 && printf 'nonroot:x:65532:65532:nonroot:/nonexistent:/sbin/nologin\n' >/root-fs/etc/passwd \
 && printf 'nonroot:x:65532:\n' >/root-fs/etc/group

FROM scratch AS datanode
COPY --from=git /root-fs/ /
COPY --from=build --chown=65532:65532 /out/certs /certs
COPY --from=build --chown=65532:65532 /out/var/lib/gatehouse /var/lib/gatehouse
COPY --from=build /out/usr /usr
ENV PATH=/usr/local/bin:/usr/bin
USER 65532:65532
EXPOSE 7443 9090
ENTRYPOINT ["/usr/local/bin/gatehouse"]
CMD ["serve"]
