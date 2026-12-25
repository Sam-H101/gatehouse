# The Git host of the local stack. The build context is the root of the repository:
#   docker compose -f deploy/compose/compose.yaml build git
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY test/fixtures ./test/fixtures
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly \
    go build -trimpath -ldflags='-s -w' -o /gitserver ./test/fixtures/gitserver

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# ">=", because Alpine keeps only the newest build of a package: an exact version fails on the day of the next fix.
# hadolint ignore=DL3018
RUN apk upgrade --no-cache \
 && apk add --no-cache "git>=2.56.1-r0" git-daemon openssh-server \
 && adduser -D -u 10001 -s /usr/bin/git-shell git \
 && passwd -u git \
 && install -d -o git -g git -m 0755 /state \
 && git config --system safe.directory '*'
RUN --mount=type=bind,source=test/fixtures/gitserver/seed.sh,target=/seed.sh --mount=type=tmpfs,target=/work \
    sh /seed.sh /srv/git /work
COPY test/fixtures/gitserver/sshd_config /etc/ssh/sshd_config
COPY --from=build /gitserver /usr/local/bin/gitserver
USER 10001:10001
VOLUME /state
EXPOSE 8080 8443 2222
ENTRYPOINT ["gitserver"]
