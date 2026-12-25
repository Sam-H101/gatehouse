# Every code generator, pinned by digest or exact version. Built and run by `make generate`, never installed on a host.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
RUN CGO_ENABLED=0 GOBIN=/usr/local/bin go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12 \
 && CGO_ENABLED=0 GOBIN=/usr/local/bin go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2 \
 && CGO_ENABLED=0 GOBIN=/usr/local/bin go install golang.org/x/vuln/cmd/govulncheck@v1.11.0 \
 && rm -rf /root/.cache /go/pkg
COPY --from=bufbuild/buf:1.76.0@sha256:d81ef436d89faaffda2f5241ebccc9e4a5a9c3aed626a2dab1a54086b01487ed /usr/local/bin/buf /usr/local/bin/buf
COPY --from=sqlc/sqlc:1.32.0@sha256:49581261b60f244c19f4f60396036fa3f488b6c859ef3a1c07015fe4f1b08ca0 /workspace/sqlc /usr/local/bin/sqlc
COPY --from=ghcr.io/a-h/templ:v0.3.1118@sha256:d5b263def2e6be25807dcfe1e07aa7b08f8f74c0a24209d88db56302ed7e9a10 /bin/templ /usr/local/bin/templ
