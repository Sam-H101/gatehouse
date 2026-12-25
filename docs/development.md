# Development

## What you need

A host with Docker Engine, the Compose plugin, `make` and `bash`. Go, the linters and the code generators run in containers.

```sh
make tools       # once: build the image with the code generators
make env         # start PostgreSQL, Valkey, two identity providers and a headless browser for tests
make test        # all tests with the race detector
make test PKG=./internal/authz/...
make lint vet neutral
make generate    # after changing *.sql, *.proto or *.templ
```

`bash scripts/go.sh go test -run TestName ./internal/authz/` runs any Go command in the pinned toolchain.

## Conventions

- Go in the current stable version. `gofumpt` formatting, lines of about 120 columns. Prefer the standard library: `uuid`,
  `encoding/json/v2`, `log/slog`, `net/http` routing. A new dependency needs a reason, an exact version and a look at its advisories.
- Comments say why. A package comment says what the package is for and what it must never do.
- Errors for callers are `*core.Error`. Wrap other errors with `%w` and a short context.
- Untrusted JSON is decoded with `encoding/json/v2` (it refuses duplicate names and invalid UTF-8). `encoding/json` ignores the case of
  names, so never use it on a request.
- SQL lives in `<package>/queries.sql` and becomes `<package>/db` through sqlc (`scripts/sqlc.sh <package>`). Queries that are built at run time are written by hand
  with parameters. Never the simple query protocol.
- Migrations are numbered files in `internal/store/migrations`. A released file never changes. Schema changes expand first and
  contract in a later release, so two versions of the program can run at once.
- Every route and every MCP method names the permission it needs. Tests walk all of them and fail when one does not.

## Tests

- Next to the code, table-driven, always run with `-race`. Fuzz tests for everything that parses input from outside.
- `testdb.New(t)` gives a test its own database with the real schema and the real roles in a few milliseconds.
- Anything that expires is tested with a fake clock or `testing/synctest`, never by sleeping.
- A security rule has a test that fails when the rule is removed. Attack corpora stay in the repository.
- `test/integration` runs the whole program: two replicas as processes of their own, against PostgreSQL, Valkey, the identity providers and the
  browser. Who may call what, and which routes exist, is compared with the lists in `test/integration/testdata`. After a change that is meant,
  `bash scripts/go.sh go test ./test/integration -update` writes them again, and the difference belongs into the review.
- `make stack-check` starts the Compose stack under a name of its own and calls a tool through it with the official MCP client. On a host whose
  address pools are used up, name a Compose file with subnets in `STACK_OVERRIDE`.
- Fixtures and documentation use neutral names: `example.com`, `alice@example.com`, and the address ranges reserved for
  documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`). `scripts/check-neutral.sh` refuses local paths, private
  addresses and host names. A line that needs such a value (an SSRF test) ends with `neutral:allow <reason>`.
