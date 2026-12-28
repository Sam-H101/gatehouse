# Development

The [licence](../LICENSE.md) lets nobody change Gatehouse or pass it on without the permission of its owner. Ask for it before you start.

## What you need

A host with Docker Engine, the Compose plugin, `make` and `bash`. Go, the linters and the code generators run in containers.

```sh
make tools       # once: build the image with the code generators
make env         # start PostgreSQL, Valkey, two identity providers and a headless browser for tests
make test        # all tests with the race detector
make test PKG=./internal/authz/...
make screens     # open every page in the browser and check it; the pictures go to dist/screens
make clients-check   # let the official MCP clients sign in to a stack of their own
make restore-check   # lose an installation twice, and bring it back from its backup
make lint vet neutral
make chart           # render the Helm chart with every combination of values that matters
make cluster-check   # install the chart into a small cluster in containers, and try it
make cluster-failures  # kill and cut off parts of an installation there while apps work, and attack it
make generate    # after changing *.sql, *.proto, *.templ, or an alert or a dashboard
make ci          # everything that CI runs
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
  browser. Who may call what, which routes exist, and what the audit log keeps of each change, is compared with the lists in
  `test/integration/testdata`. After a change that is meant, `bash scripts/go.sh go test ./test/integration -update` writes them again, and the
  difference belongs into the review. An example of a request for each new address goes into `administration_test.go`. The same package takes rights
  away on a page and measures when each replica knows it, and lets people with a few rights try random changes, to see that nobody ends up with more
  than they were given.
- `test/security` attacks the whole program: paths, addresses and Git repositories that want out reach it as calls of an app, and marked credentials
  that are planted everywhere must turn up nowhere. [threat-model.md](threat-model.md) names the test for each threat.
- `internal/datanode/datanodetest` starts the real datanode for tests of other packages. Its benchmarks measure the calls for files and repositories:
  `bash scripts/go.sh go test ./internal/datanode/datanodetest -run '^$' -bench .`
- `test/guides` follows `docs/files.md`, `docs/repositories.md`, `docs/connectors.md`, `docs/mcp-servers.md`, `docs/code.md` and the part about a tool of
  your own in `docs/getting-started.md` in a browser: it reads the names of fields, buttons, roles and tools from the guide. So when a page changes, the guide has
  to change with it.
- `internal/testutil/authserver` is an MCP server where a person has to sign in, together with its authorization server, for tests in the same process. It is strict: a refresh token that comes twice ends the sign-in. A test makes it odd or hostile with its hooks. No
  test talks to a real service.
- `test/fixtures/mockmcp` is the sample MCP server: a program that speaks over its standard input and output and knows nothing of the bridge. With `--http` it serves Streamable HTTP itself. The tests of the client in
  `internal/tools/connector` use servers made with the official SDK, and handlers that break the protocol on purpose.
- `test/browser` opens the pages in Chromium: a gallery with every component, and the real program from an empty installation to a call by an app.
  `test/oauth-browser` does the same for the consent of an OAuth client. Each page is checked with axe-core, for narrow screens, for the keyboard and
  without scripts.
- `make stack-check` starts the Compose stack under a name of its own, with all profiles. It calls a tool through it with the official MCP client,
  sets up a workspace, the sample repositories, the sample API, the sample MCP server behind its bridge and a stored tool with its review, and uses them. It also checks
  which service reaches which. `make clients-check` starts another one and lets the official clients for Go, TypeScript and Python connect through OAuth: see
  [test/clients](../test/clients/README.md). On a host whose address pools are used up, name a Compose file with subnets in `STACK_OVERRIDE`.
- A build that ends with `parent snapshot ... does not exist` has a fault of Docker and none of ours: Docker 29 with its containerd image store did that once in some fifty builds here. The same command worked right after it.
- `make restore-check` has a backup, loses the disks, and later the database server, and follows [the runbook](runbooks.md#restore). A token that was revoked in between must stay
  revoked. `RESTORE_EVENTS=3000000` fills the audit log first, to see how long it takes.
- `make cluster-check` starts Kubernetes in containers, with a database that has two standbys, two ingress products and cert-manager. While apps call tools all the time, it upgrades, goes back, renews certificates and empties a node.
  `PARTS="policies drain"` runs only these parts. CI leaves out the parts that take long, and runs them once a week.
  [test/cluster](../test/cluster) has what it installs, and `scripts/cluster.sh down` removes everything.
- `make cluster-failures` uses the same cluster. While `cmd/loadgen` plays a hundred apps, it kills gateways, executors, the datanode and the primary of the database, takes a node off the network, cuts connections, and more. A second program keeps a
  ledger of what each call was told and what was really done, and compares it with the audit log. Then come attacks from inside the pods. CI runs it once a week, because it takes more than an hour. With a cluster that is there, one case takes some minutes:
  `scripts/cluster.sh failures VERSION node_gone`, `scripts/cluster.sh attacks VERSION withdrawal`. The cases are in `test/cluster/failures.sh` and `attacks.sh`, and each names the failed calls that it allows.
- `make load` starts the Compose stack with three gateways and fills it with a thousand people. `cmd/loadgen` is what plays them, with a plan of `test/load`. `test/load/run.sh` does each step alone. It is no part of CI: its numbers say something only on a computer that does nothing else.
  [capacity.md](capacity.md#measure-your-own-installation) says how.
- `deploy/monitoring/rules_test.yaml` makes each alert fire. `make lint-files` runs it. A new metric that an operator should watch gets an alert there, its case in the test, and its section in
  [runbooks.md](runbooks.md). `make stack-check` compares every name in rules and dashboards with what a running gateway shows.
- Fixtures and documentation use neutral names: `example.com`, `alice@example.com`, and the address ranges reserved for
  documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`). `scripts/check-neutral.sh` refuses local paths, private
  addresses and host names. A line that needs such a value (an SSRF test) ends with `neutral:allow <reason>`.

## What nobody raises for you

Dependabot raises Go modules, actions, and the images in Dockerfiles and Compose files, one week after they came out. It does not find these. Look at them once a month, and change the version together with its checksum:

| Where | What |
|---|---|
| `Makefile` | golangci-lint |
| `scripts/go.sh`, `scripts/stack-check.sh`, `scripts/restore-check.sh`, `scripts/cluster.sh` | The Go image, the same one as in the Dockerfiles. A test compares them |
| `scripts/cluster.sh` | kind, the version of Kubernetes, `kubectl`, Helm, cert-manager, Envoy Gateway, Traefik, CloudNativePG and the metrics server |
| `test/cluster/` | PostgreSQL, Valkey and Dex in the cluster for tests. The same as in `deploy/compose/compose.yaml` |
| `deploy/helm/gatehouse/values.yaml` | **curl, which every installation in the mode `job` runs with a token for its Secrets.** A flaw in it concerns the people who use the chart, so read its advisories |
| `.github/workflows/release.yml` | `cosign-release` |

Afterwards run `make lint chart cluster-check`.

## Releasing

1. In `CHANGELOG.md`, give *Unreleased* the number and the day, such as `## 1.2.3 - 2026-01-31`, and begin a new *Unreleased* above it. Whatever somebody has to do by hand stands first, under
   *Before you upgrade*. A migration that an older program does not understand needs a new major version, and a release before it that already does without the old form.
2. Merge that into `main`, and wait for CI.
3. `git tag --sign v1.2.3 && git push origin v1.2.3`.
4. Agree to the job `publish`, when everything before it has passed.
5. Check what came out, with the commands that [operations.md](operations.md#releases) gives to everybody.

**Before the first release,** the images need two texts that they do not have yet: the licence of Gatehouse, and the notices of the libraries that are linked into its programs. Most of these libraries ask for that wherever a program with them is passed on.

`scripts/release.sh check` and `scripts/release.sh pack` are what the workflow runs before it asks, and both work on every computer.

**Once for a repository,** in its settings: a rule for tags `v*` that only maintainers can make one and nobody can move it, and an environment `release` that needs the agreement of a second person and accepts only such tags. The workflow cannot check
that these are there. The packages in the registry have to be made public by hand after the first release, if they should be.
