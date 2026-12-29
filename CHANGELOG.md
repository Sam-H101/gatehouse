# Changelog

What changes for people who run Gatehouse or build on it. Versions follow [Semantic Versioning](https://semver.org). A release gets the section with its number, such as `## 1.2.3 - 2026-01-31`,
and cannot be made without one. *Before you upgrade* comes first and is there whenever something has to be done by hand.

## Unreleased

Everything, because no version has been released yet.

### Before you upgrade

For installations that were built from the repository before this section was written:

- The database needs a grant that `deploy/db/roles.sql` now has: `GRANT pg_read_all_stats TO gatehouse_owner`. Without it, gateways cannot say how far a standby is behind.
- `deploy/db/roles.sql` used to close the schema `public` of the database that `psql` was connected to, and not of the one that `-v db=` names. If they were different, run
  `REVOKE ALL ON SCHEMA public FROM PUBLIC` in the database of Gatehouse, and `GRANT USAGE ON SCHEMA public TO PUBLIC` in the other one if somebody needs it.
- `gatehouse audit retention` can stay and work by itself: `--every 24h`. A job that runs it once a day goes on working, and makes no copy of the checkpoints in between.
  The chart now starts it as a Deployment instead of a CronJob, so the value `retention.schedule` is gone.
- With `internalTLS.mode: certManager` and an authority that others use too, the certificates get names with the release and the namespace in them. See
  [kubernetes.md](docs/kubernetes.md#an-authority-that-others-use-too).
- A script whose API token has only the scope `admin` can no longer make tokens with other scopes. It needs each scope that it gives, and a life at least as long as that of the tokens it makes.
- Calls that wait for a decision, or have one that was not used yet, may have to be made again.
- After a restore of the database, gateways do not start until `gatehouse restore finish` has run. See [runbooks.md](docs/runbooks.md#restore).
- Set up the first connector with *Sign in with a browser* when all gateways have the new version. Older ones do not know it: see [kubernetes.md](docs/kubernetes.md#upgrades).
- Use `remember_days` in a role only when all gateways have the new version, and take it out of all roles before you go back to an older one. A gateway that does not know the field refuses everything to everybody
  who has such a role: see [kubernetes.md](docs/kubernetes.md#upgrades).
- The dashboard of the Compose stack has moved from `deploy/compose/telemetry` to `deploy/monitoring/dashboards`, and there are three of them.
- In the Compose stack, the metrics of a gateway answer only in the network `telemetry`, as `gateways:9090`, `gateway-admin:9090` and `gateway-2-admin:9090`. A program in another network
  that reads `gateway:9090` finds nothing there any more.
- `GET /connectors/{slug}/operations` and `GET /connectors/{slug}/operations/{operation}` no longer give the method, the path, the parameters and the name at the server to people who may
  only use the tools of a connector. A search does not find these people anything by the path or that name either.

### Added

- A licence, [PolyForm Strict 1.0.0](LICENSE.md): use that is not commercial, without changes and without passing it on. Everything else needs the permission of the owner.
- An endpoint for MCP apps, with sign-in through OAuth in the browser or with an API token.
- Roles for people, groups and agents, confirmation and approval of calls, and limits.
- *Stop asking for this tool*: where a role has `remember_days` beside `"confirm": "user"`, the person can say on the page of a call that an agent need not ask about this tool any more, for a time that they choose
  and that the role limits. *Approvals* has the new tab *Without asking*, where they take it back, and the REST API lists and ends such standing permissions with `/approvals/standing`. Only a person at a browser can
  make one. Existing roles ask about each call as before. See [administration.md](docs/administration.md#not-to-be-asked-each-time).
- Workspaces with files, repositories, connectors for internal APIs, and stored code with review, signatures and a sandbox.
- Connectors to MCP servers over Streamable HTTP: Gatehouse reads the tools of a server, and an administrator decides which ones agents get. Gatehouse compares the list when an
  administrator reads it again. A tool that is taken with other arguments, another answer or a worse effect is off until somebody switches it on.
- *Sign in with a browser*, for connectors to MCP servers that want a person to sign in and give out no token. One person signs in once, and all calls then use the account of that person at the server. Gatehouse shows which
  hosts take part before anybody goes there, and renews the access by itself. A credential that the connector had goes on working until somebody has signed in. When the server ends it, the dashboard and the alert `GatehouseConnectorSignedOut` say that somebody has to sign in again. `gatehouse restore finish` ends these sign-ins,
  because the tokens in a backup were used since.
- `gatehouse-bridge`, a small program with an image of its own. It puts an MCP server that is only a command on the network, behind a token. A page writes the Compose file and the values of
  the chart for it, and the chart has the new values `bridges` and `bridgeImage`. See [mcp-servers.md](docs/mcp-servers.md).
- In the Compose stack, a sample MCP server behind the bridge, with the profile `tools`.
- Web pages and a REST API for the administration.
- An audit log whose damage can be seen, a stream of its events, and its retention.
- A Helm chart, and a Compose stack for a look around.
- A copy of the names of all checkpoints outside of the database, and `gatehouse audit verify --copy`, which compares a copy with the log.
- `gatehouse restore check` and `gatehouse restore finish`, for the time after a restore or a failover. A gateway notices by itself that the database has lost commits. A copy of the events
  outside of the database says which rights and tokens were taken away since then. One that has holes or ends too early is not accepted.
- Alerts with a runbook for each, and dashboards. The chart installs both when `prometheusRule.enabled` and `dashboards.enabled` are set.
- `cmd/loadgen`, which plays the calls of many apps, and [a guide about capacity](docs/capacity.md) with what was measured.
- `gatehouse healthcheck` works when `http.admin_listen` names one address of the machine and not all of them.
- Signed images with a bill of materials and a provenance.
