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
- The dashboard of the Compose stack has moved from `deploy/compose/telemetry` to `deploy/monitoring/dashboards`, and there are three of them.

### Added

- An endpoint for MCP apps, with sign-in through OAuth in the browser or with an API token.
- Roles for people, groups and agents, confirmation and approval of calls, and limits.
- Workspaces with files, repositories, connectors for internal APIs, and stored code with review, signatures and a sandbox.
- Web pages and a REST API for the administration.
- An audit log whose damage can be seen, a stream of its events, and its retention.
- A Helm chart, and a Compose stack for a look around.
- A copy of the names of all checkpoints outside of the database, and `gatehouse audit verify --copy`, which compares a copy with the log.
- `gatehouse restore check` and `gatehouse restore finish`, for the time after a restore or a failover. A gateway notices by itself that the database has lost commits. A copy of the events
  outside of the database says which rights and tokens were taken away since then. One that has holes or ends too early is not accepted.
- Alerts with a runbook for each, and dashboards. The chart installs both when `prometheusRule.enabled` and `dashboards.enabled` are set.
- `cmd/loadgen`, which plays the calls of many apps, and [a guide about capacity](docs/capacity.md) with what was measured.
- Signed images with a bill of materials and a provenance.
