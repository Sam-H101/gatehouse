-- All of these run in the one transaction that a snapshot is made from, except State (also the cheap check) and the clean-up.

-- name: State :one
SELECT version, change_id, feed_seq, feed_change_id, pg_is_in_recovery()::boolean AS standby, now()::timestamptz AS at FROM ops.state;

-- name: Users :many
SELECT id, display_name, (status = 'active')::boolean AS active FROM iam.users;

-- name: Groups :many
SELECT id, name FROM iam.groups;

-- name: Members :many
SELECT group_id, user_id FROM iam.memberships;

-- name: Agents :many
SELECT id, slug, name, (status = 'active')::boolean AS active, headless, (tool_mode = 'discovery')::boolean AS discovery FROM iam.agents;

-- name: Projects :many
SELECT id, slug, name FROM policy.projects;

-- name: Roles :many
SELECT id, name, grants FROM policy.roles;

-- The program writes "never" as the zero time and cannot read an infinite one. One such row must not stop the whole load.
-- name: Bindings :many
SELECT id, role_id, project_id, user_id, group_id, agent_id,
       coalesce(nullif(expires_at, 'infinity'), '0001-01-01 00:00:00+00')::timestamptz AS expires_at
FROM policy.bindings WHERE expires_at IS NULL OR expires_at > '1970-01-01 00:00:00+00';

-- name: Clients :many
SELECT issuer, client_id, name, agent_id, (status = 'approved')::boolean AS approved, scopes FROM oauth.clients;

-- name: Settings :many
SELECT name, value FROM ops.settings;

-- name: Tokens :many
SELECT id, secret_hash, agent_id, user_id, scopes, networks, expires_at FROM iam.api_tokens
WHERE revoked_at IS NULL AND expires_at > now() AND isfinite(expires_at);

-- name: TokensByID :many
SELECT id, secret_hash, agent_id, user_id, scopes, networks, expires_at FROM iam.api_tokens
WHERE id = ANY (sqlc.arg(ids)::uuid[]) AND revoked_at IS NULL AND expires_at > now() AND isfinite(expires_at);

-- name: RevokedGrants :many
SELECT id, least(revoked_at, now())::timestamptz AS revoked_at FROM oauth.grants
WHERE revoked_at > now() - make_interval(secs => sqlc.arg(seconds)::float8);

-- name: FeedHas :one
SELECT EXISTS (SELECT 1 FROM ops.feed WHERE seq = $1 AND change_id = $2);

-- name: FeedAfter :many
SELECT seq, kind, ref, added_at FROM ops.feed WHERE seq > sqlc.arg(after) ORDER BY seq LIMIT sqlc.arg(at_most);

-- name: LockFeedCleaning :one
SELECT pg_try_advisory_xact_lock(hashtextextended('gatehouse feed cleaning', 0));

-- The newest row stays, however old it is: a replica that knows it can go on from there.
-- name: CleanFeed :execrows
DELETE FROM ops.feed WHERE added_at < now() - interval '1 hour' AND seq < (SELECT feed_seq FROM ops.state);
