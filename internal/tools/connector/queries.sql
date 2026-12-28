-- name: Connectors :many
-- Those that have a tool. Of a sign-in with a browser only which one it is and whether it still counts: the tokens are read when they are needed.
SELECT c.id, c.project_id, c.slug, c.name, c.kind, c.base_url, c.auth, c.ca_pem, c.allow_networks, c.timeout_ms, c.max_request, c.max_response, c.secret_id, s.sealed,
  i.id AS sign_in_id, coalesce(i.state = 'ended', false)::boolean AS sign_in_ended,
  coalesce(i.state = 'ended' OR i.ends_at <= clock_timestamp(), false)::boolean AS sign_in_over
FROM tools.connectors c LEFT JOIN tools.secrets s ON s.id = c.secret_id LEFT JOIN tools.sign_ins i ON i.connector_id = c.id
WHERE c.status = 'active' AND EXISTS (SELECT FROM tools.operations o WHERE o.connector_id = c.id AND o.enabled)
ORDER BY c.slug;

-- name: Operations :many
SELECT o.id, o.connector_id, o.slug, o.title, o.description, o.method, o.path, o.remote_name, o.input_schema, o.output_schema, o.params, o.keep_fields, o.mutates,
  o.destructive, o.audit_args
FROM tools.operations o JOIN tools.connectors c ON c.id = o.connector_id
WHERE o.enabled AND c.status = 'active'
ORDER BY o.connector_id, o.slug;

-- The rest is for the sign-in of a person. Each statement is a transaction of its own, says which sign-in it means and not only which connector, and goes by
-- the clock of the database, which is the same one for all gateways.

-- name: SignIn :one
SELECT sealed, generation, (state = 'ended')::boolean AS ended, (expires_at IS NOT NULL)::boolean AS finite,
  coalesce(extract(epoch FROM expires_at - clock_timestamp()), 0)::float8 AS seconds_left,
  extract(epoch FROM clock_timestamp() - refreshed_at)::float8 AS age,
  coalesce(leased_by IS NOT NULL AND leased_until > clock_timestamp(), false)::boolean AS running,
  greatest(coalesce(CASE WHEN leased_by IS NULL THEN extract(epoch FROM leased_until - clock_timestamp()) END, 0), 0)::float8 AS rest
FROM tools.sign_ins WHERE id = @id AND connector_id = @connector_id;

-- name: CurrentSignIn :one
SELECT id, sealed, (state = 'ended')::boolean AS ended FROM tools.sign_ins WHERE connector_id = @connector_id;

-- name: ClaimSignIn :one
UPDATE tools.sign_ins SET leased_by = @holder::uuid, leased_until = clock_timestamp() + make_interval(secs => @lease::float8)
WHERE id = @id AND connector_id = @connector_id AND generation = @generation AND state = 'active' AND (leased_until IS NULL OR leased_until <= clock_timestamp())
RETURNING sealed;

-- name: StoreSignIn :one
-- Not bound to the lease: the first result for a generation counts. life is in seconds, and NULL when the server did not say how long the token lives.
UPDATE tools.sign_ins SET sealed = @sealed, scopes = coalesce(sqlc.narg('scopes')::text[], scopes),
  expires_at = clock_timestamp() + make_interval(secs => sqlc.narg('life')::float8), generation = generation + 1, refreshed_at = clock_timestamp(),
  leased_by = NULL, leased_until = NULL
WHERE id = @id AND connector_id = @connector_id AND generation = @generation AND state = 'active'
RETURNING generation;

-- name: PutBackSignIn :exec
UPDATE tools.sign_ins SET leased_by = NULL, leased_until = clock_timestamp() + make_interval(secs => @wait::float8)
WHERE id = @id AND leased_by = @holder::uuid;

-- name: LockConnector :exec
-- Whoever changes a connector has this lock first, and so does whoever ends its sign-in.
SELECT id FROM tools.connectors WHERE id = @id FOR UPDATE;

-- name: EndSignIn :execrows
UPDATE tools.sign_ins SET state = 'ended', ended_reason = @reason::text, ended_at = clock_timestamp(), leased_by = NULL, leased_until = NULL
WHERE id = @id AND connector_id = @connector_id AND generation = @generation AND leased_by = @holder::uuid AND state = 'active';

-- name: TouchConnector :exec
-- Nothing about the connector is different, but all gateways look at it again.
UPDATE tools.connectors SET updated_at = updated_at WHERE id = @id;
