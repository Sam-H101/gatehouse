-- A grant "works" while it is not revoked, was used within refresh_idle and began within refresh_max; without a refresh token it ends with its
-- access token. The rows of the tokens tell the two apart. A sign-in that stopped before the client fetched its tokens has neither.

-- name: Clients :many
-- One client with id, else a page in the order of the names. The document stands in for what a metadata client does not store here.
SELECT c.id, c.issuer, c.client_id, c.kind, c.name, lower(c.name)::text AS sort_name, c.agent_id, a.slug AS agent_slug, a.name AS agent_name,
  (c.status = 'approved')::boolean AS approved, c.scopes, c.redirect_uris, c.grant_types, c.auth_method, c.jwks, c.jwks_uri, c.created_at,
  (c.secret_hash IS NOT NULL)::boolean AS has_secret, c.revision,
  d.metadata AS document,
  (SELECT count(*) FROM oauth.grants g
   WHERE c.issuer = '' AND g.client_id = c.client_id AND g.revoked_at IS NULL
     AND (g.created_at > @began_after::timestamptz AND g.used_at > @used_after::timestamptz
          AND EXISTS (SELECT FROM oauth.refresh_tokens r WHERE r.grant_id = g.id)
       OR g.used_at > @issued_after::timestamptz AND EXISTS (SELECT FROM oauth.access_tokens t WHERE t.grant_id = g.id))) AS live
FROM oauth.clients c
JOIN iam.agents a ON a.id = c.agent_id
LEFT JOIN oauth.documents d ON d.client_id = c.client_id AND c.kind = 'metadata' AND c.issuer = ''
WHERE (sqlc.narg('id')::uuid IS NULL OR c.id = sqlc.narg('id')::uuid)
  AND (@search::text = '' OR strpos(lower(c.name), lower(@search::text)) > 0 OR strpos(lower(c.client_id), lower(@search::text)) > 0
       OR strpos(a.slug, lower(@search::text)) > 0)
  AND (sqlc.narg('after_id')::uuid IS NULL OR (lower(c.name), c.id) > (@after_name::text, sqlc.narg('after_id')::uuid))
ORDER BY lower(c.name), c.id LIMIT @max_rows;

-- name: Stored :one
SELECT issuer, client_id, kind, name, agent_id, (status = 'approved')::boolean AS approved, scopes, redirect_uris, grant_types, auth_method,
  jwks, jwks_uri, revision
FROM oauth.clients WHERE id = @id;

-- name: LockClient :one
SELECT id FROM oauth.clients WHERE id = @id FOR UPDATE;

-- name: LockAgent :one
-- Shared: several clients can be linked at once, and nobody makes the agent headless in between.
SELECT slug, headless FROM iam.agents WHERE id = @id FOR SHARE;

-- name: AgentGrants :many
SELECT r.name, r.grants, b.project_id, b.expires_at FROM policy.bindings b JOIN policy.roles r ON r.id = b.role_id
WHERE b.agent_id = @agent_id AND (b.expires_at IS NULL OR b.expires_at > @now::timestamptz)
ORDER BY r.name, b.id;

-- name: Insert :exec
INSERT INTO oauth.clients (id, issuer, client_id, kind, name, agent_id, status, scopes, redirect_uris, grant_types, auth_method, secret_hash,
  jwks, jwks_uri, created_by)
VALUES (@id, @issuer, @client_id, @kind, @name, @agent_id, @status, @scopes, @redirect_uris, @grant_types, @auth_method, @secret_hash,
  @jwks, @jwks_uri, @created_by);

-- name: Update :exec
-- A secret stays only while the client signs in with one. created_by is whoever chose last what the client proves itself with: that person can act as
-- the client, so they do not approve its calls (internal/approvals).
UPDATE oauth.clients SET name = @name, agent_id = @agent_id, status = @status, scopes = @scopes, redirect_uris = @redirect_uris,
  grant_types = @grant_types, auth_method = @auth_method, jwks = @jwks, jwks_uri = @jwks_uri, updated_at = now(), revision = revision + 1,
  secret_hash = CASE WHEN @keep_secret::boolean THEN secret_hash END, created_by = CASE WHEN @proves_anew::boolean THEN sqlc.narg('by')::uuid ELSE created_by END
WHERE id = @id;

-- name: SetSecret :exec
-- Whoever asked for the secret sees it: see Update.
UPDATE oauth.clients SET secret_hash = @secret_hash::text, created_by = sqlc.narg('by')::uuid, updated_at = now() WHERE id = @id;

-- name: Delete :exec
DELETE FROM oauth.clients WHERE id = @id;

-- name: DeleteDocument :exec
DELETE FROM oauth.documents WHERE client_id = @client_id;

-- name: DeleteConsentsOfClient :execrows
DELETE FROM oauth.consents WHERE client_id = @client_id;

-- name: Requests :many
-- A client that exists here was decided about, also when it is blocked.
SELECT r.client_id, r.first_seen, r.last_seen, r.attempts, u.id AS user_id, u.display_name AS user_name
FROM oauth.client_requests r LEFT JOIN iam.users u ON u.id = r.requested_by
WHERE NOT EXISTS (SELECT FROM oauth.clients c WHERE c.issuer = '' AND c.client_id = r.client_id)
  AND (@search::text = '' OR strpos(lower(r.client_id), lower(@search::text)) > 0)
  AND (sqlc.narg('before')::timestamptz IS NULL OR (r.last_seen, r.client_id) < (sqlc.narg('before')::timestamptz, @before_id::text))
ORDER BY r.last_seen DESC, r.client_id DESC LIMIT @max_rows;

-- name: DeleteRequest :execrows
DELETE FROM oauth.client_requests WHERE client_id = @client_id;

-- name: UserExists :one
SELECT EXISTS (SELECT FROM iam.users WHERE id = @id);

-- name: Consents :many
-- Somebody has as many as there are clients that they use, so there are no pages. The limit is for the unexpected. The agent is the one that the
-- person agreed to.
SELECT s.client_id, s.resource, s.scopes, s.granted_at, c.name AS client_name, a.id AS agent_id, a.slug AS agent_slug, a.name AS agent_name,
  g.used_at, g.live
FROM oauth.consents s
LEFT JOIN oauth.clients c ON c.client_id = s.client_id AND c.issuer = ''
LEFT JOIN iam.agents a ON a.id = s.agent_id
CROSS JOIN LATERAL (
  SELECT coalesce(max(g.used_at), '0001-01-01 00:00:00+00')::timestamptz AS used_at, count(*) FILTER (WHERE -- year 1 is Go's zero time
       g.created_at > @began_after::timestamptz AND g.used_at > @used_after::timestamptz
         AND EXISTS (SELECT FROM oauth.refresh_tokens r WHERE r.grant_id = g.id)
    OR g.used_at > @issued_after::timestamptz AND EXISTS (SELECT FROM oauth.access_tokens t WHERE t.grant_id = g.id)) AS live
  FROM oauth.grants g WHERE g.user_id = s.user_id AND g.client_id = s.client_id AND g.revoked_at IS NULL) g
WHERE s.user_id = @user_id
ORDER BY s.granted_at DESC, s.client_id, s.resource LIMIT 500;

-- name: Named :one
-- How a client and a person are called. Those that are gone have no name.
SELECT coalesce(c.id, '00000000-0000-0000-0000-000000000000')::uuid AS client_row, coalesce(c.name, '')::text AS client_name, coalesce(u.display_name, '')::text AS user_name
FROM (SELECT) one LEFT JOIN oauth.clients c ON c.client_id = @client_id::text AND c.issuer = '' LEFT JOIN iam.users u ON u.id = @user_id::uuid;

-- name: DeleteConsent :execrows
DELETE FROM oauth.consents WHERE user_id = @user_id AND client_id = @client_id AND resource = @resource;
