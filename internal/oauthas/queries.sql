-- Every time comes from the program, so that the lifetimes here follow the same clock as those that the library checks.

-- name: Client :one
SELECT kind, name, (status = 'approved')::boolean AS approved, redirect_uris, grant_types, auth_method, secret_hash, jwks, jwks_uri
FROM oauth.clients WHERE issuer = '' AND client_id = @client_id;

-- name: Standing :one
-- Everything that a grant rests on, as it is now. A row says that the client exists; each part is judged by the program. Asked at every
-- token request, and not taken from the snapshot, because what is issued here outlives the moment.
SELECT c.name, (c.status = 'approved')::boolean AS approved, c.scopes,
  a.id AS agent_id, a.name AS agent_name, (a.status = 'active')::boolean AS agent_active, a.headless,
  coalesce(u.status = 'active', false)::boolean AS person_active, coalesce(u.display_name, '')::text AS person_name,
  s.scopes AS consented, s.redirects_hash, coalesce(s.lasting, false)::boolean AS lasting, g.used_at AS grant_used_at, g.scopes AS grant_scopes
FROM oauth.clients c
JOIN iam.agents a ON a.id = c.agent_id
LEFT JOIN iam.users u ON u.id = sqlc.narg('user_id')::uuid
-- What the person allowed the client as another agent, or when nobody noted as which, is no consent for this one.
LEFT JOIN oauth.consents s ON s.user_id = u.id AND s.client_id = c.client_id AND s.resource = @resource AND s.agent_id = c.agent_id
LEFT JOIN oauth.grants g ON g.id = sqlc.narg('grant_id')::text
WHERE c.issuer = '' AND c.client_id = @client_id;

-- name: NoteRequest :execrows
-- Anybody who can sign in can cause a row here, so there is a limit for each person and one for all.
INSERT INTO oauth.client_requests (client_id, first_seen, last_seen, requested_by)
SELECT @client_id::text, @now::timestamptz, @now::timestamptz, @user_id::uuid
WHERE EXISTS (SELECT FROM oauth.client_requests r WHERE r.client_id = @client_id::text)
   OR ((SELECT count(*) FROM oauth.client_requests) < @most::bigint
       AND (SELECT count(*) FROM oauth.client_requests r WHERE r.requested_by = @user_id::uuid) < @most_each::bigint)
ON CONFLICT (client_id) DO UPDATE SET last_seen = EXCLUDED.last_seen, attempts = client_requests.attempts + 1;

-- name: StartTransaction :exec
INSERT INTO oauth.transactions (id_hash, session_id, user_id, query, expires_at)
VALUES (@id_hash, @session_id, @user_id, @query, @expires_at);

-- name: TakeTransaction :one
-- Deleting the row is what makes a consent page work only once, on all replicas. The wrong session does not use it up.
DELETE FROM oauth.transactions WHERE id_hash = @id_hash AND session_id = @session_id AND user_id = @user_id
RETURNING query, expires_at;

-- name: KeepConsent :execrows
-- The lock makes this wait for an administrator who is just changing the client: what the person has agreed to is this agent. New redirect
-- addresses start from nothing, because they can lead to somebody else, and so does another agent. Whether the client stays connected is what the
-- last page said.
WITH c AS (
  SELECT k.client_id, k.agent_id FROM oauth.clients k
  WHERE k.issuer = '' AND k.client_id = @client_id::text AND k.status = 'approved' AND k.agent_id = @agent_id::uuid FOR SHARE)
INSERT INTO oauth.consents (user_id, client_id, resource, agent_id, scopes, lasting, redirects_hash, granted_at)
SELECT @user_id::uuid, c.client_id, @resource::text, c.agent_id, @scopes::text[], @lasting::boolean, @redirects_hash::bytea, @now::timestamptz FROM c
ON CONFLICT (user_id, client_id, resource) DO UPDATE SET
  scopes = CASE WHEN consents.redirects_hash = EXCLUDED.redirects_hash AND consents.agent_id = EXCLUDED.agent_id
    THEN ARRAY(SELECT DISTINCT s FROM unnest(consents.scopes || EXCLUDED.scopes) s ORDER BY s) ELSE EXCLUDED.scopes END,
  agent_id = EXCLUDED.agent_id, lasting = EXCLUDED.lasting, redirects_hash = EXCLUDED.redirects_hash, granted_at = EXCLUDED.granted_at;

-- name: CreateCode :exec
WITH g AS (
  INSERT INTO oauth.grants (id, client_id, user_id, scopes, created_at, used_at)
  VALUES (@grant_id, @client_id, @user_id::uuid, @scopes, @now, @now))
INSERT INTO oauth.codes (signature, grant_id, request, expires_at) VALUES (@signature, @grant_id, @request, @expires_at);

-- name: Code :one
SELECT c.request, (c.used_at IS NOT NULL OR g.revoked_at IS NOT NULL)::boolean AS dead
FROM oauth.codes c JOIN oauth.grants g ON g.id = c.grant_id WHERE c.signature = @signature;

-- name: UseCode :execrows
-- The single use of a code. A second request waits for the lock on the row and then finds nothing to update.
UPDATE oauth.codes c SET used_at = @now::timestamptz FROM oauth.grants g
WHERE c.signature = @signature AND c.used_at IS NULL AND g.id = c.grant_id AND g.revoked_at IS NULL;

-- name: SetChallenge :execrows
UPDATE oauth.codes SET pkce = @pkce WHERE signature = @signature;

-- name: Challenge :one
SELECT pkce FROM oauth.codes WHERE signature = @signature AND pkce IS NOT NULL;

-- name: CreateAgentGrant :execrows
-- Only while the client still is what it was when it proved who it is. An administrator who takes something away from it, or replaces its secret,
-- ends its grants in the same transaction, and would miss one that comes a moment later. The lock makes one of the two wait for the other.
WITH c AS (
  SELECT k.client_id FROM oauth.clients k
  WHERE k.issuer = '' AND k.client_id = @client_id::text AND k.status = 'approved' AND k.agent_id = @agent_id::uuid AND k.scopes @> @scopes::text[]
    AND (k.kind = 'metadata' OR 'client_credentials' = ANY (k.grant_types)) AND k.secret_hash IS NOT DISTINCT FROM sqlc.narg('secret_hash')::text
    AND k.jwks::text IS NOT DISTINCT FROM sqlc.narg('jwks')::text AND k.jwks_uri IS NOT DISTINCT FROM sqlc.narg('jwks_uri')::text FOR SHARE)
INSERT INTO oauth.grants (id, client_id, scopes, created_at, used_at)
SELECT @id::text, c.client_id, @scopes::text[], @now::timestamptz, @now::timestamptz FROM c;

-- name: UseGrant :execrows
UPDATE oauth.grants SET used_at = @now WHERE id = @id AND revoked_at IS NULL;

-- name: GrantOwner :one
SELECT g.client_id, g.user_id, coalesce(c.name, '')::text AS client_name
FROM oauth.grants g LEFT JOIN oauth.clients c ON c.client_id = g.client_id AND c.issuer = '' WHERE g.id = @id;

-- name: CreateAccessToken :exec
INSERT INTO oauth.access_tokens (signature, grant_id, request, expires_at) VALUES (@signature, @grant_id, @request, @expires_at);

-- name: AccessToken :one
SELECT a.request FROM oauth.access_tokens a JOIN oauth.grants g ON g.id = a.grant_id WHERE a.signature = @signature AND g.revoked_at IS NULL;

-- name: DeleteAccessToken :exec
DELETE FROM oauth.access_tokens WHERE signature = @signature;

-- name: CreateRefreshToken :exec
INSERT INTO oauth.refresh_tokens (signature, grant_id, request, expires_at) VALUES (@signature, @grant_id, @request, @expires_at);

-- name: RefreshToken :one
SELECT r.request, (r.rotated_at IS NOT NULL OR g.revoked_at IS NOT NULL)::boolean AS dead
FROM oauth.refresh_tokens r JOIN oauth.grants g ON g.id = r.grant_id WHERE r.signature = @signature;

-- name: RotateRefreshToken :execrows
-- The single use of a refresh token, like UseCode.
UPDATE oauth.refresh_tokens r SET rotated_at = @now::timestamptz FROM oauth.grants g
WHERE r.signature = @signature AND r.rotated_at IS NULL AND g.id = r.grant_id AND g.revoked_at IS NULL;

-- name: UpdateRefreshToken :execrows
UPDATE oauth.refresh_tokens SET request = @request WHERE signature = @signature;

-- name: DeleteRefreshToken :exec
DELETE FROM oauth.refresh_tokens WHERE signature = @signature;

-- name: UseOnce :execrows
INSERT INTO oauth.used_values (kind, client_id, value_hash, expires_at) VALUES (@kind, @client_id, @value_hash, @expires_at)
ON CONFLICT (kind, client_id, value_hash) DO UPDATE SET expires_at = EXCLUDED.expires_at WHERE used_values.expires_at < @now::timestamptz;

-- name: Used :one
SELECT EXISTS (SELECT FROM oauth.used_values
  WHERE kind = @kind AND client_id = @client_id AND value_hash = @value_hash AND expires_at >= @now::timestamptz);

-- name: Document :one
SELECT domain, metadata, fetched_at, expires_at, must_revalidate FROM oauth.documents WHERE client_id = @client_id;

-- name: KeepDocument :exec
INSERT INTO oauth.documents (client_id, domain, metadata, fetched_at, expires_at, must_revalidate)
VALUES (@client_id, @domain, @metadata, @fetched_at, @expires_at, @must_revalidate)
ON CONFLICT (client_id) DO UPDATE SET domain = EXCLUDED.domain, metadata = EXCLUDED.metadata, fetched_at = EXCLUDED.fetched_at,
  expires_at = EXCLUDED.expires_at, must_revalidate = EXCLUDED.must_revalidate;

-- name: DeleteDocument :exec
DELETE FROM oauth.documents WHERE client_id = @client_id;

-- name: CountDocuments :one
SELECT count(*) FROM oauth.documents WHERE domain = @domain;

-- name: TryCleanUp :one
SELECT pg_try_advisory_xact_lock(hashtextextended('oauthas.clean_up', 0));

-- name: CleanGrants :execrows
-- Deleting a grant is no revocation: no replica hears of it. So only those go whose last access token has long expired. Everything that was
-- issued for a grant goes with it. An agent on its own has no refresh token, and its grant ends with its access token.
DELETE FROM oauth.grants WHERE id = ANY (ARRAY(
  SELECT g.id FROM oauth.grants g
  WHERE g.revoked_at < @revoked_before::timestamptz
     OR g.revoked_at IS NULL AND (g.created_at < @began_before::timestamptz OR g.used_at < @used_before::timestamptz
        OR g.user_id IS NULL AND g.used_at < @revoked_before::timestamptz)
  LIMIT @most::int));

-- name: CleanRequests :execrows
DELETE FROM oauth.client_requests WHERE last_seen < @before;
