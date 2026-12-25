-- name: TryJobLock :one
SELECT pg_try_advisory_xact_lock(hashtextextended('gatehouse.job.' || @name::text, 0));

-- name: Beat :one
-- Returns the clock of the database.
INSERT INTO ops.replicas (boot_id, name, version) VALUES (@boot_id, @name, @version)
ON CONFLICT (boot_id) DO UPDATE SET seen_at = now() RETURNING clock_timestamp()::timestamptz AS now;

-- name: CountReplicas :one
SELECT count(*) FROM ops.replicas WHERE seen_at > now() - make_interval(secs => @within::float8);

-- name: Leave :exec
DELETE FROM ops.replicas WHERE boot_id = @boot_id;

-- name: CleanReplicas :execrows
DELETE FROM ops.replicas WHERE seen_at < now() - interval '1 day';

-- Every row below has a moment after which nothing reads it. It stays for one more day: a replica whose clock is behind must not
-- take a used code for one that never existed. The limits keep each statement short.

-- name: CleanTransactions :execrows
DELETE FROM oauth.transactions WHERE ctid = ANY (ARRAY(
  SELECT t.ctid FROM oauth.transactions t WHERE t.expires_at < now() - interval '1 day' LIMIT 5000));

-- name: CleanCodes :execrows
DELETE FROM oauth.codes WHERE ctid = ANY (ARRAY(
  SELECT t.ctid FROM oauth.codes t WHERE t.expires_at < now() - interval '1 day' LIMIT 5000));

-- name: CleanRefreshTokens :execrows
DELETE FROM oauth.refresh_tokens WHERE ctid = ANY (ARRAY(
  SELECT t.ctid FROM oauth.refresh_tokens t WHERE t.expires_at < now() - interval '1 day' LIMIT 5000));

-- name: CleanAccessTokens :execrows
DELETE FROM oauth.access_tokens WHERE ctid = ANY (ARRAY(
  SELECT t.ctid FROM oauth.access_tokens t WHERE t.expires_at < now() - interval '1 day' LIMIT 5000));

-- name: CleanUsedValues :execrows
DELETE FROM oauth.used_values WHERE ctid = ANY (ARRAY(
  SELECT t.ctid FROM oauth.used_values t WHERE t.expires_at < now() - interval '1 day' LIMIT 5000));

-- name: CleanDocuments :execrows
DELETE FROM oauth.documents WHERE ctid = ANY (ARRAY(
  SELECT t.ctid FROM oauth.documents t WHERE t.expires_at < now() - interval '1 day' LIMIT 5000));

-- name: AgentBySlug :one
SELECT id, name, status, headless FROM iam.agents WHERE slug = @slug;

-- name: InsertAgent :exec
INSERT INTO iam.agents (id, slug, name, headless) VALUES (@id, @slug, @name, @headless);

-- name: PersonByID :one
SELECT id, display_name, status FROM iam.users WHERE id = @id;

-- name: PeopleByEmail :many
-- Two are enough to know that the address does not name one person.
SELECT id, display_name, status FROM iam.users WHERE lower(email) = lower(@email::text) LIMIT 2;

-- name: RoleByName :one
SELECT id FROM policy.roles WHERE project_id IS NULL AND name = @name;

-- name: BindAgent :execrows
INSERT INTO policy.bindings (role_id, agent_id) VALUES (@role_id, @agent_id) ON CONFLICT DO NOTHING;

-- name: BindUser :execrows
INSERT INTO policy.bindings (role_id, user_id) VALUES (@role_id, @user_id) ON CONFLICT DO NOTHING;

-- name: InsertToken :exec
INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, user_id, scopes, networks, expires_at)
VALUES (@id, @name, @secret_hash, @hint, @agent_id, sqlc.narg('user_id'), @scopes, @networks, @expires_at);
