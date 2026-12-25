-- One replica at a time changes keys. The lock ends with the transaction.
-- name: Lock :exec
SELECT pg_advisory_xact_lock(hashtextextended('gatehouse.keys', 0));

-- name: TryLock :one
SELECT pg_try_advisory_xact_lock(hashtextextended('gatehouse.keys', 0));

-- Not now(), which is the start of the transaction and so lies before the wait for the lock.
-- name: Clock :one
SELECT clock_timestamp()::timestamptz;

-- name: List :many
SELECT * FROM ops.keys ORDER BY created_at, key_id;

-- name: Add :exec
INSERT INTO ops.keys (key_id, purpose, status, algorithm, public_key, sealed_key, created_at, changed_at)
VALUES (@key_id, @purpose, @status, @algorithm, @public_key, @sealed_key, @at::timestamptz, @at::timestamptz);

-- name: SetStatus :exec
UPDATE ops.keys SET status = @status, changed_at = @at WHERE key_id = @key_id;

-- name: Retire :exec
UPDATE ops.keys SET status = 'retired', sealed_key = @sealed_key, changed_at = @at WHERE key_id = @key_id;

-- name: Reseal :exec
UPDATE ops.keys SET sealed_key = @sealed_key WHERE key_id = @key_id;

-- What follows is for a new master key, in every table that holds a sealed value. A sealed value begins with the id of the master key that wraps it,
-- so the database can tell which ones are left: @head is how one under the newest key begins. A row that somebody else holds is passed over
-- and not waited for: these transactions lock many rows, and waiting could end in a deadlock.

-- name: KeysToRewrap :many
SELECT key_id, purpose, status, sealed_key FROM ops.keys
WHERE key_id > @after AND length(sealed_key) > 0 AND substr(sealed_key, 1, length(@head::bytea)) <> @head::bytea
ORDER BY key_id LIMIT @most;

-- name: KeysLeft :one
SELECT count(*) FROM ops.keys WHERE length(sealed_key) > 0 AND substr(sealed_key, 1, length(@head::bytea)) <> @head::bytea;

-- name: SessionsToRewrap :many
SELECT id, sealed_id_token FROM iam.sessions
WHERE id > @after AND substr(sealed_id_token, 1, length(@head::bytea)) <> @head::bytea
ORDER BY id LIMIT @most FOR UPDATE SKIP LOCKED;

-- name: ResealSession :exec
UPDATE iam.sessions SET sealed_id_token = @sealed WHERE id = @id;

-- name: SessionsLeft :one
SELECT count(*) FROM iam.sessions WHERE substr(sealed_id_token, 1, length(@head::bytea)) <> @head::bytea;

-- name: SecretsToRewrap :many
SELECT id, sealed FROM tools.secrets
WHERE id > @after AND substr(sealed, 1, length(@head::bytea)) <> @head::bytea
ORDER BY id LIMIT @most FOR UPDATE SKIP LOCKED;

-- name: ResealSecret :exec
UPDATE tools.secrets SET sealed = @sealed WHERE id = @id;

-- name: SecretsLeft :one
SELECT count(*) FROM tools.secrets WHERE substr(sealed, 1, length(@head::bytea)) <> @head::bytea;

-- name: ResultsToRewrap :many
SELECT principal, tool, key, arguments_sha, sealed_result FROM tools.idempotency
WHERE (principal, tool, key) > (@principal::text, @tool::text, @key::text) AND substr(sealed_result, 1, length(@head::bytea)) <> @head::bytea
ORDER BY principal, tool, key LIMIT @most FOR UPDATE SKIP LOCKED;

-- name: ResealResult :exec
UPDATE tools.idempotency SET sealed_result = @sealed WHERE principal = @principal AND tool = @tool AND key = @key;

-- name: ResultsLeft :one
SELECT count(*) FROM tools.idempotency WHERE substr(sealed_result, 1, length(@head::bytea)) <> @head::bytea;
