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
