-- name: Lock :one
-- Writers of one collection wait for each other, or two of them could both take the last free place.
SELECT id FROM code.collections WHERE id = @collection_id FOR NO KEY UPDATE;

-- name: Get :one
SELECT value FROM code.kv WHERE collection_id = @collection_id AND key = @key AND (expires_at IS NULL OR expires_at > now());

-- name: Used :one
-- What the other keys use. The ones that have ended were removed before.
SELECT count(*)::bigint AS keys, coalesce(sum(bytes), 0)::bigint AS bytes FROM code.kv WHERE collection_id = @collection_id AND key <> @key;

-- name: Put :exec
INSERT INTO code.kv (collection_id, key, value, bytes, expires_at)
VALUES (@collection_id, @key, @value, @bytes, CASE WHEN @ttl_ms::bigint = 0 THEN NULL ELSE now() + @ttl_ms::bigint * interval '1 millisecond' END)
ON CONFLICT (collection_id, key) DO UPDATE SET value = excluded.value, bytes = excluded.bytes, expires_at = excluded.expires_at, updated_at = now();

-- name: Remove :one
-- One statement for both answers: whether the key was there, and not only the rest of one that has ended.
WITH gone AS (DELETE FROM code.kv WHERE collection_id = @collection_id AND key = @key RETURNING expires_at)
SELECT count(*) FILTER (WHERE expires_at IS NULL OR expires_at > now())::bigint FROM gone;

-- name: List :many
SELECT key FROM code.kv
WHERE collection_id = @collection_id AND starts_with(key, @prefix::text) AND key COLLATE "C" > @after::text AND (expires_at IS NULL OR expires_at > now())
ORDER BY key COLLATE "C" LIMIT @max_rows;

-- name: CleanCollection :exec
DELETE FROM code.kv WHERE collection_id = @collection_id AND expires_at <= now();

-- name: Clean :execrows
DELETE FROM code.kv WHERE (collection_id, key) IN (SELECT k.collection_id, k.key FROM code.kv k WHERE k.expires_at <= now() ORDER BY k.expires_at LIMIT @max_rows);
