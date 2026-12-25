-- name: Claim :one
-- A row is claimed when it is new, when it has expired, or when its first call can be repeated without harm and its replica
-- must have died. No row back means that somebody else has it.
INSERT INTO tools.idempotency AS i (principal, tool, key, arguments_sha, created_at, expires_at)
VALUES (@principal, @tool, @key, @digest, @now::timestamptz, @expires_at)
ON CONFLICT (principal, tool, key) DO UPDATE
SET arguments_sha = EXCLUDED.arguments_sha, sealed_result = NULL, created_at = EXCLUDED.created_at, expires_at = EXCLUDED.expires_at
WHERE i.expires_at <= EXCLUDED.created_at
   OR @repeatable::bool AND i.sealed_result IS NULL AND i.arguments_sha = EXCLUDED.arguments_sha AND i.created_at <= @died_before::timestamptz
RETURNING i.created_at;

-- name: Look :one
SELECT arguments_sha, sealed_result, created_at FROM tools.idempotency WHERE principal = @principal AND tool = @tool AND key = @key;

-- name: Keep :execrows
UPDATE tools.idempotency SET sealed_result = @sealed_result
WHERE principal = @principal AND tool = @tool AND key = @key AND created_at = @claimed_at AND sealed_result IS NULL;

-- name: Release :execrows
DELETE FROM tools.idempotency
WHERE principal = @principal AND tool = @tool AND key = @key AND created_at = @claimed_at AND sealed_result IS NULL;

-- name: CleanIdempotency :execrows
DELETE FROM tools.idempotency WHERE (principal, tool, key) IN
  (SELECT i.principal, i.tool, i.key FROM tools.idempotency i WHERE i.expires_at < @before::timestamptz LIMIT 1000);
