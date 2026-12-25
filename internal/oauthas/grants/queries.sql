-- name: HoldState :exec
SELECT ops.hold_state();

-- name: Revoke :execrows
-- Locked in the order of the ids, so that two revocations at the same time wait for each other and never deadlock. The trigger on the table
-- tells every replica.
UPDATE oauth.grants SET revoked_at = now(), revoke_reason = @reason::text
WHERE id = ANY (ARRAY(
  SELECT g.id FROM oauth.grants g
  WHERE g.revoked_at IS NULL
    AND (sqlc.narg(grant_id)::text IS NULL OR g.id = sqlc.narg(grant_id))
    AND (sqlc.narg(user_id)::uuid IS NULL OR g.user_id = sqlc.narg(user_id))
    AND (sqlc.narg(client_id)::text IS NULL OR g.client_id = sqlc.narg(client_id))
  ORDER BY g.id FOR UPDATE)) AND revoked_at IS NULL;
