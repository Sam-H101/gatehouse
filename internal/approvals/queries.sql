-- name: Take :one
-- One statement, so of several calls at once each approved record serves one.
UPDATE tools.approvals SET status = 'used', used_at = @now::timestamptz
WHERE id = (
  SELECT a.id FROM tools.approvals a
  WHERE a.status = 'approved' AND a.expires_at > @now::timestamptz AND a.kind = @kind::text AND a.tool = @tool::text
    AND a.arguments_sha = @digest::bytea
    AND a.user_id IS NOT DISTINCT FROM sqlc.narg('user_id')::uuid
    AND a.agent_id IS NOT DISTINCT FROM sqlc.narg('agent_id')::uuid
    AND a.project_id IS NOT DISTINCT FROM sqlc.narg('project_id')::uuid
  ORDER BY a.created_at, a.id LIMIT 1 FOR UPDATE SKIP LOCKED)
RETURNING id;

-- name: LockCaller :exec
SELECT pg_advisory_xact_lock(hashtextextended('gatehouse.approvals.' || @caller::text, 0));

-- name: FindPending :one
SELECT a.id FROM tools.approvals a
WHERE a.status = 'pending' AND a.expires_at > @now::timestamptz AND a.kind = @kind::text AND a.tool = @tool::text
  AND a.arguments_sha = @digest::bytea
  AND a.user_id IS NOT DISTINCT FROM sqlc.narg('user_id')::uuid
  AND a.agent_id IS NOT DISTINCT FROM sqlc.narg('agent_id')::uuid
  AND a.project_id IS NOT DISTINCT FROM sqlc.narg('project_id')::uuid
ORDER BY a.created_at, a.id LIMIT 1;

-- name: FindDenied :one
SELECT a.expires_at, a.comment FROM tools.approvals a
WHERE a.status = 'denied' AND a.expires_at > @now::timestamptz AND a.kind = @kind::text AND a.tool = @tool::text
  AND a.arguments_sha = @digest::bytea
  AND a.user_id IS NOT DISTINCT FROM sqlc.narg('user_id')::uuid
  AND a.agent_id IS NOT DISTINCT FROM sqlc.narg('agent_id')::uuid
  AND a.project_id IS NOT DISTINCT FROM sqlc.narg('project_id')::uuid
ORDER BY a.expires_at DESC LIMIT 1;

-- name: CountPending :one
SELECT count(*) FROM tools.approvals
WHERE status = 'pending' AND expires_at > @now::timestamptz
  AND user_id IS NOT DISTINCT FROM sqlc.narg('user_id')::uuid
  AND agent_id IS NOT DISTINCT FROM sqlc.narg('agent_id')::uuid;

-- name: Insert :one
INSERT INTO tools.approvals (kind, project_id, user_id, agent_id, client_id, tool, arguments, arguments_sha, created_at, expires_at)
VALUES (@kind, sqlc.narg('project_id'), sqlc.narg('user_id'), sqlc.narg('agent_id'), sqlc.narg('client_id'), @tool, (@arguments::text)::json, @digest,
        @now::timestamptz, @expires_at)
RETURNING id;

-- name: Look :one
SELECT status, expires_at, comment FROM tools.approvals
WHERE id = @id AND user_id IS NOT DISTINCT FROM sqlc.narg('user_id')::uuid AND agent_id IS NOT DISTINCT FROM sqlc.narg('agent_id')::uuid;

-- name: Poll :one
SELECT status, expires_at FROM tools.approvals WHERE id = @id;

-- name: Withdraw :execrows
UPDATE tools.approvals SET status = 'withdrawn', decided_at = @now::timestamptz
WHERE id = @id AND status IN ('pending', 'approved')
  AND user_id IS NOT DISTINCT FROM sqlc.narg('user_id')::uuid AND agent_id IS NOT DISTINCT FROM sqlc.narg('agent_id')::uuid;

-- name: Get :one
SELECT id, kind, status, project_id, user_id, agent_id, client_id, tool, arguments, created_at, expires_at, decided_at, decided_by, comment, used_at
FROM tools.approvals WHERE id = @id;

-- name: Decide :execrows
-- Who may decide is checked before; the last line keeps a mistake there from approving one's own call.
UPDATE tools.approvals
SET status = @status, decided_at = @now::timestamptz, decided_by = @by::uuid, comment = sqlc.narg('comment'), expires_at = @expires_at
WHERE id = @id AND status = 'pending' AND expires_at > @now::timestamptz
  AND (kind = 'confirm' AND user_id = @by::uuid OR kind = 'approval' AND user_id IS DISTINCT FROM @by::uuid);

-- name: List :many
SELECT id, kind, status, project_id, user_id, agent_id, client_id, tool, created_at, expires_at, decided_at, decided_by, comment, used_at
FROM tools.approvals
WHERE (sqlc.narg('kind')::text IS NULL OR kind = sqlc.narg('kind')::text)
  AND (sqlc.narg('user_id')::uuid IS NULL OR user_id = sqlc.narg('user_id')::uuid)
  AND (@every_project::bool OR project_id = ANY(@projects::uuid[]))
  AND (NOT @waiting::bool OR status = 'pending' AND expires_at > @now::timestamptz)
  AND (sqlc.narg('before')::uuid IS NULL OR id < sqlc.narg('before')::uuid)
ORDER BY id DESC LIMIT @max_rows;

-- name: Queue :many
-- What somebody can decide: confirmations of their own calls, and calls of others that need an approval. And with asked, their own calls that
-- somebody else has to approve.
SELECT id, kind, status, project_id, user_id, agent_id, client_id, tool, created_at, expires_at, decided_at, decided_by, comment, used_at
FROM tools.approvals
WHERE (kind = 'confirm' AND @confirms::bool AND user_id = sqlc.narg('user_id')::uuid
      AND (sqlc.narg('agent_id')::uuid IS NULL OR agent_id = sqlc.narg('agent_id')::uuid)
    OR kind = 'approval' AND @approves::bool
      AND (user_id IS DISTINCT FROM sqlc.narg('user_id')::uuid OR user_id IS NULL AND agent_id IS DISTINCT FROM sqlc.narg('agent_id')::uuid)
      AND (@every_project::bool AND (project_id IS NULL OR project_id <> ALL(@except::uuid[])) OR project_id = ANY(@projects::uuid[]))
    OR kind = 'approval' AND @asked::bool AND user_id IS NOT DISTINCT FROM sqlc.narg('user_id')::uuid
      AND (sqlc.narg('user_id')::uuid IS NOT NULL AND sqlc.narg('agent_id')::uuid IS NULL OR agent_id = sqlc.narg('agent_id')::uuid))
  AND (NOT @waiting::bool OR status = 'pending' AND expires_at > @now::timestamptz)
  AND (sqlc.narg('before')::uuid IS NULL OR id < sqlc.narg('before')::uuid)
ORDER BY id DESC LIMIT @max_rows;

-- name: CountToApprove :one
SELECT count(*) FROM (SELECT FROM tools.approvals
  WHERE kind = 'approval' AND status = 'pending' AND expires_at > @now::timestamptz
    AND (user_id IS DISTINCT FROM sqlc.narg('user_id')::uuid OR user_id IS NULL AND agent_id IS DISTINCT FROM sqlc.narg('agent_id')::uuid)
    AND (@every_project::bool AND (project_id IS NULL OR project_id <> ALL(@except::uuid[])) OR project_id = ANY(@projects::uuid[]))
  LIMIT @most::int) x;

-- name: Clean :execrows
DELETE FROM tools.approvals WHERE id IN (SELECT a.id FROM tools.approvals a WHERE a.expires_at < @before::timestamptz LIMIT 1000);
