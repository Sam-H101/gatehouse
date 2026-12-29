-- name: Approvers :many
-- Who has approved a call that waits to be made.
SELECT DISTINCT a.decided_by::uuid AS who FROM tools.approvals a
WHERE a.status = 'approved' AND a.expires_at > @now::timestamptz AND a.kind = @kind::text AND a.tool = @tool::text
  AND a.arguments_sha = @digest::bytea AND a.decided_by IS NOT NULL
  AND a.user_id IS NOT DISTINCT FROM sqlc.narg('user_id')::uuid
  AND a.agent_id IS NOT DISTINCT FROM sqlc.narg('agent_id')::uuid
  AND a.project_id IS NOT DISTINCT FROM sqlc.narg('project_id')::uuid;

-- name: Take :one
-- One statement, so of several calls at once each approved record serves one. The decision of somebody who was disabled since then does not count:
-- whoever has taken over an account may have made it.
UPDATE tools.approvals SET status = 'used', used_at = @now::timestamptz
WHERE id = (
  SELECT a.id FROM tools.approvals a
  WHERE a.status = 'approved' AND a.expires_at > @now::timestamptz AND a.kind = @kind::text AND a.tool = @tool::text
    AND a.arguments_sha = @digest::bytea
    AND a.user_id IS NOT DISTINCT FROM sqlc.narg('user_id')::uuid
    AND a.agent_id IS NOT DISTINCT FROM sqlc.narg('agent_id')::uuid
    AND a.project_id IS NOT DISTINCT FROM sqlc.narg('project_id')::uuid
    AND (a.kind = 'confirm' OR a.decided_by = ANY(@approvers::uuid[]))
    AND EXISTS (SELECT 1 FROM iam.users u WHERE u.id = a.decided_by AND u.status = 'active')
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
-- gone: an agent has made the call on its own, with an app that is not registered any more. Nobody can say then who that was.
SELECT a.id, a.kind, a.status, a.project_id, a.user_id, a.agent_id, a.client_id, a.tool, a.arguments, a.arguments_sha, a.created_at, a.expires_at, a.decided_at,
  a.decided_by, a.comment, a.used_at,
  (a.user_id IS NULL AND a.client_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM oauth.clients c WHERE c.client_id = a.client_id))::boolean AS gone
FROM tools.approvals a WHERE a.id = @id;

-- name: Held :many
-- The agents as which somebody could have made a call on its own since a moment: they have made a token for it, or an app that signs in by itself.
-- created_by of an app is whoever has seen or chosen last what it proves itself with (admin/clients).
SELECT t.agent_id, ''::text AS client_id FROM iam.api_tokens t
WHERE t.created_by = @who::uuid AND t.user_id IS NULL AND t.expires_at > @since::timestamptz AND (t.revoked_at IS NULL OR t.revoked_at > @since::timestamptz)
UNION
SELECT c.agent_id, c.client_id FROM oauth.clients c WHERE c.created_by = @who::uuid AND (c.issuer <> '' OR 'client_credentials' = ANY(c.grant_types));

-- name: Decide :execrows
-- Who may decide is checked before; the last lines keep a mistake there from approving one's own call.
UPDATE tools.approvals
SET status = @status, decided_at = @now::timestamptz, decided_by = @by::uuid, comment = sqlc.narg('comment'), expires_at = @expires_at
WHERE id = @id AND status = 'pending' AND expires_at > @now::timestamptz
  AND (kind = 'confirm' AND user_id = @by::uuid OR kind = 'approval' AND user_id IS DISTINCT FROM @by::uuid
    AND (user_id IS NOT NULL OR agent_id <> ALL(@held_agents::uuid[]) AND (client_id IS NULL OR client_id <> ALL(@held_clients::text[]))));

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
      AND (user_id IS NOT NULL OR agent_id <> ALL(@held_agents::uuid[]) AND (client_id IS NULL OR client_id <> ALL(@held_clients::text[])))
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
    AND (user_id IS NOT NULL OR agent_id <> ALL(@held_agents::uuid[]) AND (client_id IS NULL OR client_id <> ALL(@held_clients::text[])))
    AND (@every_project::bool AND (project_id IS NULL OR project_id <> ALL(@except::uuid[])) OR project_id = ANY(@projects::uuid[]))
  LIMIT @most::int) x;

-- name: Clean :execrows
DELETE FROM tools.approvals WHERE id IN (SELECT a.id FROM tools.approvals a WHERE a.expires_at < @before::timestamptz LIMIT 1000);

-- name: UseStanding :one
-- One statement with every condition, so one that is taken back at the same moment either counts for this call or does not, and none comes in between.
-- The roles of now say since when it must have been made. What the person has denied stays denied for as long as the caller was told.
--
-- A question about this very call ends with it: nobody can prevent the call any more by denying it. The question is locked before anything is looked at, so
-- a denial at the same moment either stops the call or comes too late, and the person hears that. The first condition is written as the two indexes want it.
WITH asked AS (
  SELECT a.id, a.status FROM tools.approvals a
  WHERE (a.status = 'pending' OR a.status = 'denied') AND a.expires_at > @now::timestamptz AND a.kind = 'confirm' AND a.tool = @tool::text
    AND a.arguments_sha = @digest::bytea AND a.user_id = @user_id::uuid AND a.agent_id = @agent_id::uuid
    AND a.project_id IS NOT DISTINCT FROM sqlc.narg('project_id')::uuid
  FOR UPDATE
), used AS (
  UPDATE tools.standing s SET uses = s.uses + 1, last_used_at = @now::timestamptz
  WHERE s.user_id = @user_id::uuid AND s.agent_id = @agent_id::uuid AND s.tool = @tool::text AND s.bound_sha = @bound::bytea
    AND s.project_id IS NOT DISTINCT FROM sqlc.narg('project_id')::uuid
    AND s.ended_at IS NULL AND s.expires_at > @now::timestamptz AND s.created_at > @since::timestamptz
    AND NOT EXISTS (SELECT 1 FROM asked WHERE asked.status = 'denied')
  RETURNING s.id
), answered AS (
  UPDATE tools.approvals a SET status = 'covered', decided_at = @now::timestamptz, decided_by = @user_id::uuid
  WHERE a.id IN (SELECT asked.id FROM asked) AND a.status = 'pending' AND EXISTS (SELECT 1 FROM used)
)
SELECT used.id FROM used;

-- name: WaitingLike :many
-- The other calls of a tool that wait for the same person. Nobody has more than a few, see Options.MaxPending.
SELECT a.id, a.arguments, a.arguments_sha FROM tools.approvals a
WHERE a.status = 'pending' AND a.expires_at > @now::timestamptz AND a.kind = 'confirm' AND a.tool = @tool::text
  AND a.user_id = @user_id::uuid AND a.agent_id = @agent_id::uuid AND a.project_id IS NOT DISTINCT FROM sqlc.narg('project_id')::uuid;

-- name: Cover :execrows
UPDATE tools.approvals SET status = 'covered', decided_at = @now::timestamptz, decided_by = @by::uuid
WHERE id = ANY(@ids::uuid[]) AND status = 'pending';

-- name: LockPerson :one
-- Two at once would count the same ones, and somebody who is being disabled must not get one after the others have ended.
SELECT u.status = 'active' AS active FROM iam.users u WHERE u.id = @id FOR NO KEY UPDATE;

-- name: LockAgent :one
SELECT a.status = 'active' AS active FROM iam.agents a WHERE a.id = @id FOR SHARE;

-- name: ReplaceStanding :exec
UPDATE tools.standing SET ended_at = @now::timestamptz, ended_by = user_id
WHERE user_id = @user_id::uuid AND agent_id = @agent_id::uuid AND tool = @tool::text AND bound_sha = @bound::bytea
  AND project_id IS NOT DISTINCT FROM sqlc.narg('project_id')::uuid AND ended_at IS NULL;

-- name: CountStanding :one
SELECT count(*) FROM tools.standing WHERE user_id = @user_id::uuid AND ended_at IS NULL AND expires_at > @now::timestamptz;

-- name: InsertStanding :one
INSERT INTO tools.standing (id, user_id, agent_id, project_id, tool, object, bound_sha, created_at, expires_at, approval_id)
VALUES (@id, @user_id, @agent_id, sqlc.narg('project_id'), @tool, sqlc.narg('object'), @bound, @now::timestamptz, @expires_at, @approval_id)
RETURNING *;

-- name: Standing :many
-- Of one person. Nobody has more than a few hundred that count, see mostStanding.
SELECT * FROM tools.standing s
WHERE s.user_id = @user_id::uuid AND (sqlc.narg('agent_id')::uuid IS NULL OR s.agent_id = sqlc.narg('agent_id')::uuid)
  AND (sqlc.narg('id')::uuid IS NULL OR s.id = sqlc.narg('id')::uuid)
  AND (sqlc.narg('approval_id')::uuid IS NULL OR s.approval_id = sqlc.narg('approval_id')::uuid)
  AND (@over::bool OR s.ended_at IS NULL AND s.expires_at > @now::timestamptz)
ORDER BY s.created_at DESC, s.id DESC LIMIT 500;

-- name: WithdrawAllowed :execrows
-- The call on whose page a standing permission was made, if it was not made since. Whoever takes the permission back wants to be asked about that one too.
UPDATE tools.approvals SET status = 'withdrawn', decided_at = @now::timestamptz
WHERE status = 'approved' AND expires_at > @now::timestamptz AND id = (
  SELECT s.approval_id FROM tools.standing s
  WHERE s.user_id = @user_id::uuid AND s.id = @id AND (sqlc.narg('agent_id')::uuid IS NULL OR s.agent_id = sqlc.narg('agent_id')::uuid) AND s.ended_at IS NULL);

-- name: EndStanding :execrows
UPDATE tools.standing SET ended_at = @now::timestamptz, ended_by = @user_id::uuid
WHERE id = @id AND user_id = @user_id::uuid AND (sqlc.narg('agent_id')::uuid IS NULL OR agent_id = sqlc.narg('agent_id')::uuid) AND ended_at IS NULL;

-- name: EndStandingOf :execrows
-- With a client: those for the agents that people have allowed it to be. Always in the same order, so that nobody waits for each other.
UPDATE tools.standing SET ended_at = clock_timestamp(), ended_by = sqlc.narg('by')::uuid
WHERE id IN (
  SELECT s.id FROM tools.standing s
  WHERE s.ended_at IS NULL AND (sqlc.narg('user_id')::uuid IS NULL OR s.user_id = sqlc.narg('user_id')::uuid)
    AND (sqlc.narg('agent_id')::uuid IS NULL OR s.agent_id = sqlc.narg('agent_id')::uuid)
    AND (sqlc.narg('client_id')::text IS NULL OR EXISTS (
      SELECT 1 FROM oauth.consents c WHERE c.client_id = sqlc.narg('client_id')::text AND c.user_id = s.user_id AND c.agent_id = s.agent_id))
  ORDER BY s.id FOR UPDATE);

-- name: CleanStanding :execrows
DELETE FROM tools.standing WHERE id IN (SELECT s.id FROM tools.standing s WHERE least(s.ended_at, s.expires_at) < @before::timestamptz LIMIT 1000);
