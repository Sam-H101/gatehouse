-- name: Lineage :one
SELECT l.system_id, l.timeline, l.seen_at, coalesce(l.doubt, '')::text AS doubt, coalesce(l.doubt_at, to_timestamp(0))::timestamptz AS doubt_at FROM ops.lineage l;

-- name: Seen :one
-- Only while the histories agree. Otherwise it would say that this history was the one that Gatehouse has worked with. No row: another replica was here
-- just now.
UPDATE ops.lineage SET seen_at = clock_timestamp() WHERE system_id = @system_id AND timeline = @timeline AND seen_at < clock_timestamp() - interval '4 seconds'
RETURNING seen_at;

-- name: Adopt :execrows
-- Of several replicas one does it. A doubt that is there already stays.
UPDATE ops.lineage SET system_id = @system_id, timeline = @timeline, seen_at = clock_timestamp(), doubt = coalesce(doubt, sqlc.narg('doubt')::text),
  doubt_at = CASE WHEN doubt IS NULL AND sqlc.narg('doubt')::text IS NOT NULL THEN clock_timestamp() ELSE doubt_at END
WHERE system_id <> @system_id OR timeline <> @timeline;

-- name: Distrust :exec
-- The content is older than what this process has seen, and nothing in the database shows it. A gateway that starts later knows nothing of that, so the row has to
-- name a history that no server has.
UPDATE ops.lineage SET timeline = 0 WHERE system_id = @system_id AND timeline = @timeline;

-- name: SetDoubt :execrows
UPDATE ops.lineage SET doubt = @doubt::text, doubt_at = clock_timestamp() WHERE doubt IS NULL;

-- name: Settle :exec
UPDATE ops.lineage SET system_id = @system_id, timeline = @timeline, seen_at = clock_timestamp(), doubt = NULL, doubt_at = NULL;

-- name: NewestEvent :one
-- Without those of "restore finish": the first attempt may have failed, and its events say nothing about the time before.
SELECT coalesce((SELECT e.logged_at FROM audit.events e WHERE e.action <> 'system.restore' ORDER BY e.logged_at DESC LIMIT 1), to_timestamp(0))::timestamptz;

-- name: AliveGateways :one
SELECT count(*) FROM ops.replicas WHERE seen_at > clock_timestamp() - interval '15 seconds';

-- name: LiveTokens :one
SELECT count(*) FROM iam.api_tokens WHERE revoked_at IS NULL AND expires_at > clock_timestamp();

-- name: LiveGrants :one
SELECT count(*) FROM oauth.grants WHERE revoked_at IS NULL;

-- name: LiveSessions :one
SELECT count(*) FROM iam.sessions WHERE expires_at > clock_timestamp();

-- name: WaitingApprovals :one
SELECT count(*) FROM tools.approvals WHERE status IN ('pending', 'approved') AND expires_at > clock_timestamp();

-- name: LiveStandingPermissions :one
-- Because of which people are not asked about the calls of an agent.
SELECT count(*) FROM tools.standing WHERE ended_at IS NULL AND expires_at > clock_timestamp();

-- name: LiveConnectorSignIns :one
-- Of people at the servers of connectors.
SELECT count(*) FROM tools.sign_ins WHERE state = 'active' AND (ends_at IS NULL OR ends_at > clock_timestamp());

-- name: EndSessions :execrows
DELETE FROM iam.sessions;

-- name: EndSignIns :exec
DELETE FROM iam.sign_ins;

-- name: EndConsentForms :exec
DELETE FROM oauth.transactions;

-- name: WithdrawApprovals :execrows
-- An approval that was used after the restored moment would let the same call run once more.
UPDATE tools.approvals SET status = 'withdrawn', decided_at = clock_timestamp() WHERE status IN ('pending', 'approved');

-- name: EndStandingPermissions :execrows
-- One that was taken back after the restored moment would let an agent go on without asking. Nobody knows which, so all of them end.
UPDATE tools.standing SET ended_at = clock_timestamp()
WHERE id IN (SELECT s.id FROM tools.standing s WHERE s.ended_at IS NULL ORDER BY s.id FOR UPDATE);

-- name: LockConnectorsWithSignIn :exec
-- As whoever ends a sign-in does. After a failover the gateways are running.
SELECT c.id FROM tools.connectors c WHERE EXISTS (SELECT 1 FROM tools.sign_ins s WHERE s.connector_id = c.id) ORDER BY c.id FOR UPDATE;

-- name: EndConnectorSignIns :execrows
-- Most servers take a refresh token once. The one of the restored moment was probably used since, and a server can take the second time for theft and end the
-- whole access, also for another installation that goes on with it. Nothing watches tools.sign_ins, so the gateways hear of it through tools.connectors.
WITH ended AS (
  UPDATE tools.sign_ins SET state = 'ended', ended_reason = 'restored', ended_at = clock_timestamp(), sealed = '', leased_by = NULL, leased_until = NULL
  WHERE state = 'active' RETURNING connector_id
)
UPDATE tools.connectors c SET updated_at = c.updated_at FROM ended e WHERE c.id = e.connector_id;

-- name: EndConnectorAttempts :exec
DELETE FROM tools.sign_in_attempts;

-- name: RevokeAllTokens :execrows
UPDATE iam.api_tokens SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;

-- name: RevokeTokensUntil :execrows
UPDATE iam.api_tokens SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL AND created_at <= @until;

-- name: LockPolicy :exec
-- As admin.Change.Policy does.
SELECT pg_advisory_xact_lock(hashtextextended('gatehouse.policy', 0));

-- name: HoldState :exec
-- As oauthas/grants does: whoever ends grants locks this first.
SELECT ops.hold_state();

-- name: RevokeAllGrants :execrows
UPDATE oauth.grants SET revoked_at = clock_timestamp(), revoke_reason = 'the database was restored'
WHERE id IN (SELECT g.id FROM oauth.grants g WHERE g.revoked_at IS NULL ORDER BY g.id FOR UPDATE);

-- name: RevokeToken :execrows
UPDATE iam.api_tokens SET revoked_at = clock_timestamp() WHERE id = @id AND revoked_at IS NULL;

-- name: DisablePerson :execrows
UPDATE iam.users SET status = 'disabled' WHERE id = @id AND status <> 'disabled';

-- name: DisableAgent :execrows
UPDATE iam.agents SET status = 'disabled', revision = revision + 1 WHERE slug = @slug AND status <> 'disabled';

-- name: BlockClient :execrows
UPDATE oauth.clients SET status = 'blocked', updated_at = now(), revision = revision + 1 WHERE id = @id AND status <> 'blocked';

-- name: WithdrawConsent :execrows
DELETE FROM oauth.consents WHERE user_id = @user_id AND client_id = @client_id AND resource = @resource;

-- name: KeepRefusals :many
-- What a role refuses stays when the rest of it is taken away: only a person gives a right back. So before a binding goes, or a member of a group, this binds
-- a role that has nothing but the refusals to the same place, for as long as before. A role that only refuses is bound as it is.
WITH had AS (
  SELECT b.project_id AS place, b.expires_at, r.id, r.project_id, r.name, r.grants, x.refused, left(r.name, 45) || '-refuses-' || left(md5(r.id::text || x.refused::text), 8) AS new_name,
    CASE WHEN sqlc.narg('member')::uuid IS NULL THEN b.user_id ELSE sqlc.narg('member') END AS user_id,
    CASE WHEN sqlc.narg('member')::uuid IS NULL THEN b.group_id END AS group_id, b.agent_id
  FROM policy.bindings b JOIN policy.roles r ON r.id = b.role_id
  CROSS JOIN LATERAL (SELECT jsonb_agg(g.v ORDER BY g.n) AS refused FROM jsonb_array_elements(r.grants) WITH ORDINALITY g(v, n) WHERE g.v @> '{"effect": "deny"}') x
  WHERE x.refused IS NOT NULL AND (b.id = sqlc.narg('binding_id')::uuid
    OR b.group_id = sqlc.narg('group_id')::uuid AND EXISTS (SELECT 1 FROM iam.memberships m WHERE m.group_id = b.group_id AND m.user_id = sqlc.narg('member')))
), made AS (
  INSERT INTO policy.roles (project_id, name, description, grants)
  SELECT DISTINCT h.project_id, h.new_name, 'What the role ' || h.name || ' refuses. It stayed when the role was taken away again after a restore of the database.', h.refused
  FROM had h WHERE h.grants <> h.refused
  ON CONFLICT (project_id, name) DO UPDATE SET updated_at = roles.updated_at -- made by an earlier run, with the same content
  RETURNING id, project_id, name
), bound AS (
  INSERT INTO policy.bindings (role_id, project_id, user_id, group_id, agent_id, expires_at)
  SELECT coalesce(m.id, h.id), h.place, h.user_id, h.group_id, h.agent_id, h.expires_at
  FROM had h LEFT JOIN made m ON m.name = h.new_name AND m.project_id IS NOT DISTINCT FROM h.project_id
  ON CONFLICT (role_id, project_id, user_id, group_id, agent_id, configured) DO UPDATE SET expires_at =
    CASE WHEN bindings.expires_at IS NULL OR excluded.expires_at IS NULL THEN NULL ELSE greatest(bindings.expires_at, excluded.expires_at) END
)
SELECT h.name AS role, (CASE WHEN h.grants <> h.refused THEN h.new_name ELSE h.name END)::text AS kept_as,
  coalesce('users/' || h.user_id, 'groups/' || h.group_id, (SELECT 'agents/' || a.slug FROM iam.agents a WHERE a.id = h.agent_id))::text AS whom
FROM had h ORDER BY 1, 2;

-- name: RemoveBinding :execrows
-- After KeepRefusals. The binding of a role that only refuses stays.
DELETE FROM policy.bindings b USING policy.roles r WHERE b.id = @id AND r.id = b.role_id
  AND (r.grants = '[]' OR EXISTS (SELECT 1 FROM jsonb_array_elements(r.grants) g WHERE NOT g @> '{"effect": "deny"}'));

-- name: RemoveMember :execrows
-- After KeepRefusals.
DELETE FROM iam.memberships WHERE group_id = @group_id AND user_id = @user_id;

-- name: RevokeVersion :many
-- As in admin/code: it is no longer the current one, and none takes its place.
UPDATE code.versions v SET status = 'revoked', current = false, updated_at = now(), revision = v.revision + 1 FROM code.items i JOIN code.collections c ON c.id = i.collection_id
WHERE v.item_id = i.id AND c.slug = @collection AND i.slug = @item AND v.number = @number AND v.status IN ('published', 'deprecated')
RETURNING v.id, v.content_hash;

-- name: RememberRevoke :exec
INSERT INTO code.history (version_id, step, content_hash, comment) VALUES (@version_id, 'revoke', @content_hash, @comment);

-- name: SkipChains :exec
SELECT audit.skip_chains(@above::bigint);

-- name: NewestChain :one
SELECT coalesce(max(writer_id), 0)::bigint FROM audit.writers;

-- name: Workspaces :many
SELECT id, slug FROM tools.workspaces WHERE mount = '' ORDER BY slug;
