-- name: StartSignIn :exec
INSERT INTO iam.sign_ins (id_hash, issuer, state, nonce, verifier, return_path, expires_at, again_for)
VALUES (@id_hash, @issuer, @state, @nonce, @verifier, @return_path, @expires_at, sqlc.narg(again_for));

-- name: TakeSignIn :one
-- Deleting the row is what makes a callback work only once, on all replicas.
DELETE FROM iam.sign_ins WHERE id_hash = @id_hash
RETURNING issuer, state, nonce, verifier, return_path, expires_at, again_for;

-- name: LockPerson :exec
-- Two first sign-ins of one person at the same moment must not create two users.
SELECT pg_advisory_xact_lock(hashtextextended(json_build_array('authn.person', @issuer::text, @subject::text)::text, 0));

-- name: JoinsRole :one
-- Whether a sign-in puts somebody into a group that has a role. They may be unknown yet, and so may be the groups.
SELECT EXISTS (SELECT FROM iam.groups g
  WHERE g.issuer = @issuer::text AND g.claim_value = ANY(@claims::text[])
    AND EXISTS (SELECT FROM policy.bindings b WHERE b.group_id = g.id)
    AND NOT EXISTS (SELECT FROM iam.memberships m JOIN iam.identities i ON i.user_id = m.user_id
      WHERE m.group_id = g.id AND i.issuer = @issuer::text AND i.subject = @subject::text));

-- name: LockPolicy :exec
-- The lock of admin.Change.Policy.
SELECT pg_advisory_xact_lock(hashtextextended('gatehouse.policy', 0));

-- name: FindPerson :one
SELECT u.id, u.display_name, u.email, u.status
FROM iam.identities i JOIN iam.users u ON u.id = i.user_id
WHERE i.issuer = @issuer AND i.subject = @subject;

-- name: FindIdentity :one
SELECT user_id FROM iam.identities WHERE issuer = @issuer AND subject = @subject;

-- name: CreateUser :one
INSERT INTO iam.users (display_name, email) VALUES (@display_name, sqlc.narg(email)) RETURNING id;

-- name: CreateIdentity :exec
INSERT INTO iam.identities (issuer, subject, user_id) VALUES (@issuer, @subject, @user_id);

-- name: UpdateUser :exec
UPDATE iam.users SET display_name = @display_name, email = sqlc.narg(email) WHERE id = @id;

-- name: BuiltInRole :one
SELECT id FROM policy.roles WHERE name = @name AND built_in AND project_id IS NULL;

-- name: BindRole :execrows
-- Everywhere and without an end. A binding that somebody gave an end is made permanent again; one that is already right is
-- not touched, so there is no new policy version. One that the configuration makes stands beside one that was made by hand.
INSERT INTO policy.bindings (role_id, user_id, group_id, configured)
VALUES (@role_id, sqlc.narg(user_id), sqlc.narg(group_id), @configured)
ON CONFLICT (role_id, project_id, user_id, group_id, agent_id, configured) DO UPDATE SET expires_at = NULL
WHERE bindings.expires_at IS NOT NULL;

-- name: UnbindUnlisted :many
-- Bindings that an earlier configuration made and that this one does not name: subjects and groups are the whole list, each with its issuer.
DELETE FROM policy.bindings b
WHERE b.configured
  AND NOT EXISTS (
    SELECT 1 FROM iam.identities i
    JOIN (SELECT unnest(@subject_issuers::text[]) AS issuer, unnest(@subjects::text[]) AS subject) l
      ON l.issuer = i.issuer AND l.subject = i.subject
    WHERE i.user_id = b.user_id)
  AND NOT EXISTS (
    SELECT 1 FROM iam.groups g
    JOIN (SELECT unnest(@group_issuers::text[]) AS issuer, unnest(@claim_values::text[]) AS claim_value) l
      ON l.issuer = g.issuer AND l.claim_value = g.claim_value
    WHERE g.id = b.group_id)
RETURNING (SELECT r.name FROM policy.roles r WHERE r.id = b.role_id)::text AS role, b.user_id, b.group_id;

-- name: GroupsByClaim :many
SELECT id, claim_value::text AS claim_value FROM iam.groups
WHERE issuer = @issuer::text AND claim_value = ANY(@claims::text[]);

-- name: CreateGroup :one
-- No row: the name is taken, or another sign-in made the group a moment ago.
INSERT INTO iam.groups (name, issuer, claim_value) VALUES (@name, @issuer::text, @claim_value::text)
ON CONFLICT DO NOTHING RETURNING id;

-- name: LeaveGroups :many
-- Only groups of this provider: the others are edited by hand.
DELETE FROM iam.memberships m USING iam.groups g
WHERE g.id = m.group_id AND g.issuer = @issuer::text AND m.user_id = @user_id AND NOT (g.id = ANY(@keep::uuid[]))
RETURNING m.group_id;

-- name: GroupsToJoin :many
-- Those of some groups in which the person is not yet.
SELECT g.id, EXISTS (SELECT FROM policy.bindings b WHERE b.group_id = g.id) AS has_role FROM iam.groups g
WHERE g.id = ANY(@groups::uuid[]) AND NOT EXISTS (SELECT FROM iam.memberships m WHERE m.group_id = g.id AND m.user_id = @user_id::uuid)
ORDER BY g.id;

-- name: ForgetLeftOut :exec
-- What the sign-in before left out. This one finds out anew.
DELETE FROM iam.left_out l USING iam.groups g WHERE g.id = l.group_id AND g.issuer = @issuer::text AND l.user_id = @user_id;

-- name: JoinGroups :many
-- It returns the new ones: another sign-in of the same person can be a moment ahead.
INSERT INTO iam.memberships (group_id, user_id) SELECT unnest(@groups::uuid[]), @user_id::uuid ON CONFLICT DO NOTHING RETURNING group_id;

-- name: CreateSession :exec
-- signed_in_at is when the person proved who they are to the provider. That can be before now, because of single sign-on.
INSERT INTO iam.sessions (id_hash, id, user_id, issuer, subject, provider_sid, sealed_id_token, signed_in_at, created_at, seen_at, expires_at,
                          source_ip, user_agent)
VALUES (@id_hash, @id, @user_id, @issuer, @subject, sqlc.narg(provider_sid), sqlc.narg(sealed_id_token), @signed_in_at, @now::timestamptz,
        @now::timestamptz, @expires_at, sqlc.narg(source_ip), sqlc.narg(user_agent));

-- name: NoteSignIn :exec
-- Sessions are deleted, and this stays.
INSERT INTO iam.last_sign_ins (user_id, at) VALUES (@user_id, @at)
ON CONFLICT (user_id) DO UPDATE SET at = excluded.at WHERE last_sign_ins.at < excluded.at;

-- name: FindSession :one
SELECT s.id, s.user_id, u.display_name, s.issuer, s.signed_in_at, s.seen_at, s.expires_at
FROM iam.sessions s JOIN iam.users u ON u.id = s.user_id
WHERE s.id_hash = @id_hash AND s.expires_at > @now AND s.seen_at > @idle_since AND u.status = 'active';

-- name: TouchSession :exec
UPDATE iam.sessions SET seen_at = @now WHERE id_hash = @id_hash AND seen_at < @now;

-- name: TakeSession :one
DELETE FROM iam.sessions WHERE id_hash = @id_hash RETURNING id, user_id, issuer, sealed_id_token;

-- name: ListSessions :many
SELECT id, issuer, created_at, seen_at, expires_at, source_ip, user_agent FROM iam.sessions
WHERE user_id = @user_id AND expires_at > @now AND seen_at > @idle_since
ORDER BY seen_at DESC, id LIMIT 200;

-- name: EndSession :execrows
DELETE FROM iam.sessions WHERE user_id = @user_id AND id = @id;

-- name: EndSessions :execrows
DELETE FROM iam.sessions WHERE user_id = @user_id AND id <> @except;

-- name: EndProviderSessions :many
-- A sid names one session. Sessions of the same person for which the provider never told us a sid end as well, because one of
-- them may be the one that is meant.
DELETE FROM iam.sessions
WHERE issuer = @issuer AND (provider_sid = sqlc.narg(sid)::text
  OR (subject = sqlc.narg(subject)::text AND (sqlc.narg(sid)::text IS NULL OR provider_sid IS NULL)))
RETURNING id, user_id;

-- name: UseLogoutToken :execrows
INSERT INTO iam.logout_tokens (issuer, jti, expires_at) VALUES (@issuer, @jti, @expires_at) ON CONFLICT DO NOTHING;

-- name: TryCleanUp :one
SELECT pg_try_advisory_xact_lock(hashtextextended('authn.clean_up', 0));

-- name: CleanSessions :execrows
DELETE FROM iam.sessions WHERE expires_at <= @now OR seen_at <= @idle_since;

-- name: CleanSignIns :execrows
DELETE FROM iam.sign_ins WHERE expires_at <= @now;

-- name: CleanLogoutTokens :execrows
DELETE FROM iam.logout_tokens WHERE expires_at <= @now;

-- name: SaveTokenUse :exec
-- Joined with the tokens, because one that was deleted in the meantime must not lose the others. An empty address is unknown.
INSERT INTO iam.api_token_use (token_id, used_at, source_ip)
SELECT t.id, n.used_at, nullif(n.source_ip, '')::inet
FROM (SELECT unnest(@ids::uuid[]) AS id, unnest(@used_at::timestamptz[]) AS used_at, unnest(@source_ips::text[]) AS source_ip) n
JOIN iam.api_tokens t ON t.id = n.id
ORDER BY t.id
ON CONFLICT (token_id) DO UPDATE SET used_at = excluded.used_at, source_ip = excluded.source_ip
WHERE api_token_use.used_at < excluded.used_at;

-- name: FormerToken :one
-- An API token that works no longer, to say which one somebody still uses. One that this replica has not heard of yet is none of them.
SELECT id, agent_id, user_id, (revoked_at IS NOT NULL)::boolean AS revoked FROM iam.api_tokens
WHERE secret_hash = @hash::bytea AND (revoked_at IS NOT NULL OR expires_at <= now());
