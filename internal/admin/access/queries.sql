-- Lists are read in pages: after_… is the place of the last row of the page before, and the sort key comes back for the next one. A search is an
-- ILIKE pattern, '%' for everything. A binding that ends at 'infinity' never ends; the zero time stands for that.

-- ---- What a caller may do, as this transaction sees it ----

-- name: PolicyUsers :many
SELECT id, display_name, (status = 'active')::boolean AS active FROM iam.users WHERE id = ANY(@ids::uuid[]);

-- name: PolicyAgents :many
SELECT id, slug, (status = 'active')::boolean AS active, headless FROM iam.agents WHERE id = ANY(@ids::uuid[]);

-- name: PolicyMembers :many
SELECT m.group_id, m.user_id, g.name FROM iam.memberships m JOIN iam.groups g ON g.id = m.group_id
WHERE m.user_id = ANY(@users::uuid[]) ORDER BY m.group_id;

-- name: PolicyBindings :many
SELECT b.id, b.role_id, b.project_id, b.user_id, b.group_id, b.agent_id,
  (CASE WHEN b.expires_at IS NULL OR b.expires_at = 'infinity' THEN '0001-01-01 00:00:00+00' ELSE greatest(b.expires_at, '1970-01-01 00:00:00+00') END)::timestamptz AS expires_at
FROM policy.bindings b
WHERE b.user_id = ANY(@users::uuid[]) OR b.group_id = ANY(@groups::uuid[]) OR b.agent_id = ANY(@agents::uuid[]);

-- name: PolicyRoles :many
SELECT id, name, grants FROM policy.roles WHERE id = ANY(@ids::uuid[]);

-- name: Administrators :many
-- Active people who hold the built-in administrator role everywhere and without an end, themselves or through a group.
SELECT DISTINCT u.id FROM policy.bindings b
JOIN policy.roles r ON r.id = b.role_id AND r.built_in AND r.name = 'administrator' AND r.project_id IS NULL
LEFT JOIN iam.memberships m ON m.group_id = b.group_id
JOIN iam.users u ON u.id = coalesce(b.user_id, m.user_id) AND u.status = 'active'
WHERE b.project_id IS NULL AND b.agent_id IS NULL AND (b.expires_at IS NULL OR b.expires_at = 'infinity') AND u.id > @after
ORDER BY u.id LIMIT @max_rows;

-- name: IsAdministrator :one
-- Whether a person, or an agent, holds the built-in administrator role everywhere until a moment ('infinity': without an end).
SELECT EXISTS (
  SELECT FROM policy.bindings b JOIN policy.roles r ON r.id = b.role_id AND r.built_in AND r.name = 'administrator' AND r.project_id IS NULL
  WHERE b.project_id IS NULL AND (b.expires_at IS NULL OR b.expires_at >= @until::timestamptz)
    AND (b.user_id = @subject OR b.agent_id = @subject
         OR b.group_id IN (SELECT m.group_id FROM iam.memberships m WHERE m.user_id = @subject)));

-- name: Given :many
-- The roles that some people, groups and agents have now or will have, with their grants.
SELECT b.id, r.name, r.grants, b.project_id,
  (CASE WHEN b.expires_at IS NULL OR b.expires_at = 'infinity' THEN '0001-01-01 00:00:00+00' ELSE greatest(b.expires_at, '1970-01-01 00:00:00+00') END)::timestamptz AS expires_at,
  b.configured, coalesce(g.name, '')::text AS group_name
FROM policy.bindings b JOIN policy.roles r ON r.id = b.role_id LEFT JOIN iam.groups g ON g.id = b.group_id
WHERE (b.user_id = @subject OR b.group_id = @subject OR b.agent_id = @subject
       OR b.group_id IN (SELECT m.group_id FROM iam.memberships m WHERE m.user_id = @subject))
  AND (b.expires_at IS NULL OR b.expires_at > @now::timestamptz)
ORDER BY r.name, b.id;

-- ---- People ----

-- name: Users :many
-- The sessions are asked as well because a replica of the version before notes no sign-in. The zero time: nobody knows.
SELECT u.id, u.display_name, lower(u.display_name)::text AS sort_name, coalesce(u.email, '')::text AS email, (u.status = 'active')::boolean AS active, u.created_at,
  coalesce(greatest((SELECT l.at FROM iam.last_sign_ins l WHERE l.user_id = u.id), (SELECT max(s.created_at) FROM iam.sessions s WHERE s.user_id = u.id)),
    '0001-01-01 00:00:00+00')::timestamptz AS last_sign_in
FROM iam.users u
WHERE (sqlc.narg('id')::uuid IS NULL OR u.id = sqlc.narg('id')::uuid)
  AND (@pattern::text = '%' OR u.display_name ILIKE @pattern::text OR u.email ILIKE @pattern::text)
  AND (lower(u.display_name), u.id) > (@after_name::text, @after_id::uuid)
ORDER BY lower(u.display_name), u.id LIMIT @max_rows;

-- name: Identities :many
SELECT issuer, subject FROM iam.identities WHERE user_id = @user_id ORDER BY issuer, subject LIMIT 500;

-- name: GroupsOf :many
SELECT g.id, g.name FROM iam.memberships m JOIN iam.groups g ON g.id = m.group_id WHERE m.user_id = @user_id ORDER BY lower(g.name), g.id LIMIT @max_rows;

-- name: LockUser :one
SELECT display_name, (status = 'active')::boolean AS active FROM iam.users WHERE id = @id FOR UPDATE;

-- name: SetUserStatus :exec
UPDATE iam.users SET status = CASE WHEN @active::boolean THEN 'active' ELSE 'disabled' END WHERE id = @id;

-- ---- Groups ----

-- name: Groups :many
SELECT g.id, g.name, lower(g.name)::text AS sort_name, g.description, coalesce(g.issuer, '')::text AS issuer, coalesce(g.claim_value, '')::text AS claim_value,
  (SELECT count(*) FROM iam.memberships m WHERE m.group_id = g.id) AS members, g.revision
FROM iam.groups g
WHERE (sqlc.narg('id')::uuid IS NULL OR g.id = sqlc.narg('id')::uuid)
  AND (@pattern::text = '%' OR g.name ILIKE @pattern::text)
  AND (lower(g.name), g.id) > (@after_name::text, @after_id::uuid)
ORDER BY lower(g.name), g.id LIMIT @max_rows;

-- name: MembersOf :many
SELECT u.id, u.display_name FROM iam.memberships m JOIN iam.users u ON u.id = m.user_id
WHERE m.group_id = @group_id ORDER BY lower(u.display_name), u.id LIMIT @max_rows;

-- name: MembersLost :many
-- Who loses the roles of a group with it, for the audit log. total counts them all.
SELECT user_id, count(*) OVER () AS total FROM iam.memberships WHERE group_id = @group_id ORDER BY user_id LIMIT @max_rows;

-- name: LockGroup :one
SELECT name, description, coalesce(issuer, '')::text AS issuer, revision FROM iam.groups WHERE id = @id FOR UPDATE;

-- name: InsertGroup :exec
INSERT INTO iam.groups (id, name, description) VALUES (@id, @name, @description);

-- name: UpdateGroup :exec
UPDATE iam.groups SET name = @name, description = @description, revision = revision + 1 WHERE id = @id;

-- name: DeleteGroup :exec
DELETE FROM iam.groups WHERE id = @id;

-- name: AddMember :execrows
INSERT INTO iam.memberships (group_id, user_id) VALUES (@group_id, @user_id) ON CONFLICT DO NOTHING;

-- name: RemoveMember :execrows
DELETE FROM iam.memberships WHERE group_id = @group_id AND user_id = @user_id;

-- ---- Agents ----

-- name: Agents :many
SELECT id, slug, name, description, (status = 'active')::boolean AS active, headless, (tool_mode = 'discovery')::boolean AS discovery, created_at, revision
FROM iam.agents
WHERE (sqlc.narg('slug')::text IS NULL OR slug = sqlc.narg('slug')::text)
  AND (@pattern::text = '%' OR slug ILIKE @pattern::text OR name ILIKE @pattern::text)
  AND slug > @after::text
ORDER BY slug LIMIT @max_rows;

-- name: LockAgent :one
SELECT id, name, description, (status = 'active')::boolean AS active, headless, (tool_mode = 'discovery')::boolean AS discovery, revision
FROM iam.agents WHERE slug = @slug FOR UPDATE;

-- name: LockAgentByID :one
SELECT id, slug, name, (status = 'active')::boolean AS active, headless FROM iam.agents WHERE id = @id FOR SHARE;

-- name: InsertAgent :exec
INSERT INTO iam.agents (id, slug, name, description, status, headless, tool_mode, created_by, created_at)
VALUES (@id, @slug, @name, @description, CASE WHEN @active::boolean THEN 'active' ELSE 'disabled' END, @headless,
  CASE WHEN @discovery::boolean THEN 'discovery' ELSE 'direct' END, sqlc.narg('created_by'), @created_at);

-- name: UpdateAgent :exec
UPDATE iam.agents SET name = @name, description = @description, status = CASE WHEN @active::boolean THEN 'active' ELSE 'disabled' END,
  headless = @headless, tool_mode = CASE WHEN @discovery::boolean THEN 'discovery' ELSE 'direct' END, revision = revision + 1
WHERE id = @id;

-- name: DeleteAgent :exec
DELETE FROM iam.agents WHERE id = @id;

-- name: ClientsOf :many
SELECT id, client_id, name, issuer FROM oauth.clients WHERE agent_id = @agent_id ORDER BY lower(name), id LIMIT @max_rows;

-- name: OwnClientsOf :many
-- Those of the built-in authorization server, whose grants do not go away with the client. Whoever changes a client locks it first and ends its
-- grants then, and so does this: in another order, the two would wait for each other.
SELECT client_id FROM oauth.clients WHERE agent_id = @agent_id AND issuer = '' ORDER BY client_id FOR UPDATE;

-- name: ForgetConsents :execrows
-- What people allowed the clients of an agent.
DELETE FROM oauth.consents WHERE client_id = ANY(@client_ids::text[]) OR agent_id = @agent_id::uuid;

-- name: ForgetDocuments :exec
DELETE FROM oauth.documents WHERE client_id = ANY(@client_ids::text[]);

-- name: TokensLost :many
-- The tokens that end with an agent, for the audit log. total counts them all.
SELECT id, name, user_id, count(*) OVER () AS total FROM iam.api_tokens
WHERE agent_id = @agent_id AND revoked_at IS NULL AND expires_at > @now::timestamptz ORDER BY id LIMIT @max_rows;

-- ---- Projects ----

-- name: Projects :many
SELECT id, slug, name, description, revision FROM policy.projects
WHERE (sqlc.narg('slug')::text IS NULL OR slug = sqlc.narg('slug')::text)
  AND (@everywhere::boolean OR id = ANY(@visible::uuid[]))
  AND (@pattern::text = '%' OR slug ILIKE @pattern::text OR name ILIKE @pattern::text)
  AND slug > @after::text
ORDER BY slug LIMIT @max_rows;

-- name: ProjectByID :one
SELECT id, slug, name FROM policy.projects WHERE id = @id FOR KEY SHARE;

-- name: LockProject :one
SELECT id, name, description, revision FROM policy.projects WHERE slug = @slug FOR UPDATE;

-- name: InsertProject :exec
INSERT INTO policy.projects (id, slug, name, description) VALUES (@id, @slug, @name, @description);

-- name: UpdateProject :exec
UPDATE policy.projects SET name = @name, description = @description, revision = revision + 1 WHERE id = @id;

-- name: DeleteProject :exec
DELETE FROM policy.projects WHERE id = @id;

-- name: RolesLost :many
-- The roles that go away with a project, for the audit log. total counts them all.
SELECT id, name, description, grants, count(*) OVER () AS total FROM policy.roles WHERE project_id = @project_id ORDER BY name, id LIMIT @max_rows;

-- ---- Roles ----

-- name: Roles :many
-- The number of bindings leaves out what the reader does not find in the list of them.
SELECT r.id, r.name, r.description, r.built_in, r.grants, r.revision, r.updated_at, r.project_id, coalesce(p.slug, '')::text AS project_slug,
  coalesce(p.name, '')::text AS project_name, (SELECT count(*) FROM policy.bindings b
    WHERE b.role_id = r.id AND (@counts_everywhere::boolean OR b.project_id = ANY(@counts::uuid[]))) AS bindings
FROM policy.roles r LEFT JOIN policy.projects p ON p.id = r.project_id
WHERE (sqlc.narg('id')::uuid IS NULL OR r.id = sqlc.narg('id')::uuid)
  AND (@everywhere::boolean OR r.project_id IS NULL OR r.project_id = ANY(@visible::uuid[]))
  AND (@pattern::text = '%' OR r.name ILIKE @pattern::text OR r.description ILIKE @pattern::text)
  AND (r.name, r.id) > (@after_name::text, @after_id::uuid)
ORDER BY r.name, r.id LIMIT @max_rows;

-- name: LockRole :one
SELECT id, name, project_id, description, built_in, grants, revision FROM policy.roles WHERE id = @id FOR UPDATE;

-- name: InsertRole :exec
INSERT INTO policy.roles (id, project_id, name, description, grants, updated_at) VALUES (@id, sqlc.narg('project_id'), @name, @description, @grants, @updated_at);

-- name: UpdateRole :exec
UPDATE policy.roles SET name = @name, description = @description, grants = @grants, revision = revision + 1, updated_at = @updated_at WHERE id = @id;

-- name: DeleteRole :exec
DELETE FROM policy.roles WHERE id = @id;

-- name: PlacesOf :many
-- Where a role is given, and how long at most.
SELECT b.project_id, bool_or(b.expires_at IS NULL OR b.expires_at = 'infinity')::boolean AS forever,
  coalesce(max(b.expires_at) FILTER (WHERE isfinite(b.expires_at)), '1970-01-01 00:00:00+00')::timestamptz AS until
FROM policy.bindings b WHERE b.role_id = @role_id AND (b.expires_at IS NULL OR b.expires_at > @now::timestamptz)
GROUP BY b.project_id;

-- ---- Bindings ----

-- name: Bindings :many
SELECT b.id, b.role_id, r.name AS role_name, b.project_id, coalesce(p.slug, '')::text AS project_slug, coalesce(p.name, '')::text AS project_name,
  b.user_id, b.group_id, b.agent_id, coalesce(u.display_name, g.name, a.name, '')::text AS subject_name, coalesce(a.slug, '')::text AS subject_slug,
  b.created_by, coalesce(c.display_name, '')::text AS created_by_name, b.created_at,
  (CASE WHEN b.expires_at IS NULL OR b.expires_at = 'infinity' THEN '0001-01-01 00:00:00+00' ELSE greatest(b.expires_at, '1970-01-01 00:00:00+00') END)::timestamptz AS expires_at,
  b.configured
FROM policy.bindings b
JOIN policy.roles r ON r.id = b.role_id
LEFT JOIN policy.projects p ON p.id = b.project_id
LEFT JOIN iam.users u ON u.id = b.user_id
LEFT JOIN iam.groups g ON g.id = b.group_id
LEFT JOIN iam.agents a ON a.id = b.agent_id
LEFT JOIN iam.users c ON c.id = b.created_by
WHERE (sqlc.narg('id')::uuid IS NULL OR b.id = sqlc.narg('id')::uuid)
  AND (sqlc.narg('role_id')::uuid IS NULL OR b.role_id = sqlc.narg('role_id')::uuid)
  AND (sqlc.narg('project_id')::uuid IS NULL OR b.project_id = sqlc.narg('project_id')::uuid)
  AND (cardinality(@subjects::uuid[]) = 0 OR b.user_id = ANY(@subjects::uuid[]) OR b.group_id = ANY(@subjects::uuid[]) OR b.agent_id = ANY(@subjects::uuid[]))
  AND (@everywhere::boolean OR b.project_id = ANY(@visible::uuid[]))
  AND (@pattern::text = '%' OR r.name ILIKE @pattern::text OR u.display_name ILIKE @pattern::text OR g.name ILIKE @pattern::text
       OR a.name ILIKE @pattern::text OR a.slug ILIKE @pattern::text)
  AND b.id < @before_id::uuid
ORDER BY b.id DESC LIMIT @max_rows;

-- name: LockBinding :one
SELECT b.id, b.role_id, b.project_id, b.user_id, b.group_id, b.agent_id, b.configured,
  (CASE WHEN b.expires_at IS NULL OR b.expires_at = 'infinity' THEN '0001-01-01 00:00:00+00' ELSE greatest(b.expires_at, '1970-01-01 00:00:00+00') END)::timestamptz AS expires_at
FROM policy.bindings b WHERE b.id = @id FOR UPDATE;

-- name: SameBinding :one
-- The binding by hand of a role to somebody in one place. There is at most one.
SELECT b.id,
  (CASE WHEN b.expires_at IS NULL OR b.expires_at = 'infinity' THEN '0001-01-01 00:00:00+00' ELSE greatest(b.expires_at, '1970-01-01 00:00:00+00') END)::timestamptz AS expires_at
FROM policy.bindings b
WHERE b.role_id = @role_id AND b.project_id IS NOT DISTINCT FROM sqlc.narg('project_id')::uuid AND NOT b.configured
  AND b.user_id IS NOT DISTINCT FROM sqlc.narg('user_id')::uuid AND b.group_id IS NOT DISTINCT FROM sqlc.narg('group_id')::uuid
  AND b.agent_id IS NOT DISTINCT FROM sqlc.narg('agent_id')::uuid
FOR UPDATE;

-- name: InsertBinding :exec
INSERT INTO policy.bindings (id, role_id, project_id, user_id, group_id, agent_id, created_by, created_at, expires_at)
VALUES (@id, @role_id, sqlc.narg('project_id'), sqlc.narg('user_id'), sqlc.narg('group_id'), sqlc.narg('agent_id'), sqlc.narg('created_by'), @created_at,
  sqlc.narg('expires_at'));

-- name: MoveBinding :exec
UPDATE policy.bindings SET expires_at = sqlc.narg('expires_at') WHERE id = @id;

-- name: DeleteBinding :exec
DELETE FROM policy.bindings WHERE id = @id;

-- name: BindingsLost :many
-- The bindings that go away with a role, a group, an agent or a project, for the audit log. total counts them all.
SELECT b.id, r.name AS role_name, b.user_id, b.group_id, b.agent_id, b.project_id, count(*) OVER () AS total,
  (CASE WHEN b.expires_at IS NULL OR b.expires_at = 'infinity' THEN '0001-01-01 00:00:00+00' ELSE greatest(b.expires_at, '1970-01-01 00:00:00+00') END)::timestamptz AS expires_at
FROM policy.bindings b JOIN policy.roles r ON r.id = b.role_id
WHERE b.role_id = sqlc.narg('role_id')::uuid OR b.group_id = sqlc.narg('group_id')::uuid OR b.agent_id = sqlc.narg('agent_id')::uuid
  OR b.project_id = sqlc.narg('project_id')::uuid OR r.project_id = sqlc.narg('project_id')::uuid
ORDER BY b.id LIMIT @max_rows;

-- ---- Sign-in ----

-- name: LeaveOut :exec
INSERT INTO iam.left_out (group_id, user_id) VALUES (@group_id, @user_id) ON CONFLICT DO NOTHING;

-- ---- API tokens ----

-- name: Tokens :many
SELECT t.id, t.name, t.hint, t.agent_id, a.slug AS agent_slug, a.name AS agent_name, t.user_id, coalesce(u.display_name, '')::text AS user_name, t.scopes, t.networks,
  t.created_at, t.created_by, coalesce(c.display_name, '')::text AS created_by_name, t.revoked_at, n.used_at, n.source_ip AS used_from,
  (CASE WHEN isfinite(t.expires_at) THEN t.expires_at ELSE '1970-01-01 00:00:00+00' END)::timestamptz AS expires_at
FROM iam.api_tokens t
JOIN iam.agents a ON a.id = t.agent_id
LEFT JOIN iam.users u ON u.id = t.user_id
LEFT JOIN iam.users c ON c.id = t.created_by
LEFT JOIN iam.api_token_use n ON n.token_id = t.id
WHERE (sqlc.narg('id')::uuid IS NULL OR t.id = sqlc.narg('id')::uuid)
  AND (sqlc.narg('agent_id')::uuid IS NULL OR t.agent_id = sqlc.narg('agent_id')::uuid)
  AND (sqlc.narg('user_id')::uuid IS NULL OR t.user_id = sqlc.narg('user_id')::uuid)
  AND (@dead::boolean OR t.revoked_at IS NULL AND t.expires_at > @now::timestamptz AND isfinite(t.expires_at))
  AND (@pattern::text = '%' OR t.name ILIKE @pattern::text OR t.hint ILIKE @pattern::text)
  AND t.id < @before_id::uuid
ORDER BY t.id DESC LIMIT @max_rows;

-- name: CountTokens :one
-- Tokens that work, of a person, or of an agent on its own.
SELECT count(*) FROM iam.api_tokens
WHERE (user_id = sqlc.narg('user_id')::uuid OR sqlc.narg('user_id')::uuid IS NULL AND user_id IS NULL AND agent_id = sqlc.narg('agent_id')::uuid)
  AND revoked_at IS NULL AND expires_at > @now::timestamptz;

-- name: CountTokensOfAgent :one
SELECT count(*) FROM iam.api_tokens WHERE agent_id = @agent_id AND revoked_at IS NULL AND expires_at > @now::timestamptz;

-- name: LimitsOfToken :one
-- No row: the token has ended.
SELECT scopes, networks, created_by, expires_at FROM iam.api_tokens
WHERE id = @id AND revoked_at IS NULL AND expires_at > @now::timestamptz AND isfinite(expires_at);

-- name: InsertToken :exec
INSERT INTO iam.api_tokens (id, name, secret_hash, hint, agent_id, user_id, scopes, networks, created_by, created_at, expires_at)
VALUES (@id, @name, @secret_hash, @hint, @agent_id, sqlc.narg('user_id'), @scopes, @networks, sqlc.narg('created_by'), @created_at, @expires_at);

-- name: LockToken :one
SELECT t.name, t.hint, t.agent_id, a.slug AS agent_slug, a.name AS agent_name, t.user_id, coalesce(u.display_name, '')::text AS user_name, t.revoked_at
FROM iam.api_tokens t JOIN iam.agents a ON a.id = t.agent_id LEFT JOIN iam.users u ON u.id = t.user_id
WHERE t.id = @id FOR UPDATE OF t;

-- name: RevokeToken :exec
UPDATE iam.api_tokens SET revoked_at = @now WHERE id = @id;

-- name: OpenTokens :one
-- Tokens of an agent that work from anywhere for longer than a while.
SELECT count(*) FROM iam.api_tokens
WHERE agent_id = @agent_id AND revoked_at IS NULL AND cardinality(networks) = 0 AND expires_at > @long::timestamptz;

-- ---- Repair ----

-- name: RestoreRole :one
-- Puts a role that comes with the program back, whatever became of it. No row: it is as it should be.
INSERT INTO policy.roles (name, description, built_in, grants) VALUES (@name, @description, true, @grants)
ON CONFLICT (project_id, name) DO UPDATE SET description = excluded.description, built_in = true, grants = excluded.grants,
  revision = roles.revision + 1, updated_at = now()
WHERE (roles.description, roles.built_in, roles.grants) IS DISTINCT FROM (excluded.description, true, excluded.grants)
RETURNING id;

-- name: PeopleNamed :many
-- By id or e-mail address. Two are enough to know that the address does not name one person.
SELECT id, display_name, (status = 'active')::boolean AS active FROM iam.users
WHERE id = sqlc.narg('id')::uuid OR lower(email) = lower(sqlc.narg('email')::text) ORDER BY id LIMIT 2;

-- name: RestoreAdministrator :one
-- No row: the person has the role already.
INSERT INTO policy.bindings (role_id, user_id)
SELECT r.id, @user_id FROM policy.roles r WHERE r.built_in AND r.name = 'administrator' AND r.project_id IS NULL
ON CONFLICT (role_id, project_id, user_id, group_id, agent_id, configured) DO UPDATE SET expires_at = NULL WHERE bindings.expires_at IS NOT NULL
RETURNING id;

-- ---- Sessions ----

-- name: EndSession :execrows
DELETE FROM iam.sessions WHERE user_id = @user_id AND id = @id;

-- name: TokenScopes :one
SELECT scopes FROM iam.api_tokens WHERE id = @id;
