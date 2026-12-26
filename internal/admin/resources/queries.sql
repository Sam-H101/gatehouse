-- name: Workspaces :many
-- One workspace with one, else some of them in the order of their slugs. The caller leaves out what somebody may not see.
SELECT w.id, w.slug, w.name, w.description, w.project_id, p.slug AS project_slug, p.name AS project_name, w.mount, w.max_bytes, w.max_files,
  w.max_file_size, w.deny, w.read_only, w.trash_days, w.created_at, w.updated_at, w.updated_by, u.display_name AS updated_by_name, w.revision
FROM tools.workspaces w
JOIN policy.projects p ON p.id = w.project_id
LEFT JOIN iam.users u ON u.id = w.updated_by
WHERE (@one::text = '' OR w.slug = @one::text) AND w.slug > @after::text
  AND (sqlc.narg('project')::uuid IS NULL OR w.project_id = sqlc.narg('project')::uuid)
  AND (@search::text = '' OR strpos(lower(w.name), lower(@search::text)) > 0 OR strpos(w.slug, lower(@search::text)) > 0)
ORDER BY w.slug LIMIT @max_rows;

-- name: Projects :many
-- In which projects some workspaces and repositories are, by name.
SELECT true AS workspace, slug, project_id FROM tools.workspaces WHERE slug = ANY(@workspaces::text[])
UNION ALL SELECT false, slug, project_id FROM tools.repositories WHERE slug = ANY(@repositories::text[]) ORDER BY 1, 2;

-- name: LockWorkspace :one
SELECT id FROM tools.workspaces WHERE slug = @slug FOR UPDATE;

-- name: Project :one
-- Shared: it is not deleted while something is made in it.
SELECT id, slug, name FROM policy.projects WHERE id = @id FOR SHARE;

-- name: InsertWorkspace :exec
INSERT INTO tools.workspaces (id, project_id, slug, name, description, mount, max_bytes, max_files, max_file_size, deny, read_only, trash_days, updated_by)
VALUES (@id, @project_id, @slug, @name, @description, @mount, @max_bytes, @max_files, @max_file_size, @deny, @read_only, @trash_days, @updated_by);

-- name: UpdateWorkspace :exec
UPDATE tools.workspaces SET name = @name, description = @description, max_bytes = @max_bytes, max_files = @max_files, max_file_size = @max_file_size,
  deny = @deny, read_only = @read_only, trash_days = @trash_days, updated_by = @updated_by, updated_at = now(), revision = revision + 1
WHERE id = @id;

-- name: DeleteWorkspace :exec
DELETE FROM tools.workspaces WHERE id = @id;

-- name: Repositories :many
SELECT r.id, r.slug, r.name, r.description, r.project_id, p.slug AS project_slug, p.name AS project_name, r.url, r.auth_kind, r.username, r.secret_id,
  r.host_key, r.ca_pem, r.allow_networks, r.sync_minutes, r.max_bytes, r.created_at, r.updated_at, r.updated_by, u.display_name AS updated_by_name, r.revision,
  s.started_at, s.finished_at, s.succeeded_at, s.next_at, s.error, s.failures, s.default_ref, s.refs, s.size_bytes,
  coalesce(s.leased_until > now(), false)::boolean AS running, coalesce(s.next_at <= now() + interval '20 seconds', false)::boolean AS due
FROM tools.repositories r
JOIN policy.projects p ON p.id = r.project_id
LEFT JOIN tools.repository_sync s ON s.repository_id = r.id
LEFT JOIN iam.users u ON u.id = r.updated_by
WHERE (@one::text = '' OR r.slug = @one::text) AND r.slug > @after::text
  AND (sqlc.narg('project')::uuid IS NULL OR r.project_id = sqlc.narg('project')::uuid)
  AND (@search::text = '' OR strpos(lower(r.name), lower(@search::text)) > 0 OR strpos(r.slug, lower(@search::text)) > 0)
ORDER BY r.slug LIMIT @max_rows;

-- name: LockRepository :one
SELECT id FROM tools.repositories WHERE slug = @slug FOR UPDATE;

-- name: InsertRepository :exec
INSERT INTO tools.repositories (id, project_id, slug, name, description, url, auth_kind, username, secret_id, host_key, ca_pem, allow_networks,
  sync_minutes, max_bytes, updated_by)
VALUES (@id, @project_id, @slug, @name, @description, @url, @auth_kind, @username, @secret_id, @host_key, @ca_pem, @allow_networks, @sync_minutes,
  @max_bytes, @updated_by);

-- name: UpdateRepository :exec
UPDATE tools.repositories SET name = @name, description = @description, url = @url, auth_kind = @auth_kind, username = @username, secret_id = @secret_id,
  host_key = @host_key, ca_pem = @ca_pem, allow_networks = @allow_networks, sync_minutes = @sync_minutes, max_bytes = @max_bytes,
  updated_by = @updated_by, updated_at = now(), revision = revision + 1
WHERE id = @id;

-- name: DeleteRepository :exec
DELETE FROM tools.repositories WHERE id = @id;

-- name: InsertSecret :exec
INSERT INTO tools.secrets (id, project_id, sealed, updated_by) VALUES (@id, @project_id, @sealed, @updated_by);

-- name: DeleteSecret :exec
DELETE FROM tools.secrets WHERE id = @id;

-- name: InsertSync :exec
INSERT INTO tools.repository_sync (repository_id, requested_at) VALUES (@repository_id, now());

-- name: RequestSync :execrows
-- One that is waiting or running stays as it is. again is for a change of the address: whatever runs is about the old one, and Synced sees to it.
UPDATE tools.repository_sync SET next_at = now(), requested_at = now(), failures = CASE WHEN @again::boolean THEN 0 ELSE failures END
WHERE repository_id = @repository_id AND next_at > now() AND (@again::boolean OR leased_until IS NULL OR leased_until <= now());

-- name: Leftover :exec
-- A little later, because a call or a sync that began before can still be at work with it.
INSERT INTO tools.removals (kind, object_id, slug, next_at)
SELECT @kind, @object_id, @slug, greatest(now() + interval '5 minutes', (SELECT leased_until FROM tools.repository_sync WHERE repository_id = @object_id))
ON CONFLICT DO NOTHING;

-- name: ClaimSync :one
-- The database keeps the time for all replicas. Whoever has the lease works; one that has run out belongs to a replica that is gone.
UPDATE tools.repository_sync SET leased_by = @token::text, leased_until = now() + make_interval(secs => @lease::double precision), started_at = now()
WHERE repository_id = (
  SELECT repository_id FROM tools.repository_sync
  WHERE next_at <= now() AND (leased_until IS NULL OR leased_until <= now())
  ORDER BY next_at LIMIT 1 FOR UPDATE SKIP LOCKED)
RETURNING repository_id;

-- name: RenewSync :execrows
UPDATE tools.repository_sync SET leased_until = now() + make_interval(secs => @lease::double precision) WHERE repository_id = @repository_id AND leased_by = @token::text;

-- name: SyncOf :one
SELECT r.project_id, r.slug, r.url, r.auth_kind, r.username, r.secret_id, k.sealed, r.host_key, r.ca_pem, r.allow_networks, r.max_bytes, r.revision
FROM tools.repositories r LEFT JOIN tools.secrets k ON k.id = r.secret_id WHERE r.id = @id;

-- name: Synced :execrows
-- A repository that was changed meanwhile is due again at once.
UPDATE tools.repository_sync s SET leased_by = NULL, leased_until = NULL, finished_at = now(), succeeded_at = now(), error = NULL, failures = 0,
  default_ref = @default_ref::text, refs = @refs::integer, size_bytes = @size_bytes::bigint,
  next_at = CASE WHEN r.revision = @revision::integer THEN now() + r.sync_minutes * interval '1 minute' ELSE now() END
FROM tools.repositories r WHERE r.id = s.repository_id AND s.repository_id = @repository_id AND s.leased_by = @token::text;

-- name: SyncFailed :execrows
-- counts is false when the Git host was not even asked. The wait doubles from one minute to six hours, or to the time between two syncs if that is longer.
-- After a sync that used up its time it is as long as that many failures later, because meanwhile others have waited for its place.
UPDATE tools.repository_sync s SET leased_by = NULL, leased_until = NULL, finished_at = now(), error = @error::text,
  failures = s.failures + CASE WHEN @counts::boolean THEN 1 ELSE 0 END,
  next_at = CASE
    WHEN r.revision <> @revision::integer THEN now()
    WHEN NOT @counts::boolean THEN now() + interval '1 minute'
    ELSE now() + least(greatest(360, r.sync_minutes), power(2, least(s.failures + @later::integer, 20))) * interval '1 minute' END
FROM tools.repositories r WHERE r.id = s.repository_id AND s.repository_id = @repository_id AND s.leased_by = @token::text;

-- name: PutBackSync :exec
-- Nothing was begun, so nothing shows of it.
UPDATE tools.repository_sync SET leased_by = NULL, leased_until = NULL, started_at = NULL, next_at = now() + make_interval(secs => @wait::double precision)
WHERE repository_id = @repository_id AND leased_by = @token::text;

-- name: Removals :many
SELECT kind, object_id, slug FROM tools.removals WHERE next_at <= now() ORDER BY next_at LIMIT @max_rows;

-- name: Removed :exec
DELETE FROM tools.removals WHERE kind = @kind AND object_id = @object_id;

-- name: NotRemoved :exec
UPDATE tools.removals SET failures = failures + 1, error = @error::text, next_at = now() + least(360, power(2, least(failures, 20))) * interval '1 minute'
WHERE kind = @kind AND object_id = @object_id;

-- name: Trashes :many
-- Workspaces whose files we may delete.
SELECT id, slug, mount, max_bytes, max_files, max_file_size, deny, read_only, trash_days FROM tools.workspaces
WHERE slug > @after::text AND NOT read_only ORDER BY slug LIMIT @max_rows;
