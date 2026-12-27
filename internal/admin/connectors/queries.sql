-- name: Connectors :many
-- One connector with one, else some of them in the order of their slugs. The caller leaves out what somebody may not see.
SELECT c.id, c.slug, c.name, c.description, c.kind, c.project_id, p.slug AS project_slug, p.name AS project_name, c.base_url, c.auth, c.secret_id, c.ca_pem,
  c.allow_networks, c.timeout_ms, c.max_request, c.max_response, (c.status = 'active')::boolean AS active, c.created_at, c.updated_at, c.updated_by,
  u.display_name AS updated_by_name, c.revision,
  (SELECT count(*) FROM tools.operations o WHERE o.connector_id = c.id AND o.enabled) AS operations,
  (SELECT count(*) FROM tools.operations o WHERE o.connector_id = c.id AND NOT o.enabled) AS drafts
FROM tools.connectors c
JOIN policy.projects p ON p.id = c.project_id
LEFT JOIN iam.users u ON u.id = c.updated_by
WHERE (@one::text = '' OR c.slug = @one::text) AND c.slug > @after::text
  AND (sqlc.narg('project')::uuid IS NULL OR c.project_id = sqlc.narg('project')::uuid)
  AND (@search::text = '' OR strpos(lower(c.name), lower(@search::text)) > 0 OR strpos(c.slug, lower(@search::text)) > 0)
ORDER BY c.slug LIMIT @max_rows;

-- name: Lock :one
-- Whoever changes a connector, its operations or its imports has this lock first.
SELECT id FROM tools.connectors WHERE slug = @slug FOR UPDATE;

-- name: Project :one
SELECT id, slug, name FROM policy.projects WHERE id = @id FOR SHARE;

-- name: InsertConnector :exec
INSERT INTO tools.connectors (id, project_id, slug, name, description, kind, base_url, auth, secret_id, ca_pem, allow_networks, timeout_ms, max_request,
  max_response, updated_by)
VALUES (@id, @project_id, @slug, @name, @description, @kind, @base_url, @auth, @secret_id, @ca_pem, @allow_networks, @timeout_ms, @max_request, @max_response,
  @updated_by);

-- name: UpdateConnector :exec
UPDATE tools.connectors SET name = @name, description = @description, base_url = @base_url, auth = @auth, secret_id = @secret_id, ca_pem = @ca_pem,
  allow_networks = @allow_networks, timeout_ms = @timeout_ms, max_request = @max_request, max_response = @max_response, updated_by = @updated_by,
  updated_at = now(), revision = revision + 1
WHERE id = @id;

-- name: SwitchConnector :execrows
UPDATE tools.connectors SET status = CASE WHEN @active::boolean THEN 'active' ELSE 'disabled' END, updated_by = @updated_by, updated_at = now(),
  revision = revision + 1
WHERE id = @id AND (status = 'active') <> @active::boolean;

-- name: DeleteConnector :exec
DELETE FROM tools.connectors WHERE id = @id;

-- name: Secret :one
SELECT sealed FROM tools.secrets WHERE id = @id;

-- name: InsertSecret :exec
INSERT INTO tools.secrets (id, project_id, sealed, updated_by) VALUES (@id, @project_id, @sealed, @updated_by);

-- name: DeleteSecret :exec
DELETE FROM tools.secrets WHERE id = @id;

-- name: Operations :many
-- One operation with one, else a page in the order of the slugs. only is for somebody who may use some of the tools and nothing else. They do not see the path and
-- the remote name, and a search for these would tell them bit by bit.
SELECT o.id, o.slug, o.title, o.description, o.method, o.path, o.remote_name, o.input_schema, o.output_schema, o.params, o.keep_fields, o.mutates, o.destructive,
  o.audit_args, o.enabled, o.imported, o.imported_text, o.imported_effect, o.updated_at, o.updated_by, u.display_name AS updated_by_name, o.revision
FROM tools.operations o LEFT JOIN iam.users u ON u.id = o.updated_by
WHERE o.connector_id = @connector_id AND (@one::text = '' OR o.slug = @one::text) AND o.slug > @after::text
  AND (NOT @restricted::boolean OR o.enabled AND o.slug = ANY(@only::text[]))
  AND (@search::text = '' OR strpos(lower(o.title), lower(@search::text)) > 0 OR strpos(o.slug, lower(@search::text)) > 0
       OR strpos(lower(o.description), lower(@search::text)) > 0
       OR NOT @restricted::boolean AND (strpos(lower(o.path), lower(@search::text)) > 0 OR strpos(lower(o.remote_name), lower(@search::text)) > 0))
ORDER BY o.slug LIMIT @max_rows;

-- name: Forms :many
-- What an import is compared with.
SELECT id, slug, title, method, path, remote_name, input_schema, output_schema, params, enabled, imported, imported_text, imported_effect,
  mutates, destructive FROM tools.operations
WHERE connector_id = @connector_id ORDER BY slug;

-- name: InsertOperation :exec
INSERT INTO tools.operations (id, connector_id, slug, title, description, method, path, remote_name, input_schema, output_schema, params, keep_fields, mutates,
  destructive, audit_args, imported, imported_text, imported_effect, updated_by)
VALUES (@id, @connector_id, @slug, @title, @description, @method, @path, @remote_name, @input_schema, @output_schema, @params, @keep_fields, @mutates, @destructive,
  @audit_args, @imported, @imported_text, @imported_effect, @updated_by);

-- name: UpdateOperation :exec
UPDATE tools.operations SET slug = @slug, title = @title, description = @description, method = @method, path = @path, input_schema = @input_schema,
  output_schema = @output_schema, params = @params, keep_fields = @keep_fields, mutates = @mutates, destructive = @destructive, audit_args = @audit_args,
  updated_by = @updated_by, updated_at = now(), revision = revision + 1
WHERE id = @id;

-- name: RenewOperation :exec
UPDATE tools.operations SET input_schema = @input_schema, output_schema = @output_schema, params = @params, imported_text = @imported_text,
  imported_effect = @imported_effect, enabled = enabled AND NOT @switch_off::boolean, updated_by = @updated_by, updated_at = now(), revision = revision + 1
WHERE id = @id;

-- name: SwitchOperations :many
UPDATE tools.operations SET enabled = @enabled::boolean, updated_by = @updated_by, updated_at = now(), revision = revision + 1
WHERE connector_id = @connector_id AND slug = ANY(@slugs::text[]) AND enabled <> @enabled::boolean
RETURNING slug;

-- name: DeleteOperation :execrows
DELETE FROM tools.operations WHERE connector_id = @connector_id AND slug = @slug;

-- name: InsertImport :exec
INSERT INTO tools.imports (id, connector_id, title, servers, sha256, operations, skipped, created_at, created_by, expires_at)
VALUES (@id, @connector_id, @title, @servers, @sha256, @operations, @skipped, @created_at, @created_by, @expires_at);

-- name: TrimImports :exec
-- The newest ones stay.
DELETE FROM tools.imports WHERE id IN (
  SELECT i.id FROM tools.imports i WHERE i.connector_id = @connector_id ORDER BY i.created_at DESC, i.id DESC OFFSET @keep);

-- name: Imports :many
SELECT i.id, i.title, i.servers, i.sha256, i.created_at, i.created_by, u.display_name AS created_by_name, i.expires_at
FROM tools.imports i LEFT JOIN iam.users u ON u.id = i.created_by
WHERE i.connector_id = @connector_id AND i.expires_at > @now::timestamptz
ORDER BY i.created_at DESC, i.id DESC LIMIT 10;

-- name: Import :one
SELECT i.id, i.title, i.servers, i.sha256, i.operations, i.skipped, i.created_at, i.created_by, u.display_name AS created_by_name, i.expires_at
FROM tools.imports i LEFT JOIN iam.users u ON u.id = i.created_by
WHERE i.connector_id = @connector_id AND i.id = @id AND i.expires_at > @now::timestamptz;

-- name: DeleteImport :execrows
DELETE FROM tools.imports WHERE connector_id = @connector_id AND id = @id;

-- name: DeleteExpired :execrows
DELETE FROM tools.imports WHERE id IN (SELECT i.id FROM tools.imports i WHERE i.expires_at <= @now::timestamptz ORDER BY i.expires_at LIMIT 100);
