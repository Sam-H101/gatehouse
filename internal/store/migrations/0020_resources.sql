-- What the administration of workspaces, repositories and connectors needs. Lists are ordered by slug, for which the UNIQUE constraints have indexes.

-- Two people can edit the same thing: see 0012_revisions.sql.
ALTER TABLE tools.workspaces
  ADD COLUMN revision   integer     NOT NULL DEFAULT 1,
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN updated_by uuid        REFERENCES iam.users ON DELETE SET NULL;
ALTER TABLE tools.repositories
  ADD COLUMN username   text        NOT NULL DEFAULT '',  -- for auth_kind basic; the password is in secret_id
  ADD COLUMN revision   integer     NOT NULL DEFAULT 1,
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN updated_by uuid        REFERENCES iam.users ON DELETE SET NULL;
ALTER TABLE tools.connectors
  ADD COLUMN revision   integer     NOT NULL DEFAULT 1,
  ADD COLUMN updated_by uuid        REFERENCES iam.users ON DELETE SET NULL;
ALTER TABLE tools.operations
  ADD COLUMN imported   boolean     NOT NULL DEFAULT false, -- its method, path and schemas come from a document and are not edited by hand
  ADD COLUMN revision   integer     NOT NULL DEFAULT 1,
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN updated_by uuid        REFERENCES iam.users ON DELETE SET NULL,
  -- An operation is a tool only after somebody has read what a model will read, and has said so.
  ALTER COLUMN enabled SET DEFAULT false;

-- For the things of one project, and for the question whether a project is empty.
CREATE INDEX workspaces_project   ON tools.workspaces (project_id, slug);
CREATE INDEX repositories_project ON tools.repositories (project_id, slug);
CREATE INDEX connectors_project   ON tools.connectors (project_id, slug);
CREATE INDEX workspaces_search    ON tools.workspaces USING gin (name ext.gin_trgm_ops, slug ext.gin_trgm_ops);
CREATE INDEX repositories_search  ON tools.repositories USING gin (name ext.gin_trgm_ops, slug ext.gin_trgm_ops);
CREATE INDEX connectors_search    ON tools.connectors USING gin (name ext.gin_trgm_ops, slug ext.gin_trgm_ops);

-- Every repository has a row from the moment when it is made. A gateway takes one that is due by setting the lease, and another gateway may take it
-- when the lease has run out. So nobody holds a transaction open while the datanode works, which can take many minutes.
ALTER TABLE tools.repository_sync
  ADD COLUMN next_at      timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN leased_by    text,       -- the replica
  ADD COLUMN leased_until timestamptz,
  ADD COLUMN failures     integer     NOT NULL DEFAULT 0, -- in a row; each makes the next wait longer
  ADD COLUMN refs         integer;
INSERT INTO tools.repository_sync (repository_id) SELECT id FROM tools.repositories ON CONFLICT DO NOTHING;
CREATE INDEX repository_sync_due ON tools.repository_sync (next_at);

-- A document that was read and from which nobody has chosen yet.
CREATE TABLE tools.imports (
  id           uuid        PRIMARY KEY DEFAULT uuidv7(),
  connector_id uuid        NOT NULL REFERENCES tools.connectors ON DELETE CASCADE,
  title        text        NOT NULL DEFAULT '',
  servers      text[]      NOT NULL DEFAULT '{}',
  sha256       bytea       NOT NULL CHECK (length(sha256) = 32),
  operations   json        NOT NULL,                -- as the executor returned them, with their schemas
  skipped      json        NOT NULL DEFAULT '[]',
  created_at   timestamptz NOT NULL DEFAULT now(),
  created_by   uuid        REFERENCES iam.users ON DELETE SET NULL,
  expires_at   timestamptz NOT NULL
);
CREATE INDEX imports_connector ON tools.imports (connector_id, created_at);
CREATE INDEX imports_expiry    ON tools.imports (expires_at);

-- Files and mirrors of what was deleted here and is still on the datanode. The row is written in the transaction that deletes the thing, and a job
-- repeats the removal until the datanode has confirmed it. The directories there are named by id, so a new thing with the same slug is not
-- touched. A workspace on a mounted share gets no row.
CREATE TABLE tools.removals (
  kind         text        NOT NULL CHECK (kind IN ('workspace', 'repository')),
  object_id    uuid        NOT NULL,
  slug         text        NOT NULL,                -- for people who read the log
  requested_at timestamptz NOT NULL DEFAULT now(),
  next_at      timestamptz NOT NULL DEFAULT now(),
  failures     integer     NOT NULL DEFAULT 0,
  error        text,
  PRIMARY KEY (kind, object_id)
);
CREATE INDEX removals_due ON tools.removals (next_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON tools.imports, tools.removals TO gatehouse_app;

-- The action workspace:write is gone: files are changed by the tools and by nothing else, also in the browser. Nothing has ever asked for it, and a
-- role that forbade it would look as if it protected files. A role that still names it could not be read at all.
UPDATE policy.roles SET grants = coalesce(
  (SELECT jsonb_agg(g.one ORDER BY g.n) FROM jsonb_array_elements(grants) WITH ORDINALITY AS g(one, n) WHERE g.one ->> 'action' IS DISTINCT FROM 'workspace:write'),
  '[]')
WHERE grants @> '[{"action": "workspace:write"}]';
