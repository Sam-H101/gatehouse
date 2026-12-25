CREATE SCHEMA tools;
GRANT USAGE ON SCHEMA tools TO gatehouse_app;

-- Assistants name workspaces, repositories and connectors by slug, and a slug is part of tool names, so it is unique in
-- the whole installation and not only in its project.

-- Credentials for Git hosts and internal APIs, sealed. Write-only: no query of the UI or the API returns the content.
CREATE TABLE tools.secrets (
  id         uuid        PRIMARY KEY DEFAULT uuidv7(),
  project_id uuid        NOT NULL REFERENCES policy.projects ON DELETE CASCADE,
  sealed     bytea       NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid        REFERENCES iam.users ON DELETE SET NULL
);

CREATE TABLE tools.workspaces (
  id            uuid        PRIMARY KEY DEFAULT uuidv7(),
  project_id    uuid        NOT NULL REFERENCES policy.projects ON DELETE RESTRICT,
  slug          text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z][a-z0-9-]{0,62}$'),
  name          text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  description   text        NOT NULL DEFAULT '',
  mount         text        NOT NULL DEFAULT '',     -- empty: a directory of our own; else the name of a configured mount
  max_bytes     bigint      NOT NULL DEFAULT 1073741824 CHECK (max_bytes > 0),
  max_files     integer     NOT NULL DEFAULT 10000 CHECK (max_files > 0),
  max_file_size bigint      NOT NULL DEFAULT 10485760 CHECK (max_file_size > 0),
  deny          text[]      NOT NULL DEFAULT '{**/*.pem,**/*.key,**/.env,**/id_rsa,**/id_ed25519}',
  read_only     boolean     NOT NULL DEFAULT false,
  trash_days    integer     NOT NULL DEFAULT 30 CHECK (trash_days BETWEEN 1 AND 3650),
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tools.repositories (
  id             uuid        PRIMARY KEY DEFAULT uuidv7(),
  project_id     uuid        NOT NULL REFERENCES policy.projects ON DELETE RESTRICT,
  slug           text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z][a-z0-9-]{0,62}$'),
  name           text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  description    text        NOT NULL DEFAULT '',
  url            text        NOT NULL,               -- https://... or ssh://..., never with a credential in it
  auth_kind      text        NOT NULL DEFAULT 'none' CHECK (auth_kind IN ('none', 'basic', 'ssh_key')),
  secret_id      uuid        REFERENCES tools.secrets ON DELETE SET NULL,
  host_key       text,                               -- pinned key of an ssh host
  ca_pem         text,                               -- extra certificate authority for a private https host
  allow_networks cidr[]      NOT NULL DEFAULT '{}',  -- private address ranges this repository may use
  sync_minutes   integer     NOT NULL DEFAULT 15 CHECK (sync_minutes BETWEEN 1 AND 10080),
  max_bytes      bigint      NOT NULL DEFAULT 2147483648 CHECK (max_bytes > 0),
  created_at     timestamptz NOT NULL DEFAULT now()
);
-- Changes all the time, so it is not part of the snapshot.
CREATE TABLE tools.repository_sync (
  repository_id uuid        PRIMARY KEY REFERENCES tools.repositories ON DELETE CASCADE,
  requested_at  timestamptz,
  started_at    timestamptz,
  finished_at   timestamptz,
  succeeded_at  timestamptz,
  error         text,
  default_ref   text,
  size_bytes    bigint
);

CREATE TABLE tools.connectors (
  id               uuid        PRIMARY KEY DEFAULT uuidv7(),
  project_id       uuid        NOT NULL REFERENCES policy.projects ON DELETE RESTRICT,
  slug             text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z][a-z0-9]{0,23}$'),
  name             text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  description      text        NOT NULL DEFAULT '',
  base_url         text        NOT NULL,
  auth             jsonb       NOT NULL DEFAULT '{"kind": "none"}',  -- kind and its public settings; the secret is in secret_id
  secret_id        uuid        REFERENCES tools.secrets ON DELETE SET NULL,
  ca_pem           text,
  allow_networks   cidr[]      NOT NULL DEFAULT '{}',
  timeout_ms       integer     NOT NULL DEFAULT 15000 CHECK (timeout_ms BETWEEN 100 AND 120000),
  max_request      integer     NOT NULL DEFAULT 1048576 CHECK (max_request BETWEEN 1024 AND 16777216),
  max_response     integer     NOT NULL DEFAULT 1048576 CHECK (max_response BETWEEN 1024 AND 16777216),
  status           text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now()
);
-- One allowed operation of a connector is one tool: api_<connector>_<operation>.
CREATE TABLE tools.operations (
  id            uuid    PRIMARY KEY DEFAULT uuidv7(),
  connector_id  uuid    NOT NULL REFERENCES tools.connectors ON DELETE CASCADE,
  slug          text    NOT NULL CHECK (slug ~ '^[a-z][a-z0-9_]{0,34}$'),
  title         text    NOT NULL DEFAULT '',
  description   text    NOT NULL,
  method        text    NOT NULL CHECK (method IN ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE')),
  path          text    NOT NULL CHECK (path LIKE '/%'),
  input_schema  json    NOT NULL,
  output_schema json,
  params        jsonb   NOT NULL,                    -- where each argument goes: path, query, header or body
  keep_fields   text[]  NOT NULL DEFAULT '{}',       -- JSON pointers; empty keeps the whole response
  mutates       boolean NOT NULL,
  destructive   boolean NOT NULL DEFAULT false,
  audit_args    text    NOT NULL DEFAULT 'redacted' CHECK (audit_args IN ('none', 'hash', 'redacted', 'full')),
  enabled       boolean NOT NULL DEFAULT true,
  UNIQUE (connector_id, slug)
);

SELECT ops.watch('tools.workspaces'), ops.watch('tools.repositories'), ops.watch('tools.connectors'),
       ops.watch('tools.operations'), ops.watch('tools.secrets');

-- A call that waits for a decision. "confirm": the person the assistant acts for decides. "approval": somebody else does.
CREATE TABLE tools.approvals (
  id            uuid        PRIMARY KEY DEFAULT uuidv7(),
  kind          text        NOT NULL CHECK (kind IN ('confirm', 'approval')),
  status        text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'used', 'withdrawn')),
  project_id    uuid        REFERENCES policy.projects ON DELETE CASCADE,
  user_id       uuid        REFERENCES iam.users ON DELETE CASCADE,
  agent_id      uuid        REFERENCES iam.agents ON DELETE CASCADE,
  tool          text        NOT NULL,
  arguments     json        NOT NULL,                -- what the page shows, and exactly what will run
  arguments_sha bytea       NOT NULL CHECK (length(arguments_sha) = 32),
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  decided_at    timestamptz,
  decided_by    uuid        REFERENCES iam.users ON DELETE SET NULL,
  comment       text        CHECK (length(comment) <= 2000),
  used_at       timestamptz
);
CREATE INDEX approvals_pending ON tools.approvals (kind, created_at) WHERE status = 'pending';
CREATE INDEX approvals_match ON tools.approvals (tool, arguments_sha, user_id, agent_id) WHERE status IN ('pending', 'approved');
CREATE INDEX approvals_expiry ON tools.approvals (expires_at);

-- A changing call with an idempotency key runs once. The stored result is sealed: it can hold anything a tool returns.
CREATE TABLE tools.idempotency (
  principal     text        NOT NULL,
  tool          text        NOT NULL,
  key           text        NOT NULL CHECK (length(key) BETWEEN 1 AND 200),
  arguments_sha bytea       NOT NULL CHECK (length(arguments_sha) = 32),
  sealed_result bytea,                               -- NULL: still running, or its replica died
  created_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  PRIMARY KEY (principal, tool, key)
);
CREATE INDEX idempotency_expiry ON tools.idempotency (expires_at);

-- Daily quotas. The day is in UTC.
CREATE TABLE tools.quota_use (
  day     date   NOT NULL,
  counter text   NOT NULL,
  used    bigint NOT NULL,
  PRIMARY KEY (day, counter)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tools TO gatehouse_app;
