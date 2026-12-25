CREATE SCHEMA policy;
GRANT USAGE ON SCHEMA policy TO gatehouse_app;

CREATE TABLE policy.projects (
  id          uuid        PRIMARY KEY DEFAULT uuidv7(),
  slug        text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z][a-z0-9-]{0,62}$'),
  name        text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  description text        NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- A role is a list of grants (see internal/authz for their form). project_id NULL: usable in every project.
CREATE TABLE policy.roles (
  id          uuid        PRIMARY KEY DEFAULT uuidv7(),
  project_id  uuid        REFERENCES policy.projects ON DELETE CASCADE,
  name        text        NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
  description text        NOT NULL DEFAULT '',
  built_in    boolean     NOT NULL DEFAULT false,
  grants      jsonb       NOT NULL CHECK (jsonb_typeof(grants) = 'array'),
  revision    integer     NOT NULL DEFAULT 1,       -- for optimistic locking in the UI
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE NULLS NOT DISTINCT (project_id, name)
);

-- Gives a role to one user, group or agent, in one project or (project_id NULL) everywhere.
CREATE TABLE policy.bindings (
  id         uuid        PRIMARY KEY DEFAULT uuidv7(),
  role_id    uuid        NOT NULL REFERENCES policy.roles ON DELETE CASCADE,
  project_id uuid        REFERENCES policy.projects ON DELETE CASCADE,
  user_id    uuid        REFERENCES iam.users ON DELETE CASCADE,
  group_id   uuid        REFERENCES iam.groups ON DELETE CASCADE,
  agent_id   uuid        REFERENCES iam.agents ON DELETE CASCADE,
  created_by uuid        REFERENCES iam.users ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  CHECK (num_nonnulls(user_id, group_id, agent_id) = 1),
  UNIQUE NULLS NOT DISTINCT (role_id, project_id, user_id, group_id, agent_id)
);
CREATE INDEX bindings_user ON policy.bindings (user_id);
CREATE INDEX bindings_group ON policy.bindings (group_id);
CREATE INDEX bindings_agent ON policy.bindings (agent_id);

SELECT ops.watch('policy.projects'), ops.watch('policy.roles'), ops.watch('policy.bindings');
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA policy TO gatehouse_app;

INSERT INTO policy.roles (name, description, built_in, grants) VALUES
  ('administrator', 'Everything, including people, roles and settings.', true,
   '[{"action": "*", "resource": "**"}]'),
  ('auditor', 'Reads the audit log and the configuration, changes nothing.', true,
   '[{"action": "audit:read", "resource": "**"}, {"action": "admin:read", "resource": "**"}]'),
  ('member', 'Signs in and manages their own tokens and consents. Grants no tool.', true,
   '[{"action": "account:manage", "resource": "account"}]');
