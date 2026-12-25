CREATE SCHEMA iam;
GRANT USAGE ON SCHEMA iam TO gatehouse_app;

CREATE TABLE iam.users (
  id           uuid        PRIMARY KEY DEFAULT uuidv7(),
  display_name text        NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
  email        text        CHECK (length(email) <= 320),
  status       text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX users_email ON iam.users (lower(email));

-- A person is an issuer and a subject. The e-mail address is shown, but never used to recognise anybody.
CREATE TABLE iam.identities (
  issuer  text NOT NULL,
  subject text NOT NULL,
  user_id uuid NOT NULL REFERENCES iam.users ON DELETE CASCADE,
  PRIMARY KEY (issuer, subject)
);
CREATE INDEX identities_user ON iam.identities (user_id);

CREATE TABLE iam.groups (
  id          uuid        PRIMARY KEY DEFAULT uuidv7(),
  name        text        NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 200),
  description text        NOT NULL DEFAULT '',
  issuer      text,       -- set: members come from this provider's group claim at sign-in and cannot be edited here
  claim_value text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CHECK ((issuer IS NULL) = (claim_value IS NULL)),
  UNIQUE (issuer, claim_value)
);
CREATE TABLE iam.memberships (
  group_id uuid NOT NULL REFERENCES iam.groups ON DELETE CASCADE,
  user_id  uuid NOT NULL REFERENCES iam.users ON DELETE CASCADE,
  PRIMARY KEY (group_id, user_id)
);
CREATE INDEX memberships_user ON iam.memberships (user_id);

-- A registered assistant or model deployment. Its permissions apply together with those of the person it acts for.
CREATE TABLE iam.agents (
  id          uuid        PRIMARY KEY DEFAULT uuidv7(),
  slug        text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z][a-z0-9-]{0,62}$'),
  name        text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  description text        NOT NULL DEFAULT '',
  status      text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  headless    boolean     NOT NULL DEFAULT false,  -- may act without a person, with its own grants only
  tool_mode   text        NOT NULL DEFAULT 'direct' CHECK (tool_mode IN ('direct', 'discovery')),
  created_by  uuid        REFERENCES iam.users ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- Browser sessions. Only the SHA-256 of the cookie is stored. The ID token (sealed) is needed for sign-out at the provider.
CREATE TABLE iam.sessions (
  id_hash         bytea       PRIMARY KEY CHECK (length(id_hash) = 32),
  id              uuid        NOT NULL UNIQUE DEFAULT uuidv7(),   -- for the audit log and the account page
  user_id         uuid        NOT NULL REFERENCES iam.users ON DELETE CASCADE,
  issuer          text        NOT NULL,
  subject         text        NOT NULL,
  provider_sid    text,
  sealed_id_token bytea,
  created_at      timestamptz NOT NULL DEFAULT now(),
  seen_at         timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  source_ip       inet,
  user_agent      text        CHECK (length(user_agent) <= 400)
);
CREATE INDEX sessions_user ON iam.sessions (user_id);
CREATE INDEX sessions_provider ON iam.sessions (issuer, provider_sid);
CREATE INDEX sessions_expiry ON iam.sessions (expires_at);

-- A sign-in in progress, under a short-lived cookie. Used once.
CREATE TABLE iam.sign_ins (
  id_hash     bytea       PRIMARY KEY CHECK (length(id_hash) = 32),
  issuer      text        NOT NULL,
  state       text        NOT NULL,
  nonce       text        NOT NULL,
  verifier    text        NOT NULL,
  return_path text        NOT NULL,
  expires_at  timestamptz NOT NULL
);
CREATE INDEX sign_ins_expiry ON iam.sign_ins (expires_at);
-- Logout tokens that were already used.
CREATE TABLE iam.logout_tokens (
  issuer     text        NOT NULL,
  jti        text        NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (issuer, jti)
);

CREATE TABLE iam.api_tokens (
  id          uuid        PRIMARY KEY DEFAULT uuidv7(),
  name        text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  secret_hash bytea       NOT NULL UNIQUE CHECK (length(secret_hash) = 32),
  hint        text        NOT NULL,                          -- the last characters, to recognise it in a list
  agent_id    uuid        NOT NULL REFERENCES iam.agents ON DELETE CASCADE,
  user_id     uuid        REFERENCES iam.users ON DELETE CASCADE,  -- NULL: only for a headless agent
  scopes      text[]      NOT NULL,
  networks    cidr[]      NOT NULL DEFAULT '{}',             -- empty: from anywhere
  created_by  uuid        REFERENCES iam.users ON DELETE SET NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  revoked_at  timestamptz
);
CREATE INDEX api_tokens_agent ON iam.api_tokens (agent_id);
CREATE INDEX api_tokens_user ON iam.api_tokens (user_id);
-- Kept apart from the token, because writing it must not tell every replica that the token changed.
CREATE TABLE iam.api_token_use (
  token_id  uuid        PRIMARY KEY REFERENCES iam.api_tokens ON DELETE CASCADE,
  used_at   timestamptz NOT NULL,
  source_ip inet
);

CREATE FUNCTION iam.api_tokens_changed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM ops.feed_add('api_token', ARRAY(SELECT id::text FROM touched));
  RETURN NULL;
END $$;
CREATE TRIGGER feed_insert AFTER INSERT ON iam.api_tokens REFERENCING NEW TABLE AS touched FOR EACH STATEMENT EXECUTE FUNCTION iam.api_tokens_changed();
CREATE TRIGGER feed_update AFTER UPDATE ON iam.api_tokens REFERENCING NEW TABLE AS touched FOR EACH STATEMENT EXECUTE FUNCTION iam.api_tokens_changed();
CREATE TRIGGER feed_delete AFTER DELETE ON iam.api_tokens REFERENCING OLD TABLE AS touched FOR EACH STATEMENT EXECUTE FUNCTION iam.api_tokens_changed();

SELECT ops.watch('iam.users'), ops.watch('iam.groups'), ops.watch('iam.memberships'), ops.watch('iam.agents');

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA iam TO gatehouse_app;
