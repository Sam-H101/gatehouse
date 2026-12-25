CREATE SCHEMA oauth;
GRANT USAGE ON SCHEMA oauth TO gatehouse_app;

-- A client that an administrator approved and linked to an agent. Without a row nobody can authorize a client.
CREATE TABLE oauth.clients (
  id            uuid        PRIMARY KEY DEFAULT uuidv7(),
  client_id     text        NOT NULL UNIQUE CHECK (length(client_id) BETWEEN 1 AND 2048),
  kind          text        NOT NULL CHECK (kind IN ('metadata', 'registered')),  -- metadata: client_id is an https address
  name          text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  agent_id      uuid        NOT NULL REFERENCES iam.agents ON DELETE CASCADE,
  status        text        NOT NULL DEFAULT 'approved' CHECK (status IN ('approved', 'blocked')),
  scopes        text[]      NOT NULL DEFAULT '{}',       -- the most this client may ask for
  -- only for registered clients
  redirect_uris text[]      NOT NULL DEFAULT '{}',
  grant_types   text[]      NOT NULL DEFAULT '{authorization_code,refresh_token}',
  auth_method   text        NOT NULL DEFAULT 'none' CHECK (auth_method IN ('none', 'private_key_jwt', 'client_secret_basic', 'client_secret_post')),
  secret_hash   text,
  jwks          json,
  jwks_uri      text,
  created_by    uuid        REFERENCES iam.users ON DELETE SET NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX clients_agent ON oauth.clients (agent_id);
SELECT ops.watch('oauth.clients');

-- Clients that asked and are not approved yet, so that an administrator can approve them with one click.
CREATE TABLE oauth.client_requests (
  client_id    text        PRIMARY KEY CHECK (length(client_id) <= 2048),
  first_seen   timestamptz NOT NULL DEFAULT now(),
  last_seen    timestamptz NOT NULL DEFAULT now(),
  attempts     bigint      NOT NULL DEFAULT 1,
  requested_by uuid        REFERENCES iam.users ON DELETE SET NULL
);

-- What a person allowed a client. Asked again when the scopes grow or the client's redirect addresses change.
CREATE TABLE oauth.consents (
  user_id        uuid        NOT NULL REFERENCES iam.users ON DELETE CASCADE,
  client_id      text        NOT NULL,
  resource       text        NOT NULL,
  scopes         text[]      NOT NULL,
  redirects_hash bytea       NOT NULL,
  granted_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, client_id, resource)
);

-- An authorization request that waits for the consent page. Bound to the session, used once.
CREATE TABLE oauth.transactions (
  id_hash      bytea       PRIMARY KEY CHECK (length(id_hash) = 32),
  session_id   uuid        NOT NULL,
  user_id      uuid        NOT NULL REFERENCES iam.users ON DELETE CASCADE,
  query        text        NOT NULL,
  expires_at   timestamptz NOT NULL
);
CREATE INDEX transactions_expiry ON oauth.transactions (expires_at);

-- One row per authorization a person gave (or per client credentials token). Its id is the library's request id: it stays
-- the same through every refresh, so it names the token family, and it is the "gid" claim of our access tokens.
-- Revoking anything is one UPDATE here. No token row has to be touched.
CREATE TABLE oauth.grants (
  id            text        PRIMARY KEY,
  client_id     text        NOT NULL,
  user_id       uuid        REFERENCES iam.users ON DELETE CASCADE,  -- NULL: client credentials
  scopes        text[]      NOT NULL DEFAULT '{}',
  created_at    timestamptz NOT NULL DEFAULT now(),
  used_at       timestamptz NOT NULL DEFAULT now(),
  revoked_at    timestamptz,
  revoke_reason text
);
CREATE INDEX grants_client ON oauth.grants (client_id) WHERE revoked_at IS NULL;
CREATE INDEX grants_user ON oauth.grants (user_id) WHERE revoked_at IS NULL;
CREATE INDEX grants_revoked ON oauth.grants (revoked_at) WHERE revoked_at IS NOT NULL;

CREATE FUNCTION oauth.grants_changed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM ops.feed_add('grant', ARRAY(
    SELECT n.id FROM touched n JOIN before o USING (id) WHERE n.revoked_at IS NOT NULL AND o.revoked_at IS NULL));
  RETURN NULL;
END $$;
CREATE TRIGGER feed_update AFTER UPDATE ON oauth.grants REFERENCING NEW TABLE AS touched OLD TABLE AS before
  FOR EACH STATEMENT EXECUTE FUNCTION oauth.grants_changed();

-- "signature" is the part of a token after the dot. The part before it is never stored, so a copy of a table is useless.
CREATE TABLE oauth.codes (
  signature  text        PRIMARY KEY,
  grant_id   text        NOT NULL REFERENCES oauth.grants ON DELETE CASCADE,
  request    jsonb       NOT NULL,
  pkce       jsonb,
  used_at    timestamptz,            -- the row stays after use, or a replay could not be recognised
  expires_at timestamptz NOT NULL
);
CREATE INDEX codes_grant ON oauth.codes (grant_id);
CREATE INDEX codes_expiry ON oauth.codes (expires_at);
CREATE TABLE oauth.refresh_tokens (
  signature  text        PRIMARY KEY,
  grant_id   text        NOT NULL REFERENCES oauth.grants ON DELETE CASCADE,
  request    jsonb       NOT NULL,
  rotated_at timestamptz,            -- set means used
  expires_at timestamptz NOT NULL
);
CREATE INDEX refresh_tokens_grant ON oauth.refresh_tokens (grant_id);
CREATE INDEX refresh_tokens_expiry ON oauth.refresh_tokens (expires_at);
-- Only so that the revocation endpoint can find the grant of an access token. The resource server does not read it.
CREATE TABLE oauth.access_tokens (
  signature  text        PRIMARY KEY,
  grant_id   text        NOT NULL REFERENCES oauth.grants ON DELETE CASCADE,
  request    jsonb       NOT NULL,
  expires_at timestamptz NOT NULL
);
CREATE INDEX access_tokens_grant ON oauth.access_tokens (grant_id);
CREATE INDEX access_tokens_expiry ON oauth.access_tokens (expires_at);
-- Values that may be used once: the jti of a client assertion, and a PKCE challenge per client.
CREATE TABLE oauth.used_values (
  kind       text        NOT NULL CHECK (kind IN ('jti', 'challenge')),
  client_id  text        NOT NULL,
  value_hash bytea       NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (kind, client_id, value_hash)
);
CREATE INDEX used_values_expiry ON oauth.used_values (expires_at);
-- Cached client metadata documents.
CREATE TABLE oauth.documents (
  client_id       text        PRIMARY KEY,
  domain          text        NOT NULL,
  metadata        jsonb       NOT NULL,
  fetched_at      timestamptz NOT NULL,
  expires_at      timestamptz NOT NULL,
  must_revalidate boolean     NOT NULL DEFAULT false
);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA oauth TO gatehouse_app;
