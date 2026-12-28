-- The sign-in of a person at the server of a connector whose auth is {"kind": "browser"}. Its tokens change every hour or so, and each change of
-- tools.secrets makes a new policy everywhere, so they are kept here. Nothing watches this table: whoever signs in or out, and whoever finds out that a
-- sign-in has ended, changes tools.connectors in the same transaction.
CREATE TABLE tools.sign_ins (
  connector_id uuid        PRIMARY KEY REFERENCES tools.connectors ON DELETE CASCADE,
  id           uuid        NOT NULL UNIQUE,        -- new for each sign-in by a person and the same over all renewals: what somebody approved counts for it
  sealed       bytea       NOT NULL,               -- the tokens, the client, and every address that they may be sent to. Empty: forgotten, for one that has ended
  issuer       text        NOT NULL,               -- this and the scopes are for people. What is sent where depends on the sealed value alone
  scopes       text[]      NOT NULL,               -- granted; empty when the server did not say and nothing was asked for
  asked        text[]      NOT NULL,
  expires_at   timestamptz,                        -- of the access token. NULL: the server did not say
  ends_at      timestamptz,                        -- an end that Gatehouse cannot prevent. NULL: none is known
  renewable    boolean     NOT NULL DEFAULT true,  -- the server gave something to renew the access with. For people as well
  generation   bigint      NOT NULL DEFAULT 1,     -- goes up with each renewal
  state        text        NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'ended')),
  ended_reason text        CHECK (ended_reason IN ('refused', 'client_refused', 'restored')),
  ended_at     timestamptz,
  -- One gateway at a time renews the tokens, and nobody holds a transaction open while a server that we do not know takes its time.
  leased_by    uuid,                               -- one renewal, not a replica. NULL with a time ahead: everybody rests after a failure
  leased_until timestamptz,
  signed_in_by uuid        REFERENCES iam.users ON DELETE SET NULL,
  signed_in_at timestamptz NOT NULL DEFAULT now(),
  refreshed_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT sign_ins_end_check CHECK ((state = 'ended') = (ended_reason IS NOT NULL))
);

-- What Gatehouse has to remember while a person is on the way: first what the server said about signing in, then what its answer is compared with. A row
-- counts once. Everything that decides something is sealed, and the hash covers the session of the person, so a row that was changed or that somebody else
-- asks for is worth nothing. The two plain columns are for cleaning up.
CREATE TABLE tools.sign_in_attempts (
  id_hash      bytea       PRIMARY KEY CHECK (length(id_hash) = 32),
  connector_id uuid        NOT NULL REFERENCES tools.connectors ON DELETE CASCADE,
  sealed       bytea       NOT NULL,
  expires_at   timestamptz NOT NULL
);
CREATE INDEX sign_in_attempts_connector ON tools.sign_in_attempts (connector_id, expires_at);
CREATE INDEX sign_in_attempts_expiry    ON tools.sign_in_attempts (expires_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON tools.sign_ins, tools.sign_in_attempts TO gatehouse_app;
