-- The runner opens a transaction and does SET ROLE gatehouse_owner before each file. A file must not contain BEGIN,
-- COMMIT, ROLLBACK or SET ROLE.
CREATE SCHEMA ext;
CREATE EXTENSION pg_trgm   SCHEMA ext;
CREATE EXTENSION btree_gin SCHEMA ext;
GRANT USAGE ON SCHEMA ext TO gatehouse_app;

ALTER DEFAULT PRIVILEGES FOR ROLE gatehouse_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE SCHEMA ops;
GRANT USAGE ON SCHEMA ops TO gatehouse_app;

-- One row that every change of shared state updates, in the same transaction. The row lock makes such transactions commit
-- one after the other, so a reader never sees version 8 before version 7.
--   version    policy and catalogue: a change means that a replica builds a new snapshot
--   feed_seq   credentials: a change means that a replica reads the new rows of ops.feed
--   change_id  differs after a failover that lost the last commits, when the same number stands for other content
CREATE TABLE ops.state (
  one            boolean PRIMARY KEY DEFAULT true CHECK (one),
  version        bigint  NOT NULL DEFAULT 1,
  change_id      uuid    NOT NULL DEFAULT gen_random_uuid(),
  feed_seq       bigint  NOT NULL DEFAULT 0,
  feed_change_id uuid    NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO ops.state DEFAULT VALUES;

-- What changed about credentials. Loading all of them for every sign-out would be a waste, so they have their own feed.
--   api_token  ref = token id: read that token again
--   grant      ref = OAuth grant id: it was revoked
CREATE TABLE ops.feed (
  seq       bigint      PRIMARY KEY,
  change_id uuid        NOT NULL,
  kind      text        NOT NULL CHECK (kind IN ('api_token', 'grant')),
  ref       text        NOT NULL,
  added_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX feed_added ON ops.feed (added_at);

CREATE FUNCTION ops.feed_add(k text, refs text[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE n int := cardinality(refs); last bigint; cid uuid := gen_random_uuid();
BEGIN
  IF n = 0 THEN RETURN; END IF;
  UPDATE ops.state SET feed_seq = feed_seq + n, feed_change_id = cid RETURNING feed_seq INTO last;
  INSERT INTO ops.feed (seq, change_id, kind, ref) SELECT last - n + i, cid, k, refs[i] FROM generate_series(1, n) i;
  PERFORM pg_notify('gatehouse_state', '');
END $$;

-- Statement triggers do the counting, so that neither a new code path nor manual SQL can forget it. A statement that
-- touched no row changes nothing: sign-in writes group memberships again and again without any effect.
CREATE FUNCTION ops.changed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP <> 'TRUNCATE' THEN
    IF NOT EXISTS (SELECT 1 FROM touched) THEN RETURN NULL; END IF;
  END IF;
  UPDATE ops.state SET version = version + 1, change_id = gen_random_uuid();
  PERFORM pg_notify('gatehouse_state', '');
  RETURN NULL;
END $$;

-- watch(t) makes every change of table t a new policy version.
CREATE FUNCTION ops.watch(t regclass) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  EXECUTE format('CREATE TRIGGER watch_insert AFTER INSERT ON %s REFERENCING NEW TABLE AS touched FOR EACH STATEMENT EXECUTE FUNCTION ops.changed()', t);
  EXECUTE format('CREATE TRIGGER watch_update AFTER UPDATE ON %s REFERENCING NEW TABLE AS touched FOR EACH STATEMENT EXECUTE FUNCTION ops.changed()', t);
  EXECUTE format('CREATE TRIGGER watch_delete AFTER DELETE ON %s REFERENCING OLD TABLE AS touched FOR EACH STATEMENT EXECUTE FUNCTION ops.changed()', t);
  EXECUTE format('CREATE TRIGGER watch_truncate AFTER TRUNCATE ON %s FOR EACH STATEMENT EXECUTE FUNCTION ops.changed()', t);
END $$;

-- Installation-wide settings that administrators change at run time. The values are validated by the program.
CREATE TABLE ops.settings (
  name       text        PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_.]{0,63}$'),
  value      jsonb       NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid
);
SELECT ops.watch('ops.settings');

-- Keys that the program makes and rotates itself. The private part is sealed with the master key.
CREATE TABLE ops.keys (
  key_id      text        PRIMARY KEY,
  purpose     text        NOT NULL CHECK (purpose IN ('oauth_signing', 'oauth_hmac', 'audit_signing', 'manifest_signing', 'state_seal')),
  status      text        NOT NULL CHECK (status IN ('next', 'active', 'retiring', 'retired')),
  algorithm   text        NOT NULL,
  public_key  bytea,
  sealed_key  bytea       NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  changed_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX keys_one_active ON ops.keys (purpose) WHERE status = 'active';
SELECT ops.watch('ops.keys');

-- Which replicas are alive. The fallback rate limiter divides a limit by their number.
CREATE TABLE ops.replicas (
  boot_id    uuid        PRIMARY KEY,
  name       text        NOT NULL,
  version    text        NOT NULL,
  started_at timestamptz NOT NULL DEFAULT now(),
  seen_at    timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT ON ops.state, ops.feed TO gatehouse_app;
GRANT DELETE ON ops.feed TO gatehouse_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ops.settings, ops.keys, ops.replicas TO gatehouse_app;
