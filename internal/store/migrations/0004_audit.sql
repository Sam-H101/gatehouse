CREATE SCHEMA audit;

-- One row per hash chain. A process opens one for each of its lanes at its start, on every new UTC day, and when a chain
-- cannot be continued. So the rows of a chain lie in one partition, and each day can be verified without the others.
-- boot_id is random and new for each chain. genesis = SHA-256(domain || boot_id || lane).
CREATE TABLE audit.writers (
  writer_id  bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  replica    text        NOT NULL CHECK (length(replica) <= 253),
  boot_id    uuid        NOT NULL,
  lane       smallint    NOT NULL,
  genesis    bytea       NOT NULL CHECK (length(genesis) = 32),
  started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (boot_id, lane)
);

CREATE TABLE audit.events (
  logged_at      timestamptz NOT NULL,           -- set by the chain writer, never decreases within a chain
  writer_id      bigint      NOT NULL,
  seq            bigint      NOT NULL CHECK (seq > 0),
  event_id       uuid        NOT NULL,
  occurred_at    timestamptz NOT NULL,
  request_id     uuid        NOT NULL,
  trace_id       bytea       CHECK (length(trace_id) = 16),
  project_id     uuid,
  person_id      uuid,
  agent_id       uuid,
  token_id       uuid,
  source_ip      inet,
  action         text        NOT NULL,
  tool           text,
  resource       text,
  decision       text        NOT NULL,
  reason         text,
  policy_version bigint      NOT NULL,
  status         text        NOT NULL,
  bytes_in       integer     NOT NULL,
  bytes_out      integer     NOT NULL,
  duration_us    bigint      NOT NULL,
  detail         json,                           -- json, not jsonb: keeps the exact bytes that were hashed
  hash_version   smallint    NOT NULL,
  hash           bytea       NOT NULL CHECK (length(hash) = 32),
  db_time        timestamptz NOT NULL DEFAULT clock_timestamp(),  -- the app role cannot set this
  PRIMARY KEY (writer_id, seq, logged_at)
) PARTITION BY RANGE (logged_at);
-- No DEFAULT partition: it blocks DETACH ... CONCURRENTLY and makes ATTACH scan it.

-- The events of one batch share logged_at, so this index is small (duplicates are stored once). Without it the newest page of
-- the log would sort a whole day.
CREATE INDEX events_time   ON audit.events (logged_at);
CREATE INDEX events_id     ON audit.events (event_id);
CREATE INDEX events_person ON audit.events (person_id, logged_at DESC);
CREATE INDEX events_agent  ON audit.events (agent_id, logged_at DESC);
CREATE INDEX events_denied ON audit.events (logged_at DESC) WHERE decision <> 'allow';

-- Signed heads of all chains, themselves a chain. One writer at a time (advisory lock).
-- checkpoint_no is not unique: the application role can insert a row without a valid signature, and it must not be able
-- to take the number of the next real one. Whoever reads the table checks the signature first.
CREATE TABLE audit.checkpoints (
  id            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  checkpoint_no bigint      NOT NULL,
  body          text        NOT NULL,            -- canonical JSON, exactly the signed bytes; holds time, previous hash, heads
  key_id        text        NOT NULL,
  signature     bytea       NOT NULL,
  db_time       timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX checkpoints_no   ON audit.checkpoints (checkpoint_no);
CREATE INDEX checkpoints_time ON audit.checkpoints (db_time);

-- Signed manifests of closed days. Several rows per day are possible, for the same reason. The retention job picks the one
-- with a valid signature and no findings; SQL cannot check an Ed25519 signature.
CREATE TABLE audit.seals (
  day          date        NOT NULL,
  seal_no      bigint      GENERATED ALWAYS AS IDENTITY,
  body         text        NOT NULL,
  key_id       text        NOT NULL,
  signature    bytea       NOT NULL,
  sealed_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (day, seal_no)
);
CREATE TABLE audit.exports (
  day          date        PRIMARY KEY,
  seal_no      bigint      NOT NULL,
  location     text        NOT NULL,
  sha256       bytea       NOT NULL CHECK (length(sha256) = 32),
  confirmed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (day, seal_no) REFERENCES audit.seals
);
CREATE TABLE audit.dropped (
  day        date        PRIMARY KEY REFERENCES audit.exports,
  dropped_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  dropped_by text        NOT NULL
);
CREATE TABLE audit.settings (
  one             boolean PRIMARY KEY DEFAULT true CHECK (one),
  min_retention   interval NOT NULL DEFAULT '30 days' CHECK (min_retention >= '1 day')
);
INSERT INTO audit.settings DEFAULT VALUES;

-- Where events are also sent. The log itself is the outbox: a cursor per chain says what the receiver has. One replica at a
-- time sends; it holds the lease and renews it.
CREATE TABLE audit.streams (
  name         text        PRIMARY KEY CHECK (length(name) <= 300),
  since        timestamptz NOT NULL DEFAULT clock_timestamp(),  -- older events are not sent
  holder       uuid        NOT NULL,
  leased_until timestamptz NOT NULL
);
CREATE TABLE audit.cursors (
  stream    text        NOT NULL REFERENCES audit.streams,
  writer_id bigint      NOT NULL,                 -- 0: the checkpoints, by their id
  seq       bigint      NOT NULL,
  finished  boolean     NOT NULL DEFAULT false,   -- the chain is old and will not grow any more
  moved_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (stream, writer_id)
);

-- Creates today's partition and the next ones. ATTACH takes SHARE UPDATE EXCLUSIVE on the parent, so inserts go on.
-- CREATE TABLE ... PARTITION OF would take ACCESS EXCLUSIVE.
CREATE FUNCTION audit.ensure_partitions(from_day date, days int) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' SET lock_timeout = '2s' AS $$
DECLARE d date; part text; made int := 0;
BEGIN
  IF days NOT BETWEEN 1 AND 60 OR from_day NOT BETWEEN current_date - 1 AND current_date + 60 THEN
    RAISE EXCEPTION 'partition range out of bounds';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('gatehouse.audit.partitions', 0));
  FOR d IN SELECT from_day + i FROM generate_series(0, days - 1) i LOOP
    part := 'events_' || to_char(d, 'YYYYMMDD');
    CONTINUE WHEN to_regclass('audit.' || part) IS NOT NULL;
    CONTINUE WHEN EXISTS (SELECT 1 FROM audit.dropped s WHERE s.day = d);
    EXECUTE format('CREATE TABLE audit.%I (LIKE audit.events INCLUDING DEFAULTS INCLUDING CONSTRAINTS)', part);
    EXECUTE format('ALTER TABLE audit.%I ADD CONSTRAINT day_range CHECK (logged_at >= %L AND logged_at < %L)',
                   part, d::timestamptz, (d + 1)::timestamptz);
    EXECUTE format('ALTER TABLE audit.events ATTACH PARTITION audit.%I FOR VALUES FROM (%L) TO (%L)',
                   part, d::timestamptz, (d + 1)::timestamptz);
    EXECUTE format('ALTER TABLE audit.%I DROP CONSTRAINT day_range', part);
    made := made + 1;
  END LOOP;
  RETURN made;
END $$;

-- Closes a day for writing. CHECK (false) NOT VALID rejects every new row and keeps the old ones.
CREATE FUNCTION audit.close_day(d date) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' SET lock_timeout = '2s' AS $$
DECLARE part text := 'events_' || to_char(d, 'YYYYMMDD');
BEGIN
  IF clock_timestamp() < (d + 1)::timestamptz + interval '10 minutes' THEN
    RAISE EXCEPTION 'day % is not over', d;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = ('audit.' || part)::regclass AND conname = 'day_closed') THEN
    EXECUTE format('ALTER TABLE audit.%I ADD CONSTRAINT day_closed CHECK (false) NOT VALID', part);
  END IF;
END $$;

-- Drops a day only if it is closed, sealed, exported and older than the retention floor.
-- The caller cannot shorten the floor. lock_timeout keeps a long reader from stalling every insert behind this.
CREATE FUNCTION audit.drop_day(d date) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC' SET lock_timeout = '200ms' AS $$
DECLARE part text := 'events_' || to_char(d, 'YYYYMMDD');
BEGIN
  IF (d + 1)::timestamptz + (SELECT min_retention FROM audit.settings) > clock_timestamp() THEN
    RAISE EXCEPTION 'day % is inside the minimum retention', d;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = ('audit.' || part)::regclass AND conname = 'day_closed') THEN
    RAISE EXCEPTION 'day % is not closed', d;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM audit.exports e WHERE e.day = d) THEN
    RAISE EXCEPTION 'day % is not sealed and exported', d;
  END IF;
  INSERT INTO audit.dropped (day, dropped_by) VALUES (d, session_user);
  -- Its checkpoints are in the export, and the signed seal says which numbers they had. db_time cannot be set by the
  -- application role, so it cannot move a checkpoint to an older day.
  DELETE FROM audit.checkpoints WHERE db_time >= d::timestamptz AND db_time < (d + 1)::timestamptz;
  EXECUTE format('ALTER TABLE audit.events DETACH PARTITION audit.%I', part);
  EXECUTE format('DROP TABLE audit.%I', part);
END $$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA audit FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE gatehouse_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

GRANT USAGE ON SCHEMA audit TO gatehouse_app, gatehouse_retention;
GRANT SELECT ON ALL TABLES IN SCHEMA audit TO gatehouse_app, gatehouse_retention;
GRANT INSERT (replica, boot_id, lane, genesis) ON audit.writers TO gatehouse_app;
GRANT INSERT (logged_at, writer_id, seq, event_id, occurred_at, request_id, trace_id, project_id, person_id, agent_id,
  token_id, source_ip, action, tool, resource, decision, reason, policy_version, status, bytes_in, bytes_out,
  duration_us, detail, hash_version, hash) ON audit.events TO gatehouse_app;      -- every column but db_time
GRANT INSERT (checkpoint_no, body, key_id, signature) ON audit.checkpoints TO gatehouse_app;
GRANT INSERT (day, body, key_id, signature) ON audit.seals TO gatehouse_app;
GRANT INSERT, UPDATE ON audit.streams, audit.cursors TO gatehouse_app;
GRANT INSERT (day, seal_no, location, sha256) ON audit.exports TO gatehouse_retention;
GRANT EXECUTE ON FUNCTION audit.ensure_partitions(date, int) TO gatehouse_app;
GRANT EXECUTE ON FUNCTION audit.close_day(date), audit.drop_day(date) TO gatehouse_retention;
