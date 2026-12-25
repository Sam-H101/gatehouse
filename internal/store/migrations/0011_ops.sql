-- What administrators look at: figures about calls, values for the filters of the audit log, and long tasks that must not run twice.
-- All of it is made from the audit log and could be made again. The application role can change it, so it proves nothing: the log does.

-- Calls by the hour, tool, result and how long they took. audit.events is far too large to be counted for a page.
CREATE TABLE ops.call_hours (
  hour   timestamptz NOT NULL,
  tool   text        NOT NULL,  -- '' for denied calls: a caller can make up the name of a tool, and each would be a row here
  result text        NOT NULL CHECK (result IN ('ok', 'failed', 'refused', 'denied')),
  took   smallint    NOT NULL,  -- up to 100 microseconds * 2^(took/4)
  calls  bigint      NOT NULL,
  PRIMARY KEY (hour, tool, result, took)
);

-- How far each chain was counted. It moves in the transaction that adds to call_hours, so every event counts once.
CREATE TABLE ops.usage_cursors (
  writer_id bigint      PRIMARY KEY,
  seq       bigint      NOT NULL,
  moved_at  timestamptz NOT NULL
);
CREATE TABLE ops.usage_state (
  one   boolean     PRIMARY KEY DEFAULT true CHECK (one),
  as_of timestamptz NOT NULL DEFAULT '-infinity'  -- everything that was stored then has been counted
);
INSERT INTO ops.usage_state DEFAULT VALUES;

-- The actions and tools that occur in the log, by project, for the lists of its filters.
CREATE TABLE ops.audit_values (
  kind       text NOT NULL CHECK (kind IN ('action', 'tool')),
  value      text NOT NULL,
  project_id uuid NOT NULL,  -- zeros: no project. No foreign key: the log outlives a project
  seen       date NOT NULL,
  PRIMARY KEY (kind, value, project_id)
);

-- Tasks of which one runs at a time in the whole installation. A lease and not a lock of the session: the task can hold it for
-- half an hour without keeping a transaction open, and a replica that dies loses it.
CREATE TABLE ops.leases (
  name         text        PRIMARY KEY CHECK (length(name) <= 200),
  holder       uuid        NOT NULL,
  leased_until timestamptz NOT NULL,
  started_at   timestamptz NOT NULL,
  started_by   uuid,        -- the person
  state        jsonb,       -- how far it is
  result       jsonb        -- what came out of the last run that finished
);
GRANT SELECT, INSERT, UPDATE, DELETE ON ops.call_hours, ops.usage_cursors, ops.usage_state, ops.audit_values, ops.leases TO gatehouse_app;

-- The log of one project. The index is made on the days that are still empty: on a day with events it would block every writer until it is
-- finished. Older days are read without it.
CREATE INDEX events_project ON ONLY audit.events (project_id, logged_at DESC) WHERE project_id IS NOT NULL;
DO $$
DECLARE part regclass; used boolean; made text;
BEGIN
  FOR part IN SELECT inhrelid::regclass FROM pg_inherits WHERE inhparent = 'audit.events'::regclass ORDER BY 1 LOOP
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %s)', part) INTO used;
    CONTINUE WHEN used;
    made := (SELECT relname FROM pg_class WHERE oid = part) || '_project';
    EXECUTE format('CREATE INDEX %I ON %s (project_id, logged_at DESC) WHERE project_id IS NOT NULL', made, part);
    EXECUTE format('ALTER INDEX audit.events_project ATTACH PARTITION audit.%I', made);
  END LOOP;
END $$;

-- Checkpoints that signed an alarm. There should be none.
CREATE INDEX checkpoints_alarms ON audit.checkpoints (id) WHERE position('"alarms":[' IN body) > 0;

-- Until now the application role could set every column of the event stream's tables. Whoever took over a gateway could say that a stream
-- begins in the future, or that a new chain is finished, and the receiver had no way to notice it. The functions below allow what a
-- streamer does and nothing else. What remains: the holder of the lease can skip events that are stored. The receiver sees that, because
-- the numbers of a chain then have a gap, and the next signed checkpoint names the head of every chain.
--
-- A replica of the version before cannot send any more once this has run. Its events stay in the log, and the first new replica sends them.
REVOKE INSERT, UPDATE ON audit.streams, audit.cursors FROM gatehouse_app;

-- Takes or renews the lease and returns since when the stream exists. NULL: another replica holds it.
CREATE FUNCTION audit.lease_stream(stream text, who uuid, seconds float8) RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE began timestamptz;
BEGIN
  IF seconds NOT BETWEEN 1 AND 300 THEN
    RAISE EXCEPTION 'a lease lasts 1 to 300 seconds';
  END IF;
  INSERT INTO audit.streams AS s (name, holder, leased_until) VALUES (stream, who, clock_timestamp() + make_interval(secs => seconds))
  ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, leased_until = excluded.leased_until
  WHERE s.holder = excluded.holder OR s.leased_until < clock_timestamp()
  RETURNING s.since INTO began;
  RETURN began;
END $$;

CREATE FUNCTION audit.release_stream(stream text, who uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE audit.streams SET leased_until = '-infinity' WHERE name = stream AND holder = who;
$$;

-- Notes what the receiver has. chains[i] was sent up to seqs[i]; chain 0 stands for the checkpoints, by their id. ended[i] says that
-- nothing more will come. false: who does not hold the lease, and then nothing moves, or events would be skipped.
CREATE FUNCTION audit.move_cursors(stream text, who uuid, chains bigint[], seqs bigint[], ended boolean[]) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE wrong bigint;
BEGIN
  PERFORM 1 FROM audit.streams WHERE name = stream AND holder = who AND leased_until > clock_timestamp() FOR UPDATE;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  -- All events of a chain lie in the UTC day of its start, give or take the difference of two clocks. The limits leave out the other days.
  SELECT m.chain INTO wrong FROM unnest(chains, seqs, ended) m(chain, seq, ended)
    LEFT JOIN audit.cursors c ON c.stream = move_cursors.stream AND c.writer_id = m.chain
    LEFT JOIN audit.writers w ON w.writer_id = m.chain
  WHERE m.chain IS NULL OR m.seq IS NULL OR m.ended IS NULL OR m.seq < 0 OR m.chain <> 0 AND w.writer_id IS NULL
    OR m.seq > coalesce(c.seq, 0) AND NOT CASE WHEN m.chain = 0 THEN EXISTS (SELECT 1 FROM audit.checkpoints p WHERE p.id = m.seq)
      ELSE EXISTS (SELECT 1 FROM audit.events e WHERE e.writer_id = m.chain AND e.seq = m.seq
        AND e.logged_at >= w.started_at - interval '24 hours' AND e.logged_at < w.started_at + interval '48 hours') END
    OR m.ended AND (m.chain = 0 OR w.started_at >= clock_timestamp() - interval '72 hours'
      OR EXISTS (SELECT 1 FROM audit.events e WHERE e.writer_id = m.chain AND e.seq > m.seq
        AND e.logged_at >= greatest(w.started_at - interval '24 hours', (SELECT s.since FROM audit.streams s WHERE s.name = move_cursors.stream))
        AND e.logged_at < w.started_at + interval '48 hours'))
  LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'the cursor of chain % does not fit the log', wrong;
  END IF;
  INSERT INTO audit.cursors AS c (stream, writer_id, seq, finished)
  SELECT move_cursors.stream, m.chain, m.seq, m.ended FROM unnest(chains, seqs, ended) m(chain, seq, ended)
  ON CONFLICT ON CONSTRAINT cursors_pkey DO UPDATE SET seq = excluded.seq, finished = excluded.finished, moved_at = clock_timestamp()
  WHERE excluded.seq >= c.seq;
  RETURN true;
END $$;

GRANT EXECUTE ON FUNCTION audit.lease_stream(text, uuid, float8), audit.release_stream(text, uuid),
  audit.move_cursors(text, uuid, bigint[], bigint[], boolean[]) TO gatehouse_app;
