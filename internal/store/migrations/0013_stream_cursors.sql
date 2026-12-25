-- The same function as before with another way to look at the events of a chain. With both ends of the time of a chain in the question, the
-- planner took the index of the time for the cheaper one and read a whole day of the log for every chain that had come to its end. On a busy
-- log that took longer than a turn of the stream may, so the turn failed and the stream stood still. Now the question names the beginning
-- only, which leaves out the days before it, and asks for the first event in the order of the primary key.
CREATE OR REPLACE FUNCTION audit.move_cursors(stream text, who uuid, chains bigint[], seqs bigint[], ended boolean[]) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE wrong bigint;
BEGIN
  PERFORM 1 FROM audit.streams WHERE name = stream AND holder = who AND leased_until > clock_timestamp() FOR UPDATE;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  SELECT m.chain INTO wrong FROM unnest(chains, seqs, ended) m(chain, seq, ended)
    LEFT JOIN audit.cursors c ON c.stream = move_cursors.stream AND c.writer_id = m.chain
    LEFT JOIN audit.writers w ON w.writer_id = m.chain
  WHERE m.chain IS NULL OR m.seq IS NULL OR m.ended IS NULL OR m.seq < 0 OR m.chain <> 0 AND w.writer_id IS NULL
    OR m.seq > coalesce(c.seq, 0) AND NOT CASE WHEN m.chain = 0 THEN EXISTS (SELECT 1 FROM audit.checkpoints p WHERE p.id = m.seq)
      ELSE (SELECT true FROM audit.events e WHERE e.writer_id = m.chain AND e.seq = m.seq AND e.logged_at >= w.started_at - interval '24 hours'
        ORDER BY e.seq, e.logged_at LIMIT 1) IS NOT NULL END
    OR m.ended AND (m.chain = 0 OR w.started_at >= clock_timestamp() - interval '72 hours'
      OR (SELECT true FROM audit.events e WHERE e.writer_id = m.chain AND e.seq > m.seq
        AND e.logged_at >= greatest(w.started_at - interval '24 hours', (SELECT s.since FROM audit.streams s WHERE s.name = move_cursors.stream))
        ORDER BY e.seq, e.logged_at LIMIT 1) IS NOT NULL)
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
