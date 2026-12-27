-- Which history of the database Gatehouse has worked with. PostgreSQL gives a server a new timeline when a standby takes over and when a backup is
-- restored, and a copy that was loaded into another server has another system identifier. A copy that was loaded into the same server has neither, but its
-- database or its tables are new ones with other numbers. Either way, commits can be missing: a token that was revoked works again, and nothing in the database says so. So the gateways compare. seen_at moves on every few seconds, and only while the
-- histories agree: how far it lies back afterwards says how much is gone.
CREATE TABLE ops.lineage (
  one        boolean     PRIMARY KEY DEFAULT true CHECK (one),
  system_id  text        NOT NULL CHECK (length(system_id) BETWEEN 1 AND 40),
  timeline   bigint      NOT NULL,
  seen_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
  -- set: commits were lost, and nobody has said yet that everything is in order again
  doubt      text        CHECK (length(doubt) BETWEEN 1 AND 500),
  doubt_at   timestamptz,
  CHECK ((doubt IS NULL) = (doubt_at IS NULL))
);

-- system_id is the identifier of the server, a dot, and which database and which table there this is. A standby and a backup of the disk have the same numbers.
-- It fails on a standby, which has no history of its own.
CREATE FUNCTION ops.lineage_now(OUT system_id text, OUT timeline bigint)
LANGUAGE sql VOLATILE SET search_path = pg_catalog, pg_temp AS $$
  SELECT (SELECT c.system_identifier::text FROM pg_control_system() c) || '.' ||
      left(md5((SELECT d.oid::text FROM pg_database d WHERE d.datname = current_database()) || ' ' || 'ops.lineage'::regclass::oid::text), 8),
    ('x' || left(pg_walfile_name(pg_current_wal_insert_lsn()), 8))::bit(32)::bigint
$$;
INSERT INTO ops.lineage (system_id, timeline) SELECT n.system_id, n.timeline FROM ops.lineage_now() n;
GRANT SELECT, UPDATE ON ops.lineage TO gatehouse_app;
GRANT EXECUTE ON FUNCTION ops.lineage_now() TO gatehouse_app;

-- How many standbys are connected, and how many bytes of the log of the server the slowest one still has to apply. PostgreSQL shows that only to members of
-- pg_read_all_stats, which roles.sql gives to gatehouse_owner. Without it both are NULL.
CREATE FUNCTION ops.standbys(OUT connected bigint, OUT behind bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN r.may THEN count(s.pid) END, CASE WHEN r.may THEN max(greatest(pg_wal_lsn_diff(pg_current_wal_lsn(), coalesce(s.replay_lsn, '0/0')), 0)) FILTER (WHERE s.pid IS NOT NULL)::bigint END
  FROM (SELECT pg_has_role(current_user, 'pg_read_all_stats', 'USAGE') AS may) r
  LEFT JOIN pg_stat_replication s ON s.state IN ('streaming', 'catchup') AND s.application_name <> 'pg_basebackup'
  GROUP BY r.may
$$;
REVOKE EXECUTE ON FUNCTION ops.standbys() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ops.standbys() TO gatehouse_app;

-- The newest checkpoint that `gatehouse audit retention` has written to a file outside of the database. The login of the gateway can read it only.
CREATE TABLE audit.copies (
  one           boolean     PRIMARY KEY DEFAULT true CHECK (one),
  checkpoint_no bigint      NOT NULL,
  stored_at     timestamptz NOT NULL,  -- when that checkpoint was stored here
  copied_at     timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION audit.copied(no bigint, stored timestamptz) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO audit.copies (checkpoint_no, stored_at) VALUES (no, least(stored, clock_timestamp()))
  ON CONFLICT (one) DO UPDATE SET checkpoint_no = excluded.checkpoint_no, stored_at = excluded.stored_at, copied_at = clock_timestamp()
$$;
GRANT SELECT ON audit.copies TO gatehouse_app, gatehouse_retention;
GRANT EXECUTE ON FUNCTION audit.copied(bigint, timestamptz) TO gatehouse_retention;

-- After a restore the numbers of chains would be given a second time, and in a copy outside two chains would have the same number. It leaves out
-- those up to "above". The distance is bounded, so that nobody uses up all numbers with it.
CREATE FUNCTION audit.skip_chains(above bigint) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE s regclass := pg_get_serial_sequence('audit.writers', 'writer_id'); newest bigint;
BEGIN
  EXECUTE format('SELECT last_value FROM %s', s) INTO newest;
  IF above > newest + 1000000 THEN
    RAISE EXCEPTION 'chain % is too far away', above;
  END IF;
  IF above > newest THEN
    PERFORM setval(s, above);
  END IF;
END $$;
GRANT EXECUTE ON FUNCTION audit.skip_chains(bigint) TO gatehouse_app;
