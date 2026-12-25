-- Everything of one request: how something ended that has begun, and the link from an event to the others of its request. Without the index each
-- of these questions reads the log from its end to its beginning.
--
-- As in 0011, the index is made on the days that are still empty: on a day with events it would block every writer until it is finished. On older
-- days a page of the log takes longer: for each start on it, the events of the two hours after it are read.
CREATE INDEX events_request ON ONLY audit.events (request_id);
DO $$
DECLARE part regclass; used boolean; made text;
BEGIN
  FOR part IN SELECT inhrelid::regclass FROM pg_inherits WHERE inhparent = 'audit.events'::regclass ORDER BY 1 LOOP
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %s)', part) INTO used;
    CONTINUE WHEN used;
    made := (SELECT relname FROM pg_class WHERE oid = part) || '_request';
    EXECUTE format('CREATE INDEX %I ON %s (request_id)', made, part);
    EXECUTE format('ALTER INDEX audit.events_request ATTACH PARTITION audit.%I', made);
  END LOOP;
END $$;
