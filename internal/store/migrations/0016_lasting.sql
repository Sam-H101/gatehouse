-- Whether the person agreed that the client stays connected, which the consent page says in a line of its own. An administrator can let a client
-- stay connected later. Without a note of what the person has read, it got refresh tokens then from people who had allowed it for a short time.
--
-- Nobody knows any more what the page said to those who agreed before, so they are asked once more at their next sign-in. What they are using
-- now goes on.
ALTER TABLE oauth.consents ADD COLUMN lasting boolean NOT NULL DEFAULT false;

-- Whoever ends grants tells every replica, and that locks the one row of ops.state. A change of a person or a client has that lock already when it
-- comes to the grants. A client that revoked its own token had the grant first and wanted the row then, and when both happened at once, they waited
-- for each other. With this function everybody takes the row first.
CREATE FUNCTION ops.hold_state() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM 1 FROM ops.state FOR NO KEY UPDATE;
END $$;
GRANT EXECUTE ON FUNCTION ops.hold_state() TO gatehouse_app;
