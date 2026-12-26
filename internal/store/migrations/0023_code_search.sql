-- What the code store needs to find versions: indexes that look for a text and for the collections of the caller at once.

-- Without the collection, a search for a piece of code reads the code of everybody before it leaves out what the caller may not see. The answer would be
-- right, and the time that it takes would tell how often the piece is in the code of others.
DROP INDEX code.versions_trigrams;
-- In the collation "C" a comparison without regard to capitals looks at one sign after the other. In any other it first makes small letters of all of the code.
CREATE INDEX versions_trigrams ON code.versions USING gin (collection_id, code COLLATE "C" ext.gin_trgm_ops) WHERE current;
CREATE INDEX versions_names    ON code.versions USING gin (name ext.gin_trgm_ops) WHERE current;
DROP INDEX code.versions_name;

ALTER TABLE code.versions ADD COLUMN kind text GENERATED ALWAYS AS (manifest ->> 'kind') STORED; -- for the search, which reads no other table

-- The words of the search are computed again when the program has learned to split them better. That changes nothing that a snapshot has.
CREATE FUNCTION code.versions_updated() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM touched n JOIN before o ON o.id = n.id
     WHERE (n.status IN ('published', 'deprecated', 'revoked') OR o.status IN ('published', 'deprecated', 'revoked'))
       AND (n.status, n.current, n.code, n.manifest::text, n.content_hash, n.signature, n.signing_key)
           IS DISTINCT FROM (o.status, o.current, o.code, o.manifest::text, o.content_hash, o.signature, o.signing_key)) THEN
    UPDATE ops.state SET version = version + 1, change_id = gen_random_uuid();
    PERFORM pg_notify('gatehouse_state', '');
  END IF;
  RETURN NULL;
END $$;
DROP TRIGGER watch_update ON code.versions;
CREATE TRIGGER watch_update AFTER UPDATE ON code.versions REFERENCING OLD TABLE AS before NEW TABLE AS touched FOR EACH STATEMENT
  EXECUTE FUNCTION code.versions_updated();
