-- What the service for stored code needs beyond 0007: revisions as for every other thing (0012), everybody who has written a version, who did what with
-- it, and stored test cases. The life cycle is written down in internal/codestore/lifecycle.go. Here is the part of it that has to hold even when the
-- program is wrong.

ALTER TABLE code.collections
  ADD COLUMN revision   integer     NOT NULL DEFAULT 1,
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN updated_by uuid        REFERENCES iam.users ON DELETE SET NULL;
CREATE INDEX collections_project ON code.collections (project_id, slug);
CREATE INDEX collections_search  ON code.collections USING gin (name ext.gin_trgm_ops, slug ext.gin_trgm_ops);

-- The search filters by versions.collection_id, so that has to be the collection of the item.
ALTER TABLE code.items ADD CONSTRAINT items_collection UNIQUE (id, collection_id);

ALTER TABLE code.versions
  ADD COLUMN revision    integer NOT NULL DEFAULT 1, -- moves with every save and every change of the state
  ADD COLUMN based_on    integer,                    -- the number of the version that this one was begun from
  ADD COLUMN title       text    GENERATED ALWAYS AS (coalesce(manifest ->> 'title', '')) STORED,       -- for lists, which do not read manifests
  ADD COLUMN description text    GENERATED ALWAYS AS (coalesce(manifest ->> 'description', '')) STORED,
  ADD COLUMN words_cut   boolean NOT NULL DEFAULT false, -- the code has more words than an index entry can hold: the search knows only the first ones
  ADD CONSTRAINT versions_item  FOREIGN KEY (item_id, collection_id) REFERENCES code.items (id, collection_id) ON DELETE CASCADE,
  ADD CONSTRAINT versions_based FOREIGN KEY (item_id, based_on) REFERENCES code.versions (item_id, number),
  ADD CONSTRAINT versions_signed  CHECK (status NOT IN ('published', 'deprecated') OR signature IS NOT NULL AND signing_key IS NOT NULL),
  ADD CONSTRAINT versions_current CHECK (NOT current OR status IN ('published', 'deprecated'));
CREATE INDEX versions_review     ON code.versions (submitted_at, id) WHERE status = 'review';
CREATE INDEX versions_collection ON code.versions (collection_id, status);

-- Everybody who has saved a version. None of them can approve it. author_id is only the one who began it.
CREATE TABLE code.authors (
  version_id uuid        NOT NULL REFERENCES code.versions ON DELETE CASCADE,
  user_id    uuid        NOT NULL REFERENCES iam.users ON DELETE CASCADE,
  since      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (version_id, user_id)
);
CREATE INDEX authors_user ON code.authors (user_id);

-- Who did what with a version. It takes the place of code.reviews, into which nothing has ever written, and nobody can change it.
DROP TABLE code.reviews;
CREATE TABLE code.history (
  id           uuid        PRIMARY KEY DEFAULT uuidv7(),
  version_id   uuid        NOT NULL REFERENCES code.versions ON DELETE CASCADE,
  step         text        NOT NULL CHECK (step IN ('submit', 'withdraw', 'comment', 'approve', 'reject', 'publish', 'make_current', 'deprecate', 'undeprecate', 'revoke', 'sign_again')),
  user_id      uuid        REFERENCES iam.users ON DELETE SET NULL,
  content_hash bytea       NOT NULL CHECK (length(content_hash) = 32), -- of the version at that moment: an approval counts for nothing else
  comment      text        NOT NULL DEFAULT '' CHECK (length(comment) <= 10000),
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX history_version ON code.history (version_id, created_at);
CREATE INDEX history_user    ON code.history (user_id);

-- What a version loads, directly or through others, from the moment when it is submitted. The manifest has the same and is what counts; this is for the
-- questions which versions load a module, and whose text goes with a version.
CREATE TABLE code.loads (
  version_id uuid    NOT NULL REFERENCES code.versions ON DELETE CASCADE,
  item_id    uuid    NOT NULL REFERENCES code.items ON DELETE CASCADE, -- the module
  number     integer NOT NULL,
  PRIMARY KEY (version_id, item_id)
);
CREATE INDEX loads_module ON code.loads (item_id, number);

-- Those whose text goes with a version: its authors, and the authors of every module that it loads and that nobody else has approved. A collection can
-- do without reviews, and its modules must not be a way around the review of another one.
CREATE VIEW code.writers WITH (security_invoker) AS
SELECT a.version_id, a.user_id, NULL::uuid AS module FROM code.authors a
UNION ALL
SELECT l.version_id, a.user_id, m.id
FROM code.loads l
JOIN code.versions m ON m.item_id = l.item_id AND m.number = l.number
JOIN code.authors a ON a.version_id = m.id
WHERE NOT EXISTS (SELECT 1 FROM code.history h WHERE h.version_id = m.id AND h.step = 'approve' AND h.content_hash = m.content_hash
  AND NOT EXISTS (SELECT 1 FROM code.authors o WHERE o.version_id = m.id AND o.user_id = h.user_id));

-- The approvals that count: of the very content that the version has now, by somebody who has written nothing of it.
CREATE VIEW code.approvals WITH (security_invoker) AS
SELECT DISTINCT h.version_id, h.user_id FROM code.history h
JOIN code.versions v ON v.id = h.version_id AND v.content_hash = h.content_hash
WHERE h.step = 'approve' AND NOT EXISTS (SELECT 1 FROM code.writers w WHERE w.version_id = h.version_id AND w.user_id = h.user_id);

CREATE FUNCTION code.keep_history() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE v code.versions;
BEGIN
  SELECT * INTO v FROM code.versions WHERE id = NEW.version_id FOR UPDATE;
  IF NEW.content_hash IS DISTINCT FROM v.content_hash THEN
    RAISE EXCEPTION 'version % has another content', v.id USING ERRCODE = 'restrict_violation';
  END IF;
  IF NEW.step = 'approve' AND (v.status <> 'review' OR NEW.user_id IS NULL
     OR EXISTS (SELECT 1 FROM code.writers w WHERE w.version_id = v.id AND w.user_id = NEW.user_id)) THEN
    RAISE EXCEPTION 'version % cannot be approved by this person', v.id USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER keep_history BEFORE INSERT ON code.history FOR EACH ROW EXECUTE FUNCTION code.keep_history();

-- What was revoked, for ever. The program can read this and not change it, so a version does not come back as a new row with its old signature either.
CREATE TABLE code.revoked (
  content_hash bytea       PRIMARY KEY CHECK (length(content_hash) = 32),
  version_id   uuid        NOT NULL, -- not a reference: the line stays, whatever becomes of the version
  revoked_at   timestamptz NOT NULL DEFAULT now()
);
CREATE FUNCTION code.remember_revoked() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  INSERT INTO code.revoked (content_hash, version_id) VALUES (NEW.content_hash, NEW.id) ON CONFLICT DO NOTHING;
  RETURN NULL;
END $$;
CREATE TRIGGER remember_revoked AFTER UPDATE ON code.versions FOR EACH ROW WHEN (NEW.status = 'revoked' AND OLD.status <> 'revoked')
  EXECUTE FUNCTION code.remember_revoked();

-- The steps that there are, and the review: a version of a collection that wants one is not published without the approval of its very content.
CREATE OR REPLACE FUNCTION code.keep_version() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.status <> 'draft' THEN
      RAISE EXCEPTION 'version % is not a draft and cannot be deleted', OLD.id USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN OLD;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'draft' THEN
      RAISE EXCEPTION 'a version begins as a draft' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.status <> 'draft' AND (NEW.code IS DISTINCT FROM OLD.code OR NEW.manifest::text IS DISTINCT FROM OLD.manifest::text
     OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.author_id IS DISTINCT FROM OLD.author_id AND NEW.author_id IS NOT NULL)
     OR NEW.item_id <> OLD.item_id OR NEW.collection_id <> OLD.collection_id OR NEW.number <> OLD.number
     OR OLD.published_at IS NOT NULL AND NEW.published_at IS DISTINCT FROM OLD.published_at THEN
    RAISE EXCEPTION 'version % is not a draft and cannot be changed', OLD.id USING ERRCODE = 'restrict_violation';
  END IF;
  IF NEW.status <> OLD.status AND (OLD.status, NEW.status) NOT IN (
     ('draft', 'review'), ('review', 'draft'), ('review', 'rejected'), ('review', 'published'),
     ('published', 'deprecated'), ('deprecated', 'published'), ('published', 'revoked'), ('deprecated', 'revoked')) THEN
    RAISE EXCEPTION 'version % cannot go from % to %', OLD.id, OLD.status, NEW.status USING ERRCODE = 'restrict_violation';
  END IF;
  IF OLD.status = 'review' AND NEW.status = 'published'
     AND (SELECT c.require_review FROM code.collections c WHERE c.id = NEW.collection_id)
     AND NOT EXISTS (SELECT 1 FROM code.approvals a WHERE a.version_id = NEW.id) THEN
    RAISE EXCEPTION 'version % has no approval', OLD.id USING ERRCODE = 'restrict_violation';
  END IF;
  IF NEW.status <> OLD.status AND NEW.status = 'published' AND EXISTS (SELECT 1 FROM code.revoked r WHERE r.content_hash = NEW.content_hash) THEN
    RAISE EXCEPTION 'version % has the content of a version that was revoked', OLD.id USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER keep_version ON code.versions;
CREATE TRIGGER keep_version BEFORE INSERT OR UPDATE OR DELETE ON code.versions FOR EACH ROW EXECUTE FUNCTION code.keep_version();

-- Test cases belong to an item and not to a version: the next version has to pass them as well.
CREATE TABLE code.tests (
  id         uuid        PRIMARY KEY DEFAULT uuidv7(),
  item_id    uuid        NOT NULL REFERENCES code.items ON DELETE CASCADE,
  name       text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  input      json        NOT NULL,
  answers    json        NOT NULL DEFAULT '[]',  -- what each call of a capability gets instead of the real answer
  store      json        NOT NULL DEFAULT '{}',  -- what the kv store has when the test begins
  expect     json,                               -- the output. NULL: it is enough that the run ends without an error
  revision   integer     NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid        REFERENCES iam.users ON DELETE SET NULL,
  -- What became of the last run, for those who review: the content hash of the version, and why it failed (empty: it passed). NULL: it has not run since
  -- it was changed.
  ran_hash   bytea       CHECK (length(ran_hash) = 32),
  ran_at     timestamptz,
  ran_failed text        NOT NULL DEFAULT '' CHECK (length(ran_failed) <= 2000),
  CHECK ((ran_hash IS NULL) = (ran_at IS NULL)),
  UNIQUE (item_id, name),
  CHECK (octet_length(input::text) + octet_length(answers::text) + octet_length(store::text) + coalesce(octet_length(expect::text), 0) <= 1048576)
);

ALTER TABLE code.kv ADD COLUMN bytes integer NOT NULL DEFAULT 0 CHECK (bytes BETWEEN 0 AND 262144); -- of key and value
CREATE INDEX kv_expiry ON code.kv (expires_at) WHERE expires_at IS NOT NULL;

GRANT SELECT ON code.writers, code.approvals, code.revoked TO gatehouse_app;
GRANT SELECT, INSERT ON code.authors, code.history TO gatehouse_app;
GRANT SELECT, INSERT, DELETE ON code.loads TO gatehouse_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON code.tests TO gatehouse_app;

-- An app of an agent that searches for its tools needs the search. It shows only what its caller may use, and tool_invoke gives nobody a tool: the
-- policy is asked about the one that is really called.
UPDATE policy.roles SET description = 'Connects, asks who it is (the tool whoami) and searches for the tools that it may use. The least that an app needs.',
  grants = '[{"action": "tool:call", "resource": "tool/whoami"}, {"action": "tool:call", "resource": "tool/tool_search"}, {"action": "tool:call", "resource": "tool/tool_describe"}, {"action": "tool:call", "resource": "tool/tool_invoke"}]'
  WHERE built_in AND name = 'connect';
