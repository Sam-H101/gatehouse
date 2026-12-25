CREATE SCHEMA code;
GRANT USAGE ON SCHEMA code TO gatehouse_app;

CREATE TABLE code.collections (
  id             uuid        PRIMARY KEY DEFAULT uuidv7(),
  project_id     uuid        NOT NULL REFERENCES policy.projects ON DELETE RESTRICT,
  slug           text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z][a-z0-9]{0,23}$' AND slug NOT IN ('api', 'code', 'files', 'repo', 'tool', 'whoami')),
  name           text        NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  description    text        NOT NULL DEFAULT '',
  require_review boolean     NOT NULL DEFAULT true,  -- publishing needs somebody other than the author
  created_at     timestamptz NOT NULL DEFAULT now()
);
-- A tool is offered to assistants as <collection>_<item>.
CREATE TABLE code.items (
  id            uuid        PRIMARY KEY DEFAULT uuidv7(),
  collection_id uuid        NOT NULL REFERENCES code.collections ON DELETE RESTRICT,
  slug          text        NOT NULL CHECK (slug ~ '^[a-z][a-z0-9_]{0,37}$'),
  kind          text        NOT NULL CHECK (kind IN ('tool', 'module', 'prompt', 'document')),
  created_by    uuid        REFERENCES iam.users ON DELETE SET NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (collection_id, slug)
);
-- Code and manifest of a version never change once it left the draft state (the trigger below sees to that).
CREATE TABLE code.versions (
  id            uuid        PRIMARY KEY DEFAULT uuidv7(),
  item_id       uuid        NOT NULL REFERENCES code.items ON DELETE CASCADE,
  collection_id uuid        NOT NULL REFERENCES code.collections ON DELETE RESTRICT,
  number        integer     NOT NULL CHECK (number > 0),
  status        text        NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'review', 'published', 'deprecated', 'revoked', 'rejected')),
  current       boolean     NOT NULL DEFAULT false,  -- the published version that callers get
  name          text        NOT NULL,                -- copy of the item's slug, for the search index
  code          text        NOT NULL CHECK (octet_length(code) <= 262144),
  manifest      json        NOT NULL,                -- json, not jsonb: the signature covers these bytes
  content_hash  bytea       NOT NULL CHECK (length(content_hash) = 32),
  signature     bytea,
  signing_key   text,
  author_id     uuid        REFERENCES iam.users ON DELETE SET NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  submitted_at  timestamptz,
  published_at  timestamptz,
  words         tsvector    NOT NULL DEFAULT ''::tsvector,
  words_version smallint    NOT NULL DEFAULT 0,
  UNIQUE (item_id, number)
);
CREATE UNIQUE INDEX versions_one_current ON code.versions (item_id) WHERE current;
CREATE UNIQUE INDEX versions_one_open ON code.versions (item_id) WHERE status IN ('draft', 'review');
CREATE INDEX versions_words ON code.versions USING gin (collection_id, words) WHERE current;
CREATE INDEX versions_trigrams ON code.versions USING gin (code ext.gin_trgm_ops) WHERE current;
CREATE INDEX versions_name ON code.versions (lower(name)) WHERE current;

CREATE FUNCTION code.keep_version() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF OLD.status <> 'draft' AND (NEW.code IS DISTINCT FROM OLD.code OR NEW.manifest::text IS DISTINCT FROM OLD.manifest::text
     OR NEW.content_hash IS DISTINCT FROM OLD.content_hash OR NEW.item_id <> OLD.item_id OR NEW.number <> OLD.number
     OR NEW.author_id IS DISTINCT FROM OLD.author_id AND NEW.author_id IS NOT NULL) THEN
    RAISE EXCEPTION 'version % is not a draft and cannot be changed', OLD.id USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER keep_version BEFORE UPDATE ON code.versions FOR EACH ROW EXECUTE FUNCTION code.keep_version();

CREATE TABLE code.reviews (
  id          uuid        PRIMARY KEY DEFAULT uuidv7(),
  version_id  uuid        NOT NULL REFERENCES code.versions ON DELETE CASCADE,
  reviewer_id uuid        REFERENCES iam.users ON DELETE SET NULL,
  decision    text        NOT NULL CHECK (decision IN ('approve', 'reject', 'comment')),
  comment     text        NOT NULL DEFAULT '' CHECK (length(comment) <= 10000),
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX reviews_version ON code.reviews (version_id);

-- The kv capability of stored tools: a small store per collection.
CREATE TABLE code.kv (
  collection_id uuid        NOT NULL REFERENCES code.collections ON DELETE CASCADE,
  key           text        NOT NULL CHECK (length(key) BETWEEN 1 AND 200),
  value         json        NOT NULL,
  updated_at    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz,
  PRIMARY KEY (collection_id, key)
);

-- Drafts change with every save and are not in the snapshot, so versions have their own trigger function.
CREATE FUNCTION code.versions_changed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM touched WHERE status IN ('published', 'deprecated', 'revoked')) THEN
    UPDATE ops.state SET version = version + 1, change_id = gen_random_uuid();
    PERFORM pg_notify('gatehouse_state', '');
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER watch_insert AFTER INSERT ON code.versions REFERENCING NEW TABLE AS touched FOR EACH STATEMENT EXECUTE FUNCTION code.versions_changed();
CREATE TRIGGER watch_update AFTER UPDATE ON code.versions REFERENCING NEW TABLE AS touched FOR EACH STATEMENT EXECUTE FUNCTION code.versions_changed();
CREATE TRIGGER watch_delete AFTER DELETE ON code.versions REFERENCING OLD TABLE AS touched FOR EACH STATEMENT EXECUTE FUNCTION code.versions_changed();
SELECT ops.watch('code.collections'), ops.watch('code.items');

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA code TO gatehouse_app;
