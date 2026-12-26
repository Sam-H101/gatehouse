-- name: Collections :many
-- One collection with one, else some of them in the order of their slugs. The caller leaves out what somebody may not see.
SELECT c.id, c.slug, c.name, c.description, c.project_id, p.slug AS project_slug, p.name AS project_name, c.require_review, c.created_at, c.updated_at,
  c.updated_by, u.display_name AS updated_by_name, c.revision
FROM code.collections c
JOIN policy.projects p ON p.id = c.project_id
LEFT JOIN iam.users u ON u.id = c.updated_by
WHERE (@one::text = '' OR c.slug = @one::text) AND c.slug COLLATE "C" > @after::text
  AND (sqlc.narg('project')::uuid IS NULL OR c.project_id = sqlc.narg('project')::uuid)
  AND (@search::text = '' OR strpos(lower(c.name), lower(@search::text)) > 0 OR strpos(c.slug, lower(@search::text)) > 0)
ORDER BY c.slug COLLATE "C" LIMIT @max_rows;

-- name: LockCollection :one
-- Before a change of the collection itself. Every step with a version that depends on the collection waits for it, and the other way round.
SELECT id, revision, require_review FROM code.collections WHERE slug = @slug FOR UPDATE;

-- name: HoldCollection :one
-- The collection stays as it is until the end of the transaction. Whoever locks an item as well does it after this.
SELECT id, require_review FROM code.collections WHERE id = @id FOR SHARE;

-- name: Project :one
SELECT id, slug, name FROM policy.projects WHERE id = @id FOR SHARE;

-- name: InsertCollection :exec
INSERT INTO code.collections (id, project_id, slug, name, description, require_review, updated_by)
VALUES (@id, @project_id, @slug, @name, @description, @require_review, @updated_by);

-- name: UpdateCollection :exec
UPDATE code.collections SET name = @name, description = @description, require_review = @require_review, updated_by = @updated_by, updated_at = now(),
  revision = revision + 1
WHERE id = @id;

-- name: CountItems :one
SELECT count(*) FROM code.items WHERE collection_id = @collection_id;

-- name: DeleteCollection :exec
DELETE FROM code.collections WHERE id = @id;

-- name: Item :one
-- open says whether there is something for those who only read.
SELECT i.id, i.slug, i.kind, i.collection_id, i.created_at, i.created_by, u.display_name AS created_by_name, c.slug AS collection, c.require_review, c.project_id,
  p.slug AS project_slug, p.name AS project_name,
  EXISTS (SELECT 1 FROM code.versions v WHERE v.item_id = i.id AND v.status IN ('published', 'deprecated')) AS open
FROM code.items i
JOIN code.collections c ON c.id = i.collection_id
JOIN policy.projects p ON p.id = c.project_id
LEFT JOIN iam.users u ON u.id = i.created_by
WHERE c.slug = @collection AND i.slug = @item;

-- name: Items :many
-- whole_ are the items of which the caller sees every version, and open_ those of which only published and deprecated ones.
SELECT x.id, x.slug, x.kind, x.created_at, x.created_by, u.display_name AS created_by_name, x.collection, x.project_id, p.slug AS project_slug,
  p.name AS project_name, x.whole
FROM (
  SELECT i.*, c.slug AS collection, c.project_id,
    coalesce(@whole_everything::boolean OR i.collection_id = ANY(@whole_collections::uuid[]) OR i.id = ANY(@whole_items::uuid[]), false)::boolean AS whole,
    coalesce(@open_everything::boolean OR i.collection_id = ANY(@open_collections::uuid[]) OR i.id = ANY(@open_items::uuid[]), false)::boolean AS readable
  FROM code.items i JOIN code.collections c ON c.id = i.collection_id
) x
JOIN policy.projects p ON p.id = x.project_id
LEFT JOIN iam.users u ON u.id = x.created_by
WHERE (x.collection COLLATE "C", x.slug COLLATE "C") > (@after_collection::text, @after_item::text)
  AND (@collection::text = '' OR x.collection = @collection::text) AND (@kind::text = '' OR x.kind = @kind::text)
  AND (x.whole OR x.readable AND EXISTS (SELECT 1 FROM code.versions v WHERE v.item_id = x.id AND v.status IN ('published', 'deprecated')))
  AND (@status::text = '' OR (x.whole OR @status::text IN ('published', 'deprecated'))
    AND EXISTS (SELECT 1 FROM code.versions v WHERE v.item_id = x.id AND v.status = @status::text))
  AND (@search::text = '' OR strpos(x.slug, lower(@search::text)) > 0 OR strpos(x.collection || '_' || x.slug, lower(@search::text)) > 0
    OR EXISTS (SELECT 1 FROM code.versions v WHERE v.item_id = x.id AND (v.current OR x.whole AND v.status IN ('draft', 'review'))
      AND strpos(lower(v.title), lower(@search::text)) > 0))
ORDER BY x.collection COLLATE "C", x.slug COLLATE "C" LIMIT @max_rows;

-- name: Shown :many
-- What a list of items shows of each: the current version, the one that is open for changes, and the newest, also of those that everybody sees.
SELECT v.id, v.item_id, v.number, v.status, v.current, v.title, v.description, v.content_hash, v.created_at, v.author_id, a.display_name AS author_name, v.updated_at,
  v.submitted_at, v.published_at, v.revision
FROM code.versions v LEFT JOIN iam.users a ON a.id = v.author_id
WHERE v.item_id = ANY(@those::uuid[]) AND (v.current OR v.status IN ('draft', 'review')
  OR v.number = (SELECT max(n.number) FROM code.versions n WHERE n.item_id = v.item_id)
  OR v.number = (SELECT max(n.number) FROM code.versions n WHERE n.item_id = v.item_id AND n.status IN ('published', 'deprecated')))
ORDER BY v.item_id, v.number DESC;

-- name: Signed :many
-- What the signature of published versions is about. Lists ask for a few at a time, because a manifest can be long.
SELECT item_id, number, manifest, content_hash, coalesce(signature, '')::bytea AS signature, coalesce(signing_key, '')::text AS signing_key
FROM code.versions WHERE item_id = ANY(@items::uuid[]) AND number = ANY(@numbers::int[]) AND status IN ('published', 'deprecated');

-- name: Versions :many
SELECT v.id, v.item_id, v.number, v.status, v.current, v.title, v.description, v.content_hash, v.created_at, v.author_id, a.display_name AS author_name, v.updated_at,
  v.submitted_at, v.published_at, v.revision
FROM code.versions v LEFT JOIN iam.users a ON a.id = v.author_id
WHERE v.item_id = @item_id AND (@whole::boolean OR v.status IN ('published', 'deprecated')) AND (@before::int = 0 OR v.number < @before::int)
  AND (@search::text = '' OR strpos(lower(v.title), lower(@search::text)) > 0)
ORDER BY v.number DESC LIMIT @max_rows;

-- name: Version :one
-- Number 0 is the current one.
SELECT v.id, v.number, v.status, v.current, v.code, v.manifest, v.content_hash, coalesce(v.signature, '')::bytea AS signature,
  coalesce(v.signing_key, '')::text AS signing_key, v.author_id, a.display_name AS author_name, v.created_at, v.updated_at, v.submitted_at, v.published_at,
  v.revision, v.based_on
FROM code.versions v LEFT JOIN iam.users a ON a.id = v.author_id
WHERE v.item_id = @item_id AND (v.number = @number::int OR @number::int = 0 AND v.current);

-- name: LockItem :one
-- Whoever changes a version has this lock first, so everything that happens with an item happens one after the other.
SELECT id FROM code.items WHERE id = @id FOR NO KEY UPDATE;

-- name: LockVersion :one
SELECT id, number, status, current, content_hash, revision, published_at FROM code.versions WHERE item_id = @item_id AND number = @number FOR UPDATE;

-- name: OpenVersion :one
-- The draft of an item, or its version in review.
SELECT id, number, status, revision FROM code.versions WHERE item_id = @item_id AND status IN ('draft', 'review');

-- name: LastNumber :one
SELECT coalesce(max(number), 0)::int FROM code.versions WHERE item_id = @item_id;

-- name: ActivePerson :one
-- The person stays active until the end of the transaction.
SELECT id FROM iam.users WHERE id = @id AND status = 'active' FOR SHARE;

-- name: InsertItem :exec
INSERT INTO code.items (id, collection_id, slug, kind, created_by) VALUES (@id, @collection_id, @slug, @kind, @created_by);

-- name: DeleteItem :exec
DELETE FROM code.items WHERE id = @id;

-- name: InsertDraft :exec
INSERT INTO code.versions (id, item_id, collection_id, number, name, code, manifest, content_hash, author_id, based_on)
VALUES (@id, @item_id, @collection_id, @number, @name, @code, @manifest, @content_hash, @author_id, @based_on);

-- name: UpdateDraft :exec
UPDATE code.versions SET code = @code, manifest = @manifest, content_hash = @content_hash, updated_at = now(), revision = revision + 1 WHERE id = @id;

-- name: DeleteVersion :exec
DELETE FROM code.versions WHERE id = @id;

-- name: AddAuthor :exec
INSERT INTO code.authors (version_id, user_id) VALUES (@version_id, @user_id) ON CONFLICT DO NOTHING;

-- name: TakeOverAuthors :exec
-- Whoever begins with a text that nobody has approved takes over its authors, so that saving the text of somebody else does not make its author a reviewer.
-- That goes for the version that a draft names, and for every other one of the item with the same code, or with the same manifest but for its number, which
-- comes first in it. It was never published, or published where no review was wanted. A tool that only makes a call has no code.
INSERT INTO code.authors (version_id, user_id)
SELECT DISTINCT @version_id::uuid, a.user_id FROM code.versions v JOIN code.authors a ON a.version_id = v.id
WHERE v.item_id = @item_id AND v.id <> @version_id::uuid
  AND (v.published_at IS NULL OR NOT EXISTS (SELECT 1 FROM code.approvals p WHERE p.version_id = v.id))
  AND (v.number = @based_on::int OR @code::text <> '' AND v.code = @code::text
    OR regexp_replace(v.manifest::text, '"version":[0-9]+', '') = regexp_replace(@manifest::text, '"version":[0-9]+', ''))
ON CONFLICT DO NOTHING;

-- name: Authors :many
SELECT a.version_id, u.id, u.display_name AS name FROM code.authors a JOIN iam.users u ON u.id = a.user_id WHERE a.version_id = ANY(@versions::uuid[])
ORDER BY a.version_id, a.since, u.id;

-- name: Approvals :many
-- Who has approved the very content that a version has now and has written nothing of it. One of a person who was disabled counts no more for publishing.
SELECT p.version_id, u.id, u.display_name AS name, (u.status = 'active')::boolean AS active FROM code.approvals p JOIN iam.users u ON u.id = p.user_id
WHERE p.version_id = ANY(@versions::uuid[]) ORDER BY p.version_id, u.display_name, u.id;

-- name: Written :many
-- The modules that some versions load, that this person has written, and that nobody else has approved.
SELECT w.version_id, c.slug AS collection, i.slug AS item, m.number FROM code.writers w
JOIN code.versions m ON m.id = w.module JOIN code.items i ON i.id = m.item_id JOIN code.collections c ON c.id = i.collection_id
WHERE w.version_id = ANY(@versions::uuid[]) AND w.user_id = @user_id AND w.module IS NOT NULL ORDER BY w.version_id, c.slug, i.slug;

-- name: Modules :many
-- What a reader has to know of some modules, by their names: whether they still work, and whether somebody has approved them.
SELECT c.slug AS collection, c.project_id, i.slug AS item, v.number, v.status, EXISTS (SELECT 1 FROM code.approvals p WHERE p.version_id = v.id) AS approved
FROM (SELECT unnest(@collections::text[]) AS collection, unnest(@items::text[]) AS item, unnest(@numbers::int[]) AS number) w
JOIN code.collections c ON c.slug = w.collection JOIN code.items i ON i.collection_id = c.id AND i.slug = w.item
JOIN code.versions v ON v.item_id = i.id AND v.number = w.number;


-- name: Base :one
-- With which version somebody compares one that is not published yet. Where a review is wanted that is one that somebody has approved: what nobody has read
-- would else pass as something that was there before. The current one comes first, then the newest.
SELECT v.number FROM code.versions v WHERE v.item_id = @item_id AND v.number <> @number AND v.status IN ('published', 'deprecated')
  AND CASE WHEN @reviewed::boolean THEN EXISTS (SELECT 1 FROM code.approvals p WHERE p.version_id = v.id) ELSE v.current END
ORDER BY v.current DESC, v.number DESC LIMIT 1;

-- name: HoldApprovers :many
-- Until the end of the transaction, nobody disables them.
SELECT id FROM iam.users WHERE id = ANY(@ids::uuid[]) AND status = 'active' ORDER BY id FOR SHARE;

-- name: History :many
-- The last ones, the newest first.
SELECT h.step, h.user_id, u.display_name AS user_name, h.content_hash, h.comment, h.created_at FROM code.history h LEFT JOIN iam.users u ON u.id = h.user_id
WHERE h.version_id = @version_id ORDER BY h.created_at DESC, h.id DESC LIMIT @max_rows;

-- name: InsertHistory :exec
INSERT INTO code.history (version_id, step, user_id, content_hash, comment, created_at)
VALUES (@version_id, @step, @user_id, @content_hash, @comment, clock_timestamp());

-- name: Submit :exec
UPDATE code.versions SET status = 'review', manifest = @manifest, content_hash = @content_hash, submitted_at = now(), updated_at = now(), revision = revision + 1
WHERE id = @id;

-- name: SetStatus :exec
-- A revoked version is no longer the current one, and none takes its place.
UPDATE code.versions SET status = @status, current = current AND @status::text <> 'revoked', updated_at = now(), revision = revision + 1 WHERE id = @id;

-- name: NoCurrent :one
UPDATE code.versions SET current = false, revision = revision + 1 WHERE item_id = @item_id AND current RETURNING number;

-- name: Publish :exec
UPDATE code.versions SET status = 'published', current = true, signature = @signature, signing_key = @signing_key, published_at = now(), updated_at = now(),
  revision = revision + 1, words = @words::text::tsvector, words_cut = @words_cut, words_version = @words_version
WHERE id = @id;

-- name: MakeCurrent :exec
UPDATE code.versions SET current = true, updated_at = now(), revision = revision + 1, words = @words::text::tsvector, words_cut = @words_cut,
  words_version = @words_version
WHERE id = @id;

-- name: Module :one
SELECT v.id, v.item_id, v.number, v.status, v.code, v.manifest, v.content_hash, coalesce(v.signature, '')::bytea AS signature,
  coalesce(v.signing_key, '')::text AS signing_key, c.project_id
FROM code.versions v JOIN code.items i ON i.id = v.item_id JOIN code.collections c ON c.id = i.collection_id
WHERE c.slug = @collection AND i.slug = @item AND i.kind = 'module' AND v.number = @number AND v.status IN ('published', 'deprecated');

-- name: HoldModules :many
-- Until the end of the transaction, nobody revokes one of them: every step locks its version with FOR UPDATE first, which waits for this. FOR SHARE would wait
-- for NoCurrent as well, and two modules of which each loads an older version of the other could never be published at the same time.
SELECT id FROM code.versions WHERE id = ANY(@ids::uuid[]) AND status IN ('published', 'deprecated') ORDER BY id FOR KEY SHARE;

-- name: ForgetLoads :exec
DELETE FROM code.loads WHERE version_id = @version_id;

-- name: InsertLoads :exec
INSERT INTO code.loads (version_id, item_id, number) SELECT @version_id::uuid, unnest(@items::uuid[]), unnest(@numbers::int[]);

-- name: LoadedBy :many
SELECT c.slug AS collection, i.slug AS item, v.number, c.project_id FROM code.loads l
JOIN code.versions v ON v.id = l.version_id
JOIN code.items i ON i.id = v.item_id
JOIN code.collections c ON c.id = i.collection_id
WHERE l.item_id = @item_id AND l.number = @number AND v.status IN ('published', 'deprecated')
  AND (c.slug COLLATE "C", i.slug COLLATE "C", v.number) > (@after_collection::text, @after_item::text, @after_number::int)
ORDER BY c.slug COLLATE "C", i.slug COLLATE "C", v.number LIMIT @max_rows;

-- name: Places :many
-- Which of some workspaces and repositories there are.
SELECT 'workspace'::text AS kind, w.slug, w.project_id FROM tools.workspaces w WHERE w.slug = ANY(@workspaces::text[])
UNION ALL SELECT 'repo'::text, r.slug, r.project_id FROM tools.repositories r WHERE r.slug = ANY(@repos::text[]);

-- name: Reviews :many
SELECT v.id, v.number, v.title, v.submitted_at, i.slug AS item, i.kind, c.slug AS collection, c.project_id, c.require_review,
  s.user_id AS submitted_by, u.display_name AS submitted_by_name
FROM code.versions v
JOIN code.items i ON i.id = v.item_id
JOIN code.collections c ON c.id = i.collection_id
LEFT JOIN LATERAL (SELECT h.user_id FROM code.history h WHERE h.version_id = v.id AND h.step = 'submit' ORDER BY h.created_at DESC, h.id DESC LIMIT 1) s ON true
LEFT JOIN iam.users u ON u.id = s.user_id
WHERE v.status = 'review' AND (v.submitted_at, v.id) > (@after_time::timestamptz, @after_id::uuid)
  AND (@everything::boolean OR i.collection_id = ANY(@collections::uuid[]) OR i.id = ANY(@items::uuid[]))
  AND (@search::text = '' OR strpos(lower(v.title), lower(@search::text)) > 0 OR strpos(c.slug || '/' || i.slug, lower(@search::text)) > 0)
ORDER BY v.submitted_at, v.id LIMIT @max_rows;

-- name: Tests :many
SELECT t.id, t.name, t.input, t.answers, t.store, t.expect, t.revision, t.updated_at, t.updated_by, u.display_name AS updated_by_name, t.ran_hash, t.ran_at,
  t.ran_failed
FROM code.tests t LEFT JOIN iam.users u ON u.id = t.updated_by WHERE t.item_id = @item_id
  AND (sqlc.narg('one')::uuid IS NULL OR t.id = sqlc.narg('one')::uuid) ORDER BY t.name, t.id;

-- name: CountTests :one
SELECT count(*) FROM code.tests WHERE item_id = @item_id;

-- name: InsertTest :exec
INSERT INTO code.tests (id, item_id, name, input, answers, store, expect, updated_by) VALUES (@id, @item_id, @name, @input, @answers, @store, @expect, @updated_by);

-- name: UpdateTest :execrows
UPDATE code.tests SET name = @name, input = @input, answers = @answers, store = @store, expect = @expect, updated_by = @updated_by, updated_at = now(),
  revision = revision + 1, ran_hash = NULL, ran_at = NULL, ran_failed = ''
WHERE id = @id AND item_id = @item_id AND revision = @revision;

-- name: RanTests :exec
-- What became of some test cases with a version. One that was changed meanwhile has not run.
UPDATE code.tests t SET ran_hash = @hash, ran_at = now(), ran_failed = r.failed
FROM (SELECT unnest(@ids::uuid[]) AS id, unnest(@revisions::int[]) AS revision, unnest(@failed::text[]) AS failed) r
WHERE t.id = r.id AND t.revision = r.revision;

-- name: DeleteTest :execrows
DELETE FROM code.tests WHERE id = @id AND item_id = @item_id;

-- name: Signatures :many
SELECT signing_key::text AS signing_key, count(*) AS versions FROM code.versions WHERE status IN ('published', 'deprecated') GROUP BY signing_key ORDER BY signing_key;

-- name: SignedBy :many
SELECT v.id, v.number, v.manifest, v.content_hash, v.signature::bytea AS signature, v.signing_key::text AS signing_key, v.code, i.slug AS item, i.kind, c.slug AS collection
FROM code.versions v JOIN code.items i ON i.id = v.item_id JOIN code.collections c ON c.id = i.collection_id
WHERE v.signing_key = @key::text AND v.status IN ('published', 'deprecated') AND v.id > @after ORDER BY v.id LIMIT @max_rows;

-- name: LockSigned :many
-- One that somebody is changing is left for the next round. Waiting for it could wait for ever, because a step can lock two versions of an item.
SELECT id FROM code.versions WHERE id = ANY(@ids::uuid[]) AND signing_key = @key::text AND status IN ('published', 'deprecated') ORDER BY id FOR UPDATE SKIP LOCKED;

-- name: SetSignature :execrows
UPDATE code.versions SET signature = @signature, signing_key = @new_key::text WHERE id = @id AND content_hash = @content_hash;
