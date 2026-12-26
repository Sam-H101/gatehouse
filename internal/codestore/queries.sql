-- name: Directory :many
-- Every collection with its items, and collections without one. It is read with each new snapshot.
SELECT c.id AS collection_id, c.slug AS collection, c.project_id, i.id AS item_id, i.slug AS item, i.kind, v.content_hash,
  coalesce(v.status = 'deprecated', false)::boolean AS deprecated,
  EXISTS (SELECT 1 FROM code.versions o WHERE o.item_id = i.id AND o.status IN ('published', 'deprecated')) AS open
FROM code.collections c
LEFT JOIN code.items i ON i.collection_id = c.id
LEFT JOIN code.versions v ON v.item_id = i.id AND v.current
ORDER BY c.slug COLLATE "C", i.slug COLLATE "C";

-- name: Find :one
-- Number 0 is the current version.
SELECT v.id, v.item_id, c.project_id, v.status FROM code.collections c
JOIN code.items i ON i.collection_id = c.id
JOIN code.versions v ON v.item_id = i.id
WHERE c.slug = @collection AND i.slug = @item AND (v.number = @number::int OR @number::int = 0 AND v.current);

-- name: Versions :many
-- Some versions, and the current ones of some items. The code is not among it, because it can be long: see Codes.
SELECT v.id, v.item_id, v.number, v.status, v.current, v.manifest, v.content_hash, coalesce(v.signature, '')::bytea AS signature,
  coalesce(v.signing_key, '')::text AS signing_key, v.words_cut, v.updated_at, octet_length(v.code)::int AS size, c.slug AS collection, i.slug AS item, i.kind,
  c.project_id
FROM code.versions v
JOIN code.items i ON i.id = v.item_id
JOIN code.collections c ON c.id = v.collection_id
WHERE v.id = ANY(@versions::uuid[]) OR v.current AND v.item_id = ANY(@items::uuid[]);

-- name: RevokedModules :many
-- What keeps some versions from working: the modules that they load and that were revoked.
SELECT l.version_id, c.slug AS collection, i.slug AS item, l.number FROM code.loads l
JOIN code.versions m ON m.item_id = l.item_id AND m.number = l.number AND m.status = 'revoked'
JOIN code.items i ON i.id = m.item_id JOIN code.collections c ON c.id = i.collection_id
WHERE l.version_id = ANY(@versions::uuid[]) ORDER BY l.version_id, c.slug, i.slug;

-- name: Codes :many
SELECT id, code FROM code.versions WHERE id = ANY(@ids::uuid[]);

-- name: OldWords :many
-- Current versions whose words were made by an older rule, or not at all.
SELECT v.id, v.manifest, v.code, c.slug AS collection, i.slug AS item FROM code.versions v
JOIN code.items i ON i.id = v.item_id
JOIN code.collections c ON c.id = v.collection_id
WHERE v.current AND v.words_version < @version LIMIT @max_rows;

-- name: SetWords :exec
UPDATE code.versions SET words = @words::text::tsvector, words_cut = @cut, words_version = @version WHERE id = @id AND current;
