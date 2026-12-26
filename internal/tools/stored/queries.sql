-- name: Tools :many
-- The current version of every tool, without the parts that can be long. A provider asks this for each snapshot.
SELECT v.id, c.id AS collection_id, c.project_id, c.slug AS collection, i.slug AS item, v.number, v.status, v.content_hash, v.signature, coalesce(v.signing_key, '')::text AS signing_key
FROM code.versions v
JOIN code.items i ON i.id = v.item_id
JOIN code.collections c ON c.id = i.collection_id
WHERE v.current AND v.status IN ('published', 'deprecated') AND i.kind = 'tool'
ORDER BY c.slug, i.slug;

-- name: Modules :many
-- Every version of a module that a program can load now.
SELECT v.id, c.slug AS collection, i.slug AS item, v.number
FROM code.versions v
JOIN code.items i ON i.id = v.item_id
JOIN code.collections c ON c.id = i.collection_id
WHERE v.status IN ('published', 'deprecated') AND i.kind = 'module';

-- name: Manifests :many
SELECT id, manifest FROM code.versions WHERE id = ANY(@ids::uuid[]);

-- name: Usable :one
-- How many of these versions still work. A run asks this when it is no longer the newest version of its tool.
SELECT count(*) FROM code.versions WHERE id = ANY(@ids::uuid[]) AND status IN ('published', 'deprecated');

-- name: Codes :many
-- What a run needs, of a tool and its modules. What was revoked a moment ago is missing.
SELECT id, code, manifest FROM code.versions WHERE id = ANY(@ids::uuid[]) AND status IN ('published', 'deprecated');
