-- name: Repositories :many
SELECT id, project_id, slug, name, description FROM tools.repositories ORDER BY slug;
