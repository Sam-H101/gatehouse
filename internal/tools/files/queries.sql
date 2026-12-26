-- name: Workspaces :many
SELECT id, project_id, slug, name, description, mount, max_bytes, max_files, max_file_size, deny, read_only FROM tools.workspaces ORDER BY slug;
