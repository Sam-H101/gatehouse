-- name: Connectors :many
-- Those that have a tool.
SELECT c.id, c.project_id, c.slug, c.name, c.kind, c.base_url, c.auth, c.ca_pem, c.allow_networks, c.timeout_ms, c.max_request, c.max_response, c.secret_id, s.sealed
FROM tools.connectors c LEFT JOIN tools.secrets s ON s.id = c.secret_id
WHERE c.status = 'active' AND EXISTS (SELECT FROM tools.operations o WHERE o.connector_id = c.id AND o.enabled)
ORDER BY c.slug;

-- name: Operations :many
SELECT o.id, o.connector_id, o.slug, o.title, o.description, o.method, o.path, o.remote_name, o.input_schema, o.output_schema, o.params, o.keep_fields, o.mutates,
  o.destructive, o.audit_args
FROM tools.operations o JOIN tools.connectors c ON c.id = o.connector_id
WHERE o.enabled AND c.status = 'active'
ORDER BY o.connector_id, o.slug;
