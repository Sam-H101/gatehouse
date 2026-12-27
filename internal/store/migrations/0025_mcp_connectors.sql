-- A connector leads to an HTTP API or to an MCP server. The tools of an MCP server are operations like the others, and stay what a person has read and
-- switched on: what the server says about them later changes nothing here.
ALTER TABLE tools.connectors
  ADD COLUMN kind text NOT NULL DEFAULT 'api' CHECK (kind IN ('api', 'mcp'));

-- What the MCP server calls the tool. Such an operation has no request of its own: every call is a tools/call to the address of the connector.
ALTER TABLE tools.operations
  ADD COLUMN remote_name text CHECK (length(remote_name) BETWEEN 1 AND 200),
  DROP CONSTRAINT operations_method_check,
  DROP CONSTRAINT operations_path_check,
  ADD CONSTRAINT operations_request_check CHECK (CASE WHEN remote_name IS NULL
    THEN method IN ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE') AND path LIKE '/%'
    ELSE method = '' AND path = '' END);
CREATE UNIQUE INDEX operations_remote_name ON tools.operations (connector_id, remote_name) WHERE remote_name IS NOT NULL;
