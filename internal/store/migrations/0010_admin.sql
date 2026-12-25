-- Lists for administrators: pages in the order of names, and a search for a part of a name. Without these, each page and each key pressed
-- in a search would read the whole table. A search for fewer than three characters still does.
CREATE INDEX users_name    ON iam.users (lower(display_name), id);
CREATE INDEX users_search  ON iam.users USING gin (display_name ext.gin_trgm_ops, email ext.gin_trgm_ops);
CREATE INDEX groups_name   ON iam.groups (lower(name), id);
CREATE INDEX groups_search ON iam.groups USING gin (name ext.gin_trgm_ops);

-- The newest tokens of one agent or person first. Tokens stay after their end, for the audit log, so there can be many.
DROP INDEX iam.api_tokens_agent;
DROP INDEX iam.api_tokens_user;
CREATE INDEX api_tokens_agent  ON iam.api_tokens (agent_id, id);
CREATE INDEX api_tokens_user   ON iam.api_tokens (user_id, id);
CREATE INDEX api_tokens_search ON iam.api_tokens USING gin (name ext.gin_trgm_ops, hint ext.gin_trgm_ops);

CREATE INDEX bindings_project ON policy.bindings (project_id);
