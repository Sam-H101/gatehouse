-- Which authorization server may name a client. Empty: the built-in one. Whoever runs another server chooses the client ids in its tokens, so an
-- id alone says nothing: only the pair of issuer and id leads to an agent.
ALTER TABLE oauth.clients
  ADD COLUMN issuer text NOT NULL DEFAULT '' CHECK (length(issuer) <= 500),
  DROP CONSTRAINT clients_client_id_key,
  ADD CONSTRAINT clients_issuer_client_id_key UNIQUE (issuer, client_id);

-- A binding that comes from auth.administrators in the configuration. The program takes it back when its entry is gone, so it is a row of its own
-- beside a binding that somebody gave by hand.
ALTER TABLE policy.bindings
  ADD COLUMN configured boolean NOT NULL DEFAULT false,
  DROP CONSTRAINT bindings_role_id_project_id_user_id_group_id_agent_id_key,
  ADD CONSTRAINT bindings_once UNIQUE NULLS NOT DISTINCT (role_id, project_id, user_id, group_id, agent_id, configured);
-- Until now only the configuration made people and groups administrators.
UPDATE policy.bindings b SET configured = true FROM policy.roles r
WHERE r.id = b.role_id AND r.built_in AND r.name = 'administrator' AND b.project_id IS NULL AND b.agent_id IS NULL AND b.created_by IS NULL;
