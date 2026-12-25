-- The gateway compares the schema with the one that it was built for and does not start on an older one.
GRANT USAGE ON SCHEMA migrations TO gatehouse_app;
GRANT SELECT ON migrations.applied TO gatehouse_app;

-- The least that an assistant needs: it can connect and ask whom Gatehouse takes it for. No other built-in role below administrator
-- grants a tool.
INSERT INTO policy.roles (name, description, built_in, grants) VALUES
  ('connect', 'Connects and asks who it is (the tool whoami). The least that an assistant needs.', true,
   '[{"action": "tool:call", "resource": "tool/whoami"}]');
