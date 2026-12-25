-- For which agent a person allowed a client. A client id is chosen by others and can come back: when an agent was deleted, its clients went with
-- it and the consents stayed, so the same program, approved again for another agent, got a code without a question.
--
-- A replica of the version before writes no agent. Such a consent counts for none, and the person is asked once more.
ALTER TABLE oauth.consents ADD COLUMN agent_id uuid REFERENCES iam.agents ON DELETE CASCADE;
-- What nobody can trace back to the client of today: the client is gone, or it was registered after the person had agreed.
DELETE FROM oauth.consents s WHERE NOT EXISTS (
  SELECT FROM oauth.clients c WHERE c.issuer = '' AND c.client_id = s.client_id AND c.created_at <= s.granted_at);
UPDATE oauth.consents s SET agent_id = c.agent_id FROM oauth.clients c WHERE c.issuer = '' AND c.client_id = s.client_id;
CREATE INDEX consents_agent ON oauth.consents (agent_id);

-- When people last signed in. Sessions do not tell: they are deleted when they end. A column of iam.users would tell every replica that the policy
-- has changed, at each sign-in.
CREATE TABLE iam.last_sign_ins (
  user_id uuid        PRIMARY KEY REFERENCES iam.users ON DELETE CASCADE,
  at      timestamptz NOT NULL
);
INSERT INTO iam.last_sign_ins (user_id, at) SELECT user_id, max(created_at) FROM iam.sessions GROUP BY user_id;

-- Memberships that a provider names and that the last sign-in did not make, because a role of the group would have refused something to the last
-- administrator who is allowed everything. The next sign-in tries again. The dashboard shows them.
CREATE TABLE iam.left_out (
  group_id uuid NOT NULL REFERENCES iam.groups ON DELETE CASCADE,
  user_id  uuid NOT NULL REFERENCES iam.users ON DELETE CASCADE,
  PRIMARY KEY (user_id, group_id)
);
CREATE INDEX left_out_group ON iam.left_out (group_id);

GRANT SELECT, INSERT, UPDATE, DELETE ON iam.last_sign_ins, iam.left_out TO gatehouse_app;
