-- Two administrators can have the same thing open at once. A number that every change moves tells the second one that it is another thing now, where
-- the last writer would silently undo what the first one did. Roles have had one from the start.
ALTER TABLE iam.agents      ADD COLUMN revision integer NOT NULL DEFAULT 1;
ALTER TABLE iam.groups      ADD COLUMN revision integer NOT NULL DEFAULT 1;
ALTER TABLE policy.projects ADD COLUMN revision integer NOT NULL DEFAULT 1;
ALTER TABLE oauth.clients   ADD COLUMN revision integer NOT NULL DEFAULT 1;

-- When the person last proved who they are to the provider. With single sign-on that can be long before the session began. The default is for a
-- replica of the version before, which does not know the column: such a session never counts as a fresh one.
ALTER TABLE iam.sessions ADD COLUMN signed_in_at timestamptz NOT NULL DEFAULT '1970-01-01 00:00:00+00';
-- Set when somebody who has a session has to prove again that they are this person.
ALTER TABLE iam.sign_ins ADD COLUMN again_for uuid;
