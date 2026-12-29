-- Standing permissions. A person lets an agent call a tool for a while without being asked about each call. They make one in a browser, on the page of a
-- call that waits for them, and only where the roles allow it. Whether one counts is decided at each call: the roles of that moment say how old it may be.
CREATE TABLE tools.standing (
  id           uuid        PRIMARY KEY DEFAULT uuidv7(),
  user_id      uuid        NOT NULL REFERENCES iam.users ON DELETE CASCADE,
  agent_id     uuid        NOT NULL REFERENCES iam.agents ON DELETE CASCADE,
  project_id   uuid        REFERENCES policy.projects ON DELETE CASCADE,
  tool         text        NOT NULL,
  object       text,                                -- for people: "workspace/drafts", when the tool is about one such thing at a time. bound_sha covers it
  bound_sha    bytea       NOT NULL CHECK (length(bound_sha) = 32), -- what the tool was, whatever the arguments are: see approvals.boundTo
  created_at   timestamptz NOT NULL,
  expires_at   timestamptz NOT NULL,
  approval_id  uuid        NOT NULL,                -- the call on whose page it was made. That record is deleted sooner
  uses         bigint      NOT NULL DEFAULT 0,
  last_used_at timestamptz,
  ended_at     timestamptz,
  ended_by     uuid        REFERENCES iam.users ON DELETE SET NULL, -- NULL with ended_at: nobody in particular, such as a restore
  CONSTRAINT standing_time_check CHECK (expires_at > created_at AND expires_at - created_at <= interval '365 days')
);
-- One for the same thing: a new one ends the old one. The path of a call finds it here.
CREATE UNIQUE INDEX standing_one ON tools.standing (user_id, agent_id, tool, bound_sha, project_id) NULLS NOT DISTINCT WHERE ended_at IS NULL;
CREATE INDEX standing_agent    ON tools.standing (agent_id);
CREATE INDEX standing_project  ON tools.standing (project_id);
CREATE INDEX standing_approval ON tools.standing (approval_id);
CREATE INDEX standing_over     ON tools.standing (least(ended_at, expires_at));

GRANT SELECT, INSERT, UPDATE, DELETE ON tools.standing TO gatehouse_app;

-- A question that a standing permission has answered: decided_by has made one while the call waited, or the call ran because of one. Older versions do not
-- write this state, and take it for one that is over.
ALTER TABLE tools.approvals
  DROP CONSTRAINT approvals_status_check,
  ADD CONSTRAINT approvals_status_check CHECK (status IN ('pending', 'approved', 'denied', 'used', 'withdrawn', 'covered'));
