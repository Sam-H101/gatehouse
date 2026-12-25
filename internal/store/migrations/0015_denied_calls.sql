-- Whoever repeats a call that a person has denied hears that answer again, and no second request is made (approvals.DB.Open).
CREATE INDEX approvals_denied ON tools.approvals (tool, arguments_sha, user_id, agent_id) WHERE status = 'denied';
