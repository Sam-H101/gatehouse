-- Through which client a call came that waits for a decision. Whoever decides wants to know which program is asking, and not only as which agent it
-- acts. NULL: an API token, or a call from before. No reference: a client can be deleted, and what it asked for stays.
ALTER TABLE tools.approvals ADD COLUMN client_id text;
