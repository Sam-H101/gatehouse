-- What the document said about an operation when it was imported last. The description itself is edited by people. Without this, a new import could
-- not show that somebody else has changed the text that a model reads. NULL: written by hand, or imported before this column.
ALTER TABLE tools.operations ADD COLUMN imported_text text;
