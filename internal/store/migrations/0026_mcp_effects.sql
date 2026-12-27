-- What the document or the MCP server said about the effect of an operation when somebody took it. What it says later is compared with this, because the
-- marks beside it are what a person has decided. NULL: written by hand, or taken before this was kept.
ALTER TABLE tools.operations
  ADD COLUMN imported_effect text CHECK (imported_effect IN ('reads', 'changes', 'destroys'));
