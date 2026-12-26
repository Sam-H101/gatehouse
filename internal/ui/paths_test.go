package ui

import (
	"testing"
	"uuid"
)

// Slugs and paths come from people, and an address with one of them must lead to the same screen whatever is in it.
func TestPathsOfThings(t *testing.T) {
	id := uuid.MustParse("019b0a4e-5c1d-7e52-a3a4-0c52d3a1f0b7")
	for got, want := range map[string]string{
		WorkspacePath("docs"):                "/workspaces/docs",
		FilesPath("docs", ""):                "/workspaces/docs/files",
		FilesPath("docs", "a b/c&d=e#f.txt"): "/workspaces/docs/files?path=a+b%2Fc%26d%3De%23f.txt",
		TrashPath("a/../b"):                  "/workspaces/a%2F..%2Fb/trash",
		RepositoryPath("shop"):               "/repositories/shop",
		OperationPath("crm", "find?"):        "/connectors/crm/operations/find%3F",
		ImportPath("crm", id):                "/connectors/crm/imports/" + id.String(),
		TryPath("", ""):                      "/console",
		TryPath("helper", "files_read"):      "/console?agent=helper&tool=files_read",
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}
