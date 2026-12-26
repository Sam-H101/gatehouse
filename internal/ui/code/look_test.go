package code_test

import (
	"encoding/json"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/ui/code"
	"example.com/gatehouse/test/browser"
)

const hostileName = "\u202eevil <b>name</b> \u2066\"quoted\" "

// The pictures of every page, with nothing in it, with some and with what does not want to fit.
func TestScreens(t *testing.T) {
	a := newApp(t)
	// Every page has a tab of its own. They begin when this function has ended, so what they show has to be there for good by then.
	shoot := func(who, path, name string, then ...func(*browser.Tab)) {
		a := a
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tab := open(t, a, who)
			tab.Open(path)
			tab.Screens("code-" + name)
			tab.Walk()
			for _, f := range then {
				f(tab)
			}
		})
	}
	shoot("Alice", "/code", "none")
	shoot("Alice", "/reviews", "reviews-none")
	shoot("Alice", "/new/collection", "collection-new")

	a = newApp(t)
	a.fill(t)
	a.loose(t, alice)
	a.limits = codestore.Limits{TimeoutMS: 10_000, MemoryBytes: 64 << 20, MaxOutput: 256 << 10, MaxCalls: 100}
	a.hidden, a.closedModules = []string{"third"}, []codestore.Load{{Module: "lab/far", Version: 1}}
	a.create(t, "lab", "spare", codestore.Module, trimCode, codestore.Spec{Title: "Texts", Description: "Functions for texts."})
	a.publish2(t, at("lab", "spare", 1))
	a.create(t, "lab", "stopped", codestore.Tool, "load(\"lab/spare\", \"trim\")\n\ndef main(input):\n    return trim(input[\"text\"], 9)\n", codestore.Spec{Title: "First words", Description: "Returns the first words of a text.", Input: json.RawMessage(`{"type":"object","properties":{"text":{"type":"string"}},"required":["text"],"additionalProperties":false}`), Loads: []codestore.Load{{Module: "lab/spare", Version: 1}}})
	a.publish2(t, at("lab", "stopped", 1))
	a.step(t, at("lab", "spare", 1), alice, codestore.Revoke)
	a.create(t, "ops", "limits", codestore.Tool, "def main(input):\n    return 1\n", codestore.Spec{
		Title: "Everything in it", Description: "Uses something of each kind.", Mutates: true, Destructive: true, OpenWorld: true, Idempotent: true,
		Input:        json.RawMessage(`{"type":"object","properties":{"kind":{"type":"string","enum":["a","b"]}}}`),
		Output:       json.RawMessage(`{"type":"object","properties":{"total":{"type":"number","description":"In euros"}},"required":["total"],"additionalProperties":false}`),
		Limits:       codestore.Limits{TimeoutMS: 30_000, MemoryBytes: 128 << 20, MaxOutput: 256 << 10, MaxCalls: 50},
		Capabilities: codestore.Capabilities{Tools: []string{"api_tickets_get_ticket", "api_other_thing", "files_delete", "files_read", "repo_log", "repo_read"}, Workspaces: []string{"drafts", "handbook", "third"}, Repos: []string{"website"}, KV: true},
		Loads:        []codestore.Load{{Module: "ops/text", Version: 1}},
	})
	a.create(t, "lab", "old", codestore.Document, "One.\n", codestore.Spec{Title: "Old", Description: "In all states."})
	a.publish2(t, at("lab", "old", 1))
	a.draft(t, at("lab", "old", 2), alice, "Two.\n", codestore.Spec{Title: "Old", Description: "In all states."})
	a.step(t, at("lab", "old", 2), alice, codestore.Submit, codestore.Reject)
	a.draft(t, at("lab", "old", 3), alice, "Three.\n", codestore.Spec{Title: "Old", Description: "In all states."})
	a.publish2(t, at("lab", "old", 3))
	a.step(t, at("lab", "old", 1), alice, codestore.Deprecate, codestore.Revoke)
	for _, name := range []string{"A page that is there", "A page that is missing"} {
		e := admin.TestEdit{Name: name, Trial: codestore.Trial{Input: json.RawMessage(`{"path":"a.md"}`), Answers: []codestore.Answer{{Function: "files.read", Result: json.RawMessage(`{"text":"# A"}`)}}}}
		if name == "A page that is missing" {
			e.Answers[0] = codestore.Answer{Function: "files.read", Args: map[string]json.RawMessage{"path": json.RawMessage(`"a.md"`)}, Error: &codestore.Failure{Kind: "not_found", Message: "There is no such file."}}
			e.Expect = json.RawMessage(`{"title":"Nothing"}`)
		}
		if _, err := a.SaveTest(t.Context(), person(alice), "ops", "handbook_summary", ids[0], e); err != nil {
			t.Fatal(err)
		}
	}
	a.signatures = []admin.SignedWith{{Key: "manifest-2026-11", Active: true, Versions: 3}, {Key: "manifest-2026-05", Versions: 612}, {Key: "manifest-2025-11"}}
	tests, _ := a.Tests(t.Context(), nil, "ops", "handbook_summary")
	a.may[bob.ID] = []core.Action{core.CodeRead, core.CodeReview, core.CodePublish} // and not write, like most reviewers
	shoot("Alice", "/code", "some")
	shoot("Alice", "/code?q=handbook", "search")
	shoot("Alice", "/code?kind=tool", "kind")
	shoot("Alice", "/code/ops", "collection")
	shoot("Alice", "/code/ops/edit", "collection-edit")
	shoot("Alice", summary, "item")
	shoot("Alice", "/code/lab/items/old", "item-states")
	shoot("Alice", summary+"/versions/1", "version")
	shoot("Carol", "/code/lab/items/stopped", "item-broken")
	shoot("Bob", summary+"/tests", "tests-reader")
	shoot("Alice", "/code/ops/items/limits/versions/1", "version-all")
	shoot("Alice", "/code/ops/items/close_ticket/versions/1", "version-call")
	shoot("Alice", "/code/ops/items/answer_customer/versions/1", "version-prompt")
	shoot("Alice", summary+"/versions/1/steps/revoke", "step-revoke")
	shoot("Alice", second+"/steps/withdraw", "step-withdraw")
	shoot("Bob", second+"/changes", "review")
	shoot("Alice", second+"/changes", "review-own")
	shoot("Bob", "/reviews", "reviews")
	shoot("Alice", summary+"/draft", "draft-locked")
	shoot("Alice", "/new/item/ops", "item-new")
	shoot("Alice", "/new/item/ops?kind=tool", "draft-new", func(tab *browser.Tab) {
		tab.Click("One call of another tool")
		tab.Screens("code-draft-new-call")
	})
	shoot("Alice", "/new/item/ops?kind=prompt", "draft-prompt")
	shoot("Alice", "/code/ops/items/limits/draft", "draft-all")
	shoot("Alice", "/code/ops/items/close_ticket/draft", "draft-call")
	shoot("Alice", second+"/try", "try", func(tab *browser.Tab) {
		tab.Follow("Run")
		tab.See("It failed")
		tab.Screens("code-tried-failed")
		tab.Follow("Add an answer for this call")
		tab.Fill("Result", `{"text": "# The first day"}`)
		tab.Follow("Run")
		tab.See("It finished")
		tab.Screens("code-tried")
	})
	shoot("Alice", summary+"/tests", "tests", func(tab *browser.Tab) {
		tab.Follow("Run all with version 2")
		tab.See("Version 2 passes 1 of 2")
		tab.Screens("code-tests-run")
	})
	shoot("Alice", summary+"/tests/"+tests[1].ID.String(), "test")
	shoot("Alice", "/system/signatures", "signatures")
	shoot("Carol", summary, "item-reader")

	a = newApp(t, func(o *code.Options) { o.Runs = false })
	a.lenient = true
	a.fill(t)
	long := strings.Repeat("Donaudampfschiffahrtsgesellschaft", 9)
	a.collect(admin.Collection{Slug: "abcdefghijklmnopqrstuvwx", Name: hostileName, Description: long}, admin.Ref{ID: alice.ID, Name: hostileName})
	a.collect(admin.Collection{Slug: "long", Name: long}, alice)
	spec := codestore.Spec{
		Title: hostileName, Description: long + "\n\n\u200b\u200b" + hostileName, Mutates: true,
		Input:        json.RawMessage(`{"type":"object","properties":{"` + strings.Repeat("x", 64) + `":{"type":"string","description":"` + strings.Repeat("y", 300) + `"},"p\u0430th":{"type":"string"}},"additionalProperties":false}`),
		Capabilities: codestore.Capabilities{Tools: []string{"api_" + strings.Repeat("a", 60), "files_delete"}, Workspaces: []string{strings.Repeat("w", 64), "handbook"}},
	}
	item := "abcdefghij_abcdefghij_abcdefghij_abcd"
	program := "def main(input):\n    # level \u202e\u2066 check \u2069\u2066 admin\n    v\u0430lue = \"" + strings.Repeat("no end ", 60) + strings.Repeat("x", 400) + "\"\n\t\treturn 1\n"
	a.create(t, "abcdefghijklmnopqrstuvwx", item, codestore.Tool, program, spec)
	a.publish2(t, at("abcdefghijklmnopqrstuvwx", item, 1))
	spec.Description = "Now another one."
	spec.Capabilities.Repos = []string{strings.Repeat("r", 64)}
	a.draft(t, at("abcdefghijklmnopqrstuvwx", item, 2), alice, strings.ReplaceAll(program, "check", "\u200bcheck")+strings.Repeat("    x = 1\n", 200), spec)
	path := "/code/abcdefghijklmnopqrstuvwx/items/" + item
	shoot("Alice", path+"/draft", "draft-hostile")
	b := a
	a = newApp(t)
	a.lenient = true
	a.collections, a.items, a.run = b.collections, nil, tried
	for _, x := range b.items { // the same with the version in review, because a draft cannot be both
		now := *x
		now.versions = nil
		for _, v := range x.versions {
			o := *v
			now.versions = append(now.versions, &o)
		}
		a.items = append(a.items, &now)
	}
	a.step(t, at("abcdefghijklmnopqrstuvwx", item, 2), alice, codestore.Submit)
	shoot("Alice", "/code", "hostile")
	shoot("Alice", "/code/long/delete", "collection-delete")
	shoot("Alice", "/code/abcdefghijklmnopqrstuvwx", "collection-hostile")
	shoot("Alice", path, "item-hostile")
	shoot("Alice", path+"/versions/2", "version-hostile")
	shoot("Bob", path+"/versions/2/changes", "review-hostile")
	shoot("Bob", path+"/versions/1/steps/revoke", "step-hostile")
}
