package ui

import (
	"crypto/sha512"
	"encoding/base64"
	"path"
	"regexp"
	"strings"
	"testing"
)

// The editor is the one that was looked at, its pictures come from us, and its licence is beside it.
func TestPinnedEditor(t *testing.T) {
	for name, want := range pinned {
		b := files[name].content
		sum := sha512.Sum384(b)
		if got := "sha384-" + base64.StdEncoding.EncodeToString(sum[:]); got != want {
			t.Errorf("static/%s has the hash %s", name, got)
		}
	}
	for name := range files {
		if _, ok := pinned[name]; !ok && regexp.MustCompile(`^(ace|mode-|ext-|theme-|worker-|keybinding-)`).MatchString(name) && path.Ext(name) != ".txt" {
			t.Errorf("static/%s has no hash", name)
		}
	}
	if !strings.Contains(string(files["ace.js"].content), `version="1.45.2"`) {
		t.Error("it is not the version that the comment names")
	}
	if licence := string(files["ace.LICENSE.txt"].content); !strings.Contains(licence, "Ajax.org B.V.") || !strings.Contains(licence, "Redistribution and use in source and binary forms") {
		t.Error("the licence is not there")
	}
	pictures := map[string]bool{}
	for _, m := range regexp.MustCompile(`url\(["']?([^"')]+)`).FindAllStringSubmatch(string(files["ace.css"].content), -1) {
		pictures[path.Base(m[1])] = true
		if m[1] != "./"+path.Base(m[1]) && m[1] != path.Base(m[1]) {
			t.Errorf("the style sheet loads %s", m[1])
		}
	}
	if len(pictures) == 0 {
		t.Error("the style sheet has no pictures: the search for them is wrong")
	}
	for name := range pictures {
		if _, ok := files[name]; !ok {
			t.Errorf("static/%s is missing", name)
		}
	}
	for name := range files {
		if strings.HasPrefix(name, "main-") && !pictures[name] {
			t.Errorf("nothing needs static/%s", name)
		}
	}
	page := html(t, EditorFiles())
	for name, sum := range pinned {
		has(t, page, asset(name), sum)
	}
}

// Without our script the field is a textarea with everything that was entered, also when that begins with an empty line.
func TestCodeFieldIsATextArea(t *testing.T) {
	const evil = "\n</textarea><script>x()</script>"
	page := html(t, CodeField(Field{Name: "code", Label: "Program", Value: evil}, Starlark, []LineFault{{Line: 2, Text: `"><img>`, Warning: true}}))
	has(t, page, `<textarea`, `name="code"`, "\n\n&lt;/textarea&gt;&lt;script&gt;", `data-editor="python"`, `spellcheck="false"`)
	if strings.Contains(page, "<img") || strings.Count(page, "</textarea>") != 1 {
		t.Error(page)
	}
	if !regexp.MustCompile(`data-keys hidden`).MatchString(page) {
		t.Error("the page speaks of an editor that is not there")
	}
	has(t, html(t, FaultLink("code", LineFault{Line: 7, Column: 3})), `href="#f-code"`, `data-line="7"`, "Line 7</a>: ")
}
