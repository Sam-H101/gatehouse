package invoke

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/schema"
)

func TestAuditArgs(t *testing.T) {
	raw := json.RawMessage(`{"n":1,"password":"hunter2"}`)
	args := map[string]any{"n": int64(1), "password": "hunter2"}
	for mode, want := range map[catalog.AuditArgs]string{
		catalog.AuditNone: "", catalog.AuditHash: "hash", catalog.AuditFull: string(raw), catalog.AuditRedacted: `{"n":1,"password":"[masked]"}`,
		"": `{"n":1,"password":"[masked]"}`, "misspelled": `{"n":1,"password":"[masked]"}`,
	} {
		got, hash := auditArgs(mode, nil, args, raw)
		if want == "hash" {
			if got != nil || len(hash) != 64 {
				t.Errorf("%q: %s, %q", mode, got, hash)
			}
		} else if string(got) != want || hash != "" {
			t.Errorf("%q: %s, %q", mode, got, hash)
		}
	}
	// What could not be decoded is not repeated either, and what is large only as a hash.
	for _, mode := range []catalog.AuditArgs{catalog.AuditFull, catalog.AuditRedacted, catalog.AuditHash} {
		if got, hash := auditArgs(mode, nil, nil, json.RawMessage(`{"password":`)); got != nil || len(hash) != 64 {
			t.Errorf("%s: %s, %q", mode, got, hash)
		}
	}
	big := json.RawMessage(`{"a":"` + strings.Repeat("x", auditFull) + `"}`)
	if got, hash := auditArgs(catalog.AuditFull, nil, map[string]any{}, big); got != nil || len(hash) != 64 {
		t.Errorf("%d bytes, %q", len(got), hash)
	}
}

func TestRedact(t *testing.T) {
	long := strings.Repeat("ä", 500)
	for in, want := range map[string]string{
		`{"path":"a/b.txt","n":3,"on":true,"none":null,"f":1.5}`:                              `{"f":1.5,"n":3,"none":null,"on":true,"path":"a/b.txt"}`,
		`{"client_secret":"x","X-Api-Key":"x","dbPassword":"x","PIN":1,"authToken":["x"]}`:    `{"PIN":"[masked]","X-Api-Key":"[masked]","authToken":"[masked]","client_secret":"[masked]","dbPassword":"[masked]"}`,
		`{"credentials":{"user":"x"}}`:                                                        `{"credentials":"[masked]"}`,
		`{"password":null}`:                                                                   `{"password":null}`,
		`{"pinned":"x","author":"x","passage":"x","keyboard":"x","compass":"x"}`:              `{"author":"x","compass":"x","keyboard":"x","passage":"x","pinned":"x"}`,
		`{"headers":[{"name":"X-Api-Key","value":"abc"},{"name":"Accept","value":"text/a"}]}`: `{"headers":[{"name":"X-Api-Key","value":"[masked]"},{"name":"Accept","value":"text/a"}]}`,
		`{"note":"use ` + ghToken + `"}`:                                                      `{"note":"use [masked: github token]"}`,
		`{"text":"` + long + `"}`:                                                             `{"text":"` + strings.Repeat("ä", 100) + `... [1000 bytes]"}`,
		`{"a":{"a":{"a":{"a":{"a":{"a":{"a":1}}}}}}}`:                                         `{"a":{"a":{"a":{"a":{"a":{"a":"[...]"}}}}}}`,
	} {
		args, err := compile(t, anyObject).Decode(json.RawMessage(in))
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := auditArgs(catalog.AuditRedacted, nil, args, nil); string(got) != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
	// What somebody has written is not what the call is about, wherever it stands and however short it is.
	args := map[string]any{"path": "a.txt", "content": "dear diary", "list": []any{map[string]any{"new_text": "me", "at": int64(3)}}, "new_text": []any{"me"}}
	if got, _ := auditArgs(catalog.AuditRedacted, []string{"content", "new_text"}, args, nil); string(got) != `{"content":"[10 bytes]","list":[{"at":3,"new_text":"[2 bytes]"}],"new_text":"[masked]","path":"a.txt"}` {
		t.Errorf("content: %s", got)
	}
	// A token that the cut would halve is still recognised.
	half := strings.Repeat("x ", auditText/2-5) + ghToken
	if got, _ := auditArgs(catalog.AuditRedacted, nil, map[string]any{"a": half}, nil); strings.Contains(string(got), "ghp_") {
		t.Errorf("half a token: %s", got)
	}
}

func TestRedactIsBounded(t *testing.T) {
	list, object := make([]any, 5000), map[string]any{}
	for i := range list {
		list[i] = strings.Repeat("y", 1000)
		object[fmt.Sprintf("key%04d", i)] = int64(i)
	}
	got, _ := auditArgs(catalog.AuditRedacted, nil, map[string]any{"list": list}, nil)
	if len(got) > auditFull || !strings.Contains(string(got), "[4970 more]") {
		t.Errorf("%d bytes", len(got))
	}
	got, _ = auditArgs(catalog.AuditRedacted, nil, object, nil)
	if !strings.Contains(string(got), `"...":"[4970 more]"`) || !strings.Contains(string(got), `"key0029":29`) || strings.Contains(string(got), "key0030") {
		t.Errorf("%s", got)
	}
	// Many long texts in many places: then the hash has to do.
	wide := map[string]any{}
	for i := range auditItems {
		wide[fmt.Sprint(i)] = list
	}
	if got, hash := auditArgs(catalog.AuditRedacted, nil, wide, json.RawMessage(`{}`)); got != nil || hash == "" {
		t.Errorf("%d bytes", len(got))
	}
}

func FuzzRedact(f *testing.F) {
	f.Add("password", "x")
	f.Add("X-Api-Key", ghToken)
	f.Add("\u212aey\x00", "\u2028")
	s, err := schema.Compile(json.RawMessage(anyObject))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, name, value string) {
		raw, err := json.Marshal(map[string]any{name: value, "list": []any{map[string]any{name: value}}})
		if err != nil {
			return
		}
		args, err := s.Decode(raw)
		if err != nil {
			return
		}
		got, _ := auditArgs(catalog.AuditRedacted, nil, args, raw)
		if !json.Valid(got) || len(got) > auditFull {
			t.Fatalf("%q", got)
		}
		if secretName(name) && len(value) > 20 && !strings.Contains(name, value) && strings.Contains(string(got), value) {
			t.Fatalf("%q under %q: %s", value, name, got)
		}
	})
}
