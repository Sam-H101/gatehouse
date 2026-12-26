package admin

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The edit of a repository goes through logs, events and error texts on its way. The credential in it must not.
func TestSecretShowsItselfNowhere(t *testing.T) {
	const value = "MARKER-5b1f"
	s := NewSecret(value)
	e := RepositoryEdit{Slug: "shop", Credential: &s}
	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%p"} {
		fmt.Fprintf(&out, verb+"\n", s)
		fmt.Fprintf(&out, verb+"\n", &s)
		fmt.Fprintf(&out, verb+"\n", e)
	}
	for _, h := range []slog.Handler{slog.NewTextHandler(&out, nil), slog.NewJSONHandler(&out, nil)} {
		slog.New(h).Info("x", "secret", s, "edit", e)
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := jsonv2.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	out.Write(b)
	out.Write(b2)
	if text := out.String(); strings.Contains(text, value) || strings.Contains(strings.ToLower(text), fmt.Sprintf("%x", value)) || !strings.Contains(string(b), hiddenSecret) {
		t.Errorf("%s", text)
	}
	if s.Reveal() != value || (Secret{}).Reveal() != "" {
		t.Error("the value is lost")
	}
}

// A request must not be able to make the server read one of its own files.
func TestSecretReadsNoFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"file:" + file, " spaces stay ", ""} {
		b, err := json.Marshal(map[string]string{"credential": want})
		if err != nil {
			t.Fatal(err)
		}
		var e RepositoryEdit
		if err := jsonv2.Unmarshal(b, &e); err != nil || e.Credential == nil || e.Credential.Reveal() != want {
			t.Errorf("%q: %v %v", want, e.Credential, err)
		}
	}
}
