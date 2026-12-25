package grants

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestRegistration(t *testing.T) {
	r := Registration{Name: "  Example \u202eIDE\u200b\n", RedirectURIs: []string{
		"https://ide.example.com/callback", "http://localhost:3334/cb?x=1", "http://[::1]:9/cb", "com.example.ide:/cb", "http://localhost:4000/cb?x=1",
	}, Refresh: true}
	id, err := r.ClientID()
	if err != nil {
		t.Fatal(err)
	}
	got, ok := SelfRegistered(id)
	want := []string{"com.example.ide:/cb", "http://[::1]/cb", "http://localhost/cb?x=1", "https://ide.example.com/callback"}
	if !ok || got.Name != "Example IDE" || !got.Refresh || !slices.Equal(got.RedirectURIs, want) {
		t.Errorf("read back %+v, %v", got, ok)
	}
	// Another installation of the program listens on another port and is the same client.
	other, err := Registration{Name: "Example IDE", RedirectURIs: append(slices.Clone(want[:3]), "http://localhost:5555/cb?x=1", want[3]), Refresh: true}.ClientID()
	if err != nil || other != id {
		t.Errorf("another id for the same program: %q, %v", other, err)
	}
	if r.RedirectURIs[1] != "http://localhost:3334/cb?x=1" {
		t.Error("the caller's list was changed")
	}
}

func TestRegistrationRefusals(t *testing.T) {
	for _, a := range []string{
		"", "/callback", "http://app.example.com/cb", "http://127.0.0.1.example.com/cb", "http://0.0.0.0/cb", "http://[::ffff:127.0.0.1]/cb",
		"https:///cb", "https://user@app.example.com/cb", "https://app.example.com/cb#x", "https://app.example.com/\\cb", "https://app.example.com:/cb",
		"HTTPS://app.example.com/cb", "https://app.example.com/a b", "https://app.example.com/\u00e9", "https://app.example.com/\x00",
		"javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "myapp:/cb", "com.example.app:cb", "javascript.x:alert(1)",
		// What an approval would refuse, or what a person would read differently from a browser.
		"https://app.example.com/cb?code=x", "https://app.example.com/cb?st%61te=x", "https://2130706433/cb", "https://127.1/cb", "https://a,b/cb",
		"https://gatehouse.example.com;attacker.example.net/cb", "https://app.example.com:99999/cb", "https://app.example.com:0443/cb",
	} {
		if id, err := (Registration{Name: "x", RedirectURIs: []string{"https://ok.example.com/cb", a}}).ClientID(); !errors.Is(err, ErrRedirect) {
			t.Errorf("%q: %q, %v", a, id, err)
		}
	}
	many := make([]string, 11)
	for i := range many {
		many[i] = "https://app.example.com/" + string(rune('a'+i))
	}
	for name, r := range map[string]Registration{
		"nothing": {Name: "x"}, "many": {RedirectURIs: many}, "long": {RedirectURIs: []string{"https://app.example.com/" + strings.Repeat("a", 1200)}},
	} {
		if id, err := r.ClientID(); !errors.Is(err, ErrRegistration) {
			t.Errorf("%s: %q, %v", name, id, err)
		}
	}
}

func FuzzSelfRegistered(f *testing.F) {
	id, _ := Registration{Name: "x", RedirectURIs: []string{"http://localhost/cb"}}.ClientID()
	f.Add(id)
	for _, s := range []string{
		`{"n":"x","r":["javascript:alert(1)"]}`, `{"n":"x","r":["http://localhost:1/cb"]}`, `{"r":["http://localhost/cb"],"n":"x"}`,
		`{"n":"\u202ex","r":["http://localhost/cb"]}`, `{"n":"x","r":["http://localhost/cb"],"z":1}`, `{"n":"x","n":"y","r":[]}`, `null`,
	} {
		f.Add(registrationPrefix + base64.RawURLEncoding.EncodeToString([]byte(s)))
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, ok := SelfRegistered(s)
		if !ok {
			return
		}
		if again, err := r.ClientID(); err != nil || again != s {
			t.Fatalf("%q and %q are the same client", s, again)
		}
		for _, a := range r.RedirectURIs {
			if _, err := redirect(a); err != nil {
				t.Fatalf("%q in %q", a, s)
			}
		}
	})
}
