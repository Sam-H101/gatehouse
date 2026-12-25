package oauthas

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/prometheus/client_golang/prometheus"

	"example.com/gatehouse/internal/config"
)

var update = flag.Bool("update", false, "write the fixed copy of the metadata again")

func (e *env) get(path string, header ...string) (int, http.Header, []byte) {
	e.t.Helper()
	r, err := http.NewRequest(http.MethodGet, e.base+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	resp, err := e.srv.Client().Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, b
}

// The metadata says what the library offers. A change in it, by an update for example, has to be looked at.
func TestMetadata(t *testing.T) {
	e := setup(t)
	status, h, b := e.get(metadataPath, "Origin", "https://app.example.com")
	if status != http.StatusOK || h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "public, max-age=300" || h.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("%d %v", status, h)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(m, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(got), e.base, "https://gatehouse.example.com") + "\n"
	const file = "testdata/metadata.json"
	if *update {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if text != string(want) {
		t.Errorf("the metadata is not that of %s:\n%s", file, text)
	}
	// What must never be there, whoever has changed the copy.
	for _, word := range []string{"implicit", "password", "plain", "request_parameter_supported\": true", "registration_endpoint", "HS256", "fragment", "admin"} {
		if strings.Contains(string(want), word) {
			t.Errorf("the copy has %q", word)
		}
	}
	for name, only := range map[string][]any{
		"response_types_supported": {"code"}, "code_challenge_methods_supported": {"S256"},
		"grant_types_supported": {grantCode, grantRefresh, grantMachine},
	} {
		list, _ := m[name].([]any)
		if len(list) != len(only) || slices.ContainsFunc(only, func(v any) bool { return !slices.Contains(list, v) }) {
			t.Errorf("%s: %v", name, list)
		}
	}
	// The form with a path would name an issuer that does not belong to it.
	for _, path := range []string{metadataPath + "/mcp", "/.well-known/openid-configuration", "/mcp" + metadataPath} {
		if status, _, _ := e.get(path); status != http.StatusNotFound {
			t.Errorf("%s: %d", path, status)
		}
	}
}

func TestPublicKeys(t *testing.T) {
	e := setup(t)
	second := newECKey(t)
	e.keys.change(func() { e.keys.signing["k2"] = second })
	status, h, b := e.get(keysPath)
	if status != http.StatusOK || h.Get("Content-Type") != "application/jwk-set+json" || h.Get("Cache-Control") != "public, max-age=600" {
		t.Errorf("%d %v", status, h)
	}
	var raw struct {
		Keys []map[string]any `json:"keys"`
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &set); err != nil {
		t.Fatal(err)
	}
	if len(raw.Keys) != 2 || len(set.Keys) != 2 || set.Keys[0].KeyID != "k1" || set.Keys[1].KeyID != "k2" || !set.Keys[1].IsPublic() {
		t.Fatalf("%s", b)
	}
	for _, k := range raw.Keys {
		if len(k) != 7 || k["d"] != nil || k["kty"] != "EC" || k["alg"] != "ES256" || k["use"] != "sig" {
			t.Errorf("%v", k)
		}
	}
	e.keys.change(func() { e.keys.fail = http.ErrServerClosed })
	if status, h, _ := e.get(keysPath); status != http.StatusServiceUnavailable || h.Get("Cache-Control") != "no-store" {
		t.Errorf("without keys: %d %v", status, h)
	}
}

// Browsers may read the metadata from anywhere, and send tokens only from the origins that are configured.
func TestOrigins(t *testing.T) {
	e := setup(t, func(o *Options) {
		c := *o.Config
		c.HTTP.AllowedOrigins = []string{"https://inspector.example.com"}
		o.Config = &c
	})
	id := e.approve("/desktop.json")
	for origin, want := range map[string]int{"": 400, e.base: 400, "https://inspector.example.com": 400, "https://attacker.example.net": 403, "null": 403} {
		var header []string
		if origin != "" {
			header = []string{"Origin", origin}
		}
		for _, path := range []string{tokenPath, registerPath} {
			if path == registerPath && want == 400 {
				want = 404 // it is off
			}
			r := e.post(path, refreshForm(id, "x.y"), header...)
			if r.status != want {
				t.Errorf("%q at %s: %d", origin, path, r.status)
			}
			if allowed := r.header.Get("Access-Control-Allow-Origin"); allowed != "" && allowed != origin {
				t.Errorf("%q at %s: allowed for %q", origin, path, allowed)
			}
		}
	}
	r, _ := http.NewRequest(http.MethodOptions, e.base+tokenPath, nil)
	r.Header.Set("Origin", "https://inspector.example.com")
	r.Header.Set("Access-Control-Request-Method", "POST")
	r.Header.Set("Access-Control-Request-Headers", "content-type,authorization")
	resp, err := e.srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 || resp.Header.Get("Access-Control-Allow-Origin") != "https://inspector.example.com" || resp.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("%d %v", resp.StatusCode, resp.Header)
	}
}

func TestNewRefuses(t *testing.T) {
	e := setup(t)
	for name, change := range map[string]func(*Options, *config.Config){
		"no pages":          func(o *Options, _ *config.Config) { o.Pages = nil },
		"no protection":     func(o *Options, _ *config.Config) { o.CrossSite = nil },
		"no audit":          func(o *Options, _ *config.Config) { o.Audit = nil },
		"plain http":        func(_ *Options, c *config.Config) { c.PublicURL = "http://localhost:8080" },
		"an issuer's path":  func(_ *Options, c *config.Config) { c.PublicURL = "https://gatehouse.example.com/x" },
		"no public address": func(_ *Options, c *config.Config) { c.PublicURL = "" },
	} {
		o, c := e.as.o, *e.cfg
		o.Metrics, o.Config = prometheus.NewRegistry(), &c
		change(&o, &c)
		if _, err := New(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A slash at the end is no other issuer: the verifier leaves it out as well.
	o, c := e.as.o, *e.cfg
	c.PublicURL += "/"
	o.Metrics, o.Config = nil, &c
	if s, err := New(o); err != nil || s.issuer != e.base || s.resource != e.resource {
		t.Errorf("%v", err)
	}
}

// The library is young. It stands behind this package alone, so that it can be replaced.
func TestOnlyImporter(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	seen := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") || name == "node_modules" || name == "vendor" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return nil //nolint:nilerr // somebody else's file, whose own tests fail
		}
		for _, i := range f.Imports {
			name, err := strconv.Unquote(i.Path.Value)
			if err != nil || !strings.HasPrefix(name, "authelia.com/") {
				continue
			}
			dir, err := filepath.Rel(root, filepath.Dir(path))
			if err != nil {
				return err
			}
			switch dir = filepath.ToSlash(dir); {
			case dir == "internal/pin" && i.Name != nil && i.Name.Name == "_": // never compiled, see there
				continue
			case dir != "internal/oauthas":
				t.Errorf("%s imports %s", path, name)
			case strings.HasSuffix(path, "_test.go"):
				t.Errorf("%s: the tests of this package must not know the library", path)
			}
			seen++
		}
		return nil
	})
	if err != nil || seen == 0 {
		t.Errorf("%d imports, %v", seen, err)
	}
}
