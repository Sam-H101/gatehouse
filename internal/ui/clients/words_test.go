package clients

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/oauthas/grants"
	"example.com/gatehouse/internal/ui"
)

func selfID(t testing.TB, name string) string {
	t.Helper()
	id, err := grants.Registration{Name: name, RedirectURIs: []string{"http://127.0.0.1/cb"}}.ClientID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestKinds(t *testing.T) {
	for name, x := range map[string]struct {
		client admin.Client
		kind   kind
		origin string
		stays  bool
	}{
		"published":            {admin.Client{ClientID: "https://a.example/c.json", Kind: "metadata", Scopes: []string{core.ScopeOffline}}, published, "a.example", true},
		"for people":           {admin.Client{ClientID: "client-a", Kind: "registered", GrantTypes: []string{codeGrant, refreshGrant}, Scopes: []string{core.ScopeOffline}}, given, "Added by hand", true},
		"without refresh":      {admin.Client{ClientID: "client-a", Kind: "registered", GrantTypes: []string{codeGrant}, Scopes: []string{core.ScopeOffline}}, given, "Added by hand", false},
		"without the scope":    {admin.Client{ClientID: "client-a", Kind: "registered", GrantTypes: []string{codeGrant, refreshGrant}}, given, "Added by hand", false},
		"with and without":     {admin.Client{ClientID: "client-a", Kind: "registered", GrantTypes: []string{codeGrant, machineGrant}}, given, "Added by hand", false},
		"a service":            {admin.Client{ClientID: "client-a", Kind: "registered", GrantTypes: []string{machineGrant}}, service, "A service, added by hand", false},
		"itself":               {admin.Client{ClientID: selfID(t, "x"), Kind: "registered", Scopes: []string{core.ScopeOffline}}, itself, "Registered itself", true},
		"of another server":    {admin.Client{ClientID: "https://a.example/c.json", Issuer: "https://login.example.org/x", Kind: "registered"}, foreign, "Signs in at login.example.org", false},
		"another, looks given": {admin.Client{ClientID: selfID(t, "x"), Issuer: "https://login.example.org", Kind: "registered", GrantTypes: []string{machineGrant}}, foreign, "Signs in at login.example.org", false},
	} {
		c := x.client
		if k, o, s := kindOf(&c), origin(&c), stays(&c); k != x.kind || o != x.origin || s != x.stays {
			t.Errorf("%s: %d %q %t", name, k, o, s)
		}
	}
}

// Only an id that says by itself who stands behind it, or that its program registered here, can be approved as it is.
func TestIdentify(t *testing.T) {
	for id, want := range map[string]struct {
		host       string
		approvable bool
		name       string
	}{
		"https://a.example/c.json":               {"a.example", true, "a.example"},
		"https://a.example:8443/c.json":          {"a.example:8443", true, "a.example:8443"},
		"https://good.example@evil.example/c":    {"evil.example", true, "evil.example"},
		"https://xn--80ak6aa92e.example/c.json":  {"xn--80ak6aa92e.example", true, "xn--80ak6aa92e.example"},
		"http://a.example/c.json":                {"", false, "“http://a.example/c.json”"},
		"HTTPS://a.example/c.json":               {"a.example", true, "a.example"},
		"javascript:alert(1)":                    {"", false, "“javascript:alert(1)”"},
		"https:///c.json":                        {"", false, "“https:///c.json”"},
		"":                                       {"", false, "“”"},
		"self.not-a-registration":                {"", false, "“self.not-a-registration”"},
		"a\u202eb":                               {"", false, `“a\u202eb”`},
		strings.Repeat("x", 100):                 {"", false, "“" + strings.Repeat("x", 59) + "…”"},
		selfID(t, "Notes"):                       {"", true, "“Notes”"},
		selfID(t, ""):                            {"", true, "an app without a name"},
		selfID(t, "Notes <b>"):                   {"", true, "“Notes <b>”"},
		"https://a.example/" + "\u0000":          {"", false, `“https://a.example/\u0000”`},
		"https://a.example/%zz":                  {"", false, "“https://a.example/%zz”"},
		"https://[::1]:80:90/":                   {"", false, "“https://[::1]:80:90/”"},
		"https://a.example\\@evil.example/c.jso": {"", false, "“https://a.example\\@evil.example/c.jso”"},
	} {
		i := identify(id)
		if i.Host != want.host || i.approvable() != want.approvable || i.name() != want.name || i.ID != id {
			t.Errorf("%q: host %q, approvable %t, name %q", id, i.Host, i.approvable(), i.name())
		}
	}
}

func TestConsentName(t *testing.T) {
	for name, x := range map[string]struct {
		c          admin.Consent
		want, from string
	}{
		"approved":                {admin.Consent{ClientID: "https://a.example/c.json", Client: "Desk"}, "Desk", "a.example"},
		"added here":              {admin.Consent{ClientID: "client-a", Client: "Portal"}, "Portal", ""},
		"gone":                    {admin.Consent{ClientID: "https://a.example/c.json", Client: "https://a.example/c.json"}, "a.example", "Not registered here any more"},
		"gone, added here":        {admin.Consent{ClientID: "client-a", Client: "client-a"}, "client-a", "Not registered here any more"},
		"gone, registered itself": {admin.Consent{ClientID: selfID(t, "Notes"), Client: selfID(t, "Notes")}, "Notes", "Not registered here any more"},
		"gone, without a name":    {admin.Consent{ClientID: selfID(t, ""), Client: selfID(t, "")}, "An app without a name", "Not registered here any more"},
		"hostile":                 {admin.Consent{ClientID: "client-a", Client: "a\u202eb"}, `a\u202eb`, ""},
	} {
		if got, from := consentName(&x.c); got != x.want || from != x.from {
			t.Errorf("%s: %q from %q", name, got, from)
		}
	}
}

func TestExplain(t *testing.T) {
	invalid := func(field, message string) error {
		return &core.Error{Kind: core.Invalid, Field: field, Message: message}
	}
	faults := ui.Faults{{Field: "name", Text: "Name: this is needed."}, {Field: "agent", Text: "Choose one of the agents."}}
	for name, x := range map[string]struct {
		err      error
		notShown []string
		want     error
	}{
		"faults stay as they are":         {faults, nil, faults},
		"another kind":                    {core.Errorf(core.Conflict, "this client ID is in use already"), nil, core.Errorf(core.Conflict, "this client ID is in use already")},
		"without a field":                 {core.Errorf(core.Invalid, "no"), nil, core.Errorf(core.Invalid, "no")},
		"nothing":                         {nil, nil, nil},
		"a sentence about the field":      {invalid("name", "must not be empty"), nil, ui.Faults{{Field: "name", Text: "The name must not be empty."}}},
		"a sentence of its own":           {invalid("agent", "there is no such agent"), nil, ui.Faults{{Field: "agent", Text: "Agent: there is no such agent."}}},
		"one of a list":                   {invalid("redirect_uris/2", "must have a host"), nil, ui.Faults{{Field: "addresses", Text: "Redirect address 3 must have a host."}}},
		"the list":                        {invalid("redirect_uris", "must not be more than 20"), nil, ui.Faults{{Field: "addresses", Text: "The list of redirect addresses must not be more than 20."}}},
		"a key":                           {invalid("jwks/keys/1", "must be a JSON Web Key"), nil, ui.Faults{{Field: "keys", Text: "Key 2 must be a JSON Web Key."}}},
		"with a full stop":                {invalid("name", "is wrong."), nil, ui.Faults{{Field: "name", Text: "The name is wrong."}}},
		"a field that nobody knows":       {invalid("grant_types", "must have one"), nil, ui.Faults{{Text: "grant_types: must have one."}}},
		"a field that is not shown":       {invalid("client_id", "must begin with https://"), []string{"client_id"}, ui.Faults{{Text: "The client ID must begin with https://."}}},
		"a number where there is no list": {invalid("name/1", "is wrong"), nil, ui.Faults{{Field: "name", Text: "The name is wrong."}}},
	} {
		got := explain(x.err, x.notShown...)
		if (got == nil) != (x.want == nil) || got != nil && got.Error() != x.want.Error() {
			t.Errorf("%s: %v, want %v", name, got, x.want)
		}
	}
}

const keyOne, keyTwo = `{"kty":"EC","crv":"P-256","x":"one","y":"1"}`, `{"kty":"EC","crv":"P-256","x":"two","y":"2"}`

// Each of these ends the sign-ins of a client, so the person has to hear about each, and about nothing else.
func TestLosses(t *testing.T) {
	agent := uuid.New()
	portal := admin.Client{
		Kind: "registered", ClientID: "client-a", Agent: admin.Ref{ID: agent, Name: "Helper"}, Scopes: []string{core.ScopeMCP, core.ScopeFilesRead, core.ScopeOffline},
		RedirectURIs: []string{"https://a.example/one", "https://a.example/two"}, GrantTypes: []string{codeGrant, refreshGrant}, AuthMethod: keyProof, JWKS: json.RawMessage(`{"keys":[` + keyOne + `,` + keyTwo + `]}`),
	}
	for name, x := range map[string]struct {
		change func(e *admin.ClientEdit)
		want   []string // the beginnings
	}{
		"nothing":           {func(*admin.ClientEdit) {}, nil},
		"a name":            {func(e *admin.ClientEdit) { e.Name = "Other" }, nil},
		"more scopes":       {func(e *admin.ClientEdit) { e.Scopes = append(slices.Clone(e.Scopes), core.ScopeCodeRun) }, nil},
		"another order":     {func(e *admin.ClientEdit) { e.RedirectURIs = []string{e.RedirectURIs[1], e.RedirectURIs[0]} }, nil},
		"keys written anew": {func(e *admin.ClientEdit) { e.JWKS = json.RawMessage(`{ "keys": [` + keyTwo + `, ` + keyOne + `] }`) }, nil},
		"one more key": {func(e *admin.ClientEdit) {
			e.JWKS = json.RawMessage(`{"keys":[` + keyOne + `,` + keyTwo + `,{"kty":"EC","x":"three"}]}`)
		}, nil},
		"another agent":     {func(e *admin.ClientEdit) { e.Agent = uuid.New() }, []string{"It acts as the agent Writer instead of Helper."}},
		"a scope":           {func(e *admin.ClientEdit) { e.Scopes = []string{core.ScopeMCP, core.ScopeOffline} }, []string{"It may no longer ask for this: Read files."}},
		"staying, by scope": {func(e *admin.ClientEdit) { e.Scopes = []string{core.ScopeMCP, core.ScopeFilesRead} }, []string{"It cannot stay connected"}},
		"staying, by grant": {func(e *admin.ClientEdit) { e.GrantTypes = []string{codeGrant} }, []string{"It cannot stay connected"}},
		"an address":        {func(e *admin.ClientEdit) { e.RedirectURIs = e.RedirectURIs[:1] }, []string{"Its redirect addresses change"}},
		"one more address": {func(e *admin.ClientEdit) {
			e.RedirectURIs = append(slices.Clone(e.RedirectURIs), "https://a.example/three")
		}, []string{"Its redirect addresses change"}},
		"a key":                {func(e *admin.ClientEdit) { e.JWKS = json.RawMessage(`{"keys":[` + keyOne + `]}`) }, []string{"Its keys change."}},
		"keys at an address":   {func(e *admin.ClientEdit) { e.JWKS, e.JWKSURI = nil, "https://a.example/jwks" }, []string{"Its keys change."}},
		"proof":                {func(e *admin.ClientEdit) { e.AuthMethod, e.JWKS = noProof, nil }, []string{"It has to prove who it is in another way."}},
		"keys nobody can read": {func(e *admin.ClientEdit) { e.JWKS = json.RawMessage(`{`) }, []string{"Its keys change."}},
	} {
		e := keep(&portal)
		x.change(&e)
		got := losses(&portal, &e, "Writer")
		fits := len(got) == len(x.want)
		for i := range min(len(got), len(x.want)) {
			fits = fits && strings.HasPrefix(got[i], x.want[i])
		}
		if !fits {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
	}
	other := admin.Client{Kind: "metadata", ClientID: "https://a.example/c.json", Agent: admin.Ref{ID: agent}, Scopes: []string{core.ScopeMCP}, RedirectURIs: []string{"https://a.example/cb"}, AuthMethod: noProof}
	e := keep(&other)
	if got := losses(&other, &e, ""); len(got) > 0 {
		t.Errorf("what somebody else describes is not a loss: %q", got)
	}
	if accepted(nil) != "" || accepted([]string{"a"}) == accepted([]string{"b"}) || accepted([]string{"a", "b"}) == accepted([]string{"ab"}) {
		t.Error("what was accepted is not told apart")
	}
}

func TestRedirectTo(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.example/cb?code=1": "https://a.example/cb?code=1", "http://127.0.0.1:1/": "http://127.0.0.1:1/", "com.example.app:/cb": "com.example.app:/cb",
		"javascript:alert(1)": "/", "JavaScript:alert(1)": "/", "data:text/html,x": "/", "file:///etc/x": "/", "vbscript:x": "/", "blob:x": "/", "": "/", ":": "/", "/x": "/",
	} {
		if got := string(redirectTo(in)); got != want {
			t.Errorf("%q leads to %q", in, got)
		}
	}
}

func TestSpan(t *testing.T) {
	for d, want := range map[time.Duration]string{
		90 * 24 * time.Hour: "90 days", 48 * time.Hour: "2 days", 36 * time.Hour: "36 hours", 2 * time.Hour: "2 hours", 90 * time.Minute: "90 minutes", time.Minute: "1 minute", time.Second: "1 minute",
	} {
		if got := span(d); got != want {
			t.Errorf("%s: %q", d, got)
		}
	}
}

func TestScopeWordsForAKindOfClient(t *testing.T) {
	if got := scopeNames([]string{core.ScopeMCP, core.ScopeFilesRead}); got != "Connect, Read files" {
		t.Error(got)
	}
	for k, n := range map[kind]int{service: 3, given: 4} {
		if got := proofsFor(k); len(got) != n {
			t.Errorf("%d: %d ways", k, len(got))
		}
	}
	for _, k := range []kind{published, given, service, foreign} {
		if kindText[k] == "" || nameHint(k) == "" {
			t.Errorf("%d has no words", k)
		}
	}
}

// Whatever an id looks like, what the pages say about it is one line without hidden characters, and it never ends in the middle of a letter.
func FuzzWhatIsSaidAboutAnID(f *testing.F) {
	for _, id := range []string{"https://a.example/c.json", "https://a.example\u202e/", "self.", selfID(f, "Notes"), "\xff\xfe", "https://[::1]/", strings.Repeat("ä", 300), "http://user:pw@host/"} {
		f.Add(id, id)
	}
	f.Fuzz(func(t *testing.T, id, name string) {
		i := identify(id)
		cname, from := consentName(&admin.Consent{ClientID: id, Client: name})
		for _, s := range []string{i.name(), cname, dismissal(i).Title} {
			if !utf8.ValidString(s) || ui.Visible(s) != s || strings.ContainsAny(s, "\r\n\t") {
				// The host is shown by itself with ui.Visible; everything else has to be ready.
				if s != i.Host && !strings.Contains(s, i.Host) || i.Host == "" {
					t.Errorf("%q for %q", s, id)
				}
			}
		}
		if i.approvable() && i.Self == nil && !strings.HasPrefix(strings.ToLower(id), "https://") {
			t.Errorf("%q can be approved", id)
		}
		if s := searchText(id); len(s) > 200 || !utf8.ValidString(s) {
			t.Errorf("searches for %q", s)
		}
		_ = from
		_ = local(id)
		_ = host(id)
	})
}

// A set of keys comes from a person, and a fault in it is for the service to explain.
func FuzzKeys(f *testing.F) {
	for _, s := range []string{"", "null", "{}", `{"keys":[]}`, `{"keys":[` + keyOne + `]}`, `{"keys":[1]}`, `[`, `{"keys":[{"kty":"RSA","n":"x","e":"AQAB"}]}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		got := keysOf(raw)
		if !json.Valid(raw) && len(got) > 0 {
			t.Errorf("%q has the keys %q", raw, got)
		}
		e := admin.ClientEdit{AuthMethod: keyProof, JWKS: raw}
		c := admin.Client{Kind: "registered", ClientID: "client-a", AuthMethod: keyProof, JWKS: raw}
		if lost := losses(&c, &e, ""); len(lost) > 0 {
			t.Errorf("the same keys are a loss: %q", lost)
		}
	})
}

// The texts of the service become sentences about a field, whatever they are.
func FuzzExplain(f *testing.F) {
	f.Add("redirect_uris/3", "must begin with https://")
	f.Add("jwks/keys/x", "")
	f.Add("/", "is")
	f.Add("", "nothing")
	f.Fuzz(func(t *testing.T, field, message string) {
		err := explain(&core.Error{Kind: core.Invalid, Field: field, Message: message})
		faults, ok := errors.AsType[ui.Faults](err)
		if field == "" {
			if ok {
				t.Errorf("%q", err)
			}
			return
		}
		if !ok || len(faults) != 1 || !strings.Contains(faults[0].Text, message) {
			t.Errorf("%q: %v", field, err)
		}
	})
}
