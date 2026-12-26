package api

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// inside is what the texts of Go say about Go. A person who writes a script cannot do anything with it.
var inside = regexp.MustCompile(`\bGo\b|json: |jsontext: |strconv|reflect|netip|uuid\.|authz\.|\bapi\.`)

func problemOf(t testing.TB, body []byte) httpx.Problem {
	t.Helper()
	var p httpx.Problem
	if err := json.Unmarshal(body, &p, json.RejectUnknownMembers(true)); err != nil {
		t.Fatalf("no problem document: %v\n%s", err, body)
	}
	if inside.MatchString(p.Detail) {
		t.Errorf("the text is not for people: %s", p.Detail)
	}
	return p
}

// refused sends a request that must not reach the service layer.
func (w *world) refused(t *testing.T, status int, field, method, address, body string, headers ...string) httpx.Problem {
	t.Helper()
	w.took()
	rec := w.send(method, address, body, headers...)
	if rec.Code != status || rec.Header().Get("Content-Type") != problemType || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%s %s %.200s\nanswered %d, want %d: %s", method, address, body, rec.Code, status, rec.Body)
		return httpx.Problem{}
	}
	p := problemOf(t, rec.Body.Bytes())
	if p.Status != status || p.Field != field || p.Detail == "" || p.RequestID == "" {
		t.Errorf("%s %s %.200s\nfield %q, want %q: %s", method, address, body, p.Field, field, rec.Body)
	}
	if got := w.took(); got != nil {
		t.Errorf("%s %s %.200s\nwas refused, but it asked %s", method, address, body, got)
	}
	return p
}

// withMember returns a body in which one member has another value. Without a value, the member is gone.
func withMember(t testing.TB, body, name, value string) string {
	t.Helper()
	var all map[string]jsontext.Value
	if err := json.Unmarshal([]byte(body), &all); err != nil {
		t.Fatal(err)
	}
	delete(all, name)
	if value != "" {
		all[name] = jsontext.Value(value)
	}
	b, err := json.Marshal(all, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Every body of every operation, with every member spoiled in every way. The document is the judge: what it forbids has to be refused with
// the name of the member, before anybody is asked.
func TestEveryBodyIsStrict(t *testing.T) {
	w := newWorld(t)
	w.role = intact
	r := newRules(t, w.api.Document())
	values := []string{
		`null`, `true`, `7`, `1.5`, `-1`, `""`, `"zz"`, `"\u0000"`, `[]`, `[null]`, `[7]`, `["zz"]`, `{}`, `{"zz":1}`, `[{"zz":1}]`,
		`"00000000-0000-0000-0000-000000000000"`, `"{` + id1 + `}"`, `"0001-01-01T00:00:00Z"`, `"2026-02-30"`,
		`"2026-01-01T0:00:00Z"`, `"2026-01-01T00:00:00,5Z"`, `"2026-01-01T00:00:00+24:00"`, `"2026-01-01T00:00:00+00:60"`, `"2026-02-30T00:00:00Z"`,
	}
	bodies := 0
	for i := range w.api.ops {
		op := &w.api.ops[i]
		if op.body == nil {
			continue
		}
		t.Run(op.id, func(t *testing.T) {
			c := calls[op.id][0]
			path, body := c.of(op)
			refused := func(status int, field, body string, headers ...string) httpx.Problem {
				return w.refused(t, status, field, op.method, path, body, append(slices.Clone(c.header), headers...)...)
			}
			for _, m := range members(op.body) {
				for _, v := range values {
					spoiled := withMember(t, body, m.name, v)
					forbidden := r.request(op, []byte(spoiled)) != nil
					if !forbidden && v != `"\u0000"` {
						continue
					}
					bodies++
					w.took()
					rec := w.send(op.method, path, spoiled, c.header...)
					if got := w.took(); rec.Code != http.StatusBadRequest || got != nil {
						t.Errorf("%s\nanswered %d %s, asked %s", spoiled, rec.Code, rec.Body, got)
					} else if f := problemOf(t, rec.Body.Bytes()).Field; f != m.name && !strings.HasPrefix(f, m.name+"/") {
						t.Errorf("%s\nnames %q", spoiled, f)
					}
				}
				if m.required {
					refused(http.StatusBadRequest, m.name, withMember(t, body, m.name, ""))
				}
				if name := strings.ToUpper(m.name); !m.required {
					refused(http.StatusBadRequest, name, withMember(t, body, name, `1`)) // names are exact
				}
			}
			refused(http.StatusBadRequest, "surprise", withMember(t, body, "surprise", `1`))
			first := members(op.body)[0].name
			refused(http.StatusBadRequest, first, `{"`+first+`":1,"`+first+`":1}`)
			refused(http.StatusBadRequest, "", body+`{}`)
			refused(http.StatusBadRequest, "", body+`x`)
			for _, other := range []string{`[` + body + `]`, `null`, `"x"`, ` `} {
				if p := refused(http.StatusBadRequest, "", other); p.Detail != "the body has to be a JSON object" {
					t.Errorf("%.100s: %s", other, p.Detail)
				}
			}
			refused(http.StatusBadRequest, "", strings.TrimSuffix(body, "}"))
			refused(http.StatusBadRequest, first, `{"`+first+`":"`+"\xff"+`"}`)
			refused(http.StatusRequestEntityTooLarge, "", body+strings.Repeat(" ", int(op.maxBody)))
			for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded", "application/json; charset=latin1", "application/json, text/plain", "x"} {
				refused(http.StatusUnsupportedMediaType, "Content-Type", body, "Content-Type", ct)
			}
			refused(http.StatusUnsupportedMediaType, "Content-Type", body, "Content-Type", jsonType, "Content-Type", "text/plain")
			if rec := w.send(op.method, path, body, append(slices.Clone(c.header), "Content-Type", "Application/JSON; charset=UTF-8")...); rec.Code != op.status {
				t.Errorf("another spelling of the type: %d", rec.Code)
			}
			if op.method == http.MethodPatch {
				if p := refused(http.StatusBadRequest, "", `{}`); !strings.Contains(p.Detail, "changes nothing") {
					t.Errorf("an empty change: %s", p.Detail)
				}
			} else {
				refused(http.StatusUnsupportedMediaType, "Content-Type", body, "Content-Type", mergeType)
			}
		})
	}
	if bodies < 500 {
		t.Errorf("only %d bodies were tried", bodies)
	}
}

// The same for what stands in the address.
func TestEveryAddressIsStrict(t *testing.T) {
	w := newWorld(t)
	wrong := map[string][]string{ // by a value that is right
		id1:                    {"1", "zz", strings.ReplaceAll(id1, "-", ""), "{" + id1 + "}", "urn:uuid:" + id1, "00000000-0000-0000-0000-000000000000", "\x00"},
		"2026-12-01T00:00:00Z": {"2026-12-01", "0001-01-01T00:00:00Z", "2026-12-01T00:00:00 01:00", "2026-12-01t00:00:00z", "yesterday"},
		"10":                   {"0", "201", "-1", "+10", "010", "1e1", "ten", "99999999999999999999"},
		"true":                 {"1", "TRUE", "yes"},
		"ali":                  {"\x00", "\xff"},
	}
	wrong["c1"], wrong["repo"], wrong["whoami"], wrong["tool:call"], wrong["c"], wrong["r"] = wrong["ali"], wrong["ali"], wrong["ali"], wrong["ali"], wrong["ali"], wrong["ali"]
	wrong[id2], wrong["2"], wrong["200"], wrong["2026-12-24T12:00:00+01:00"] = wrong[id1], wrong["10"], wrong["10"], wrong["2026-12-01T00:00:00Z"]
	maps.Copy(wrong, codeWrong)
	for _, word := range []string{"deny", "refused", "agent", "approval"} {
		wrong[word] = []string{"zz", "Deny", "deny,allow", "\x00"}
	}
	for i := range w.api.ops {
		op := &w.api.ops[i]
		t.Run(op.id, func(t *testing.T) {
			c := calls[op.id][len(calls[op.id])-1]
			address, body := c.of(op)
			path, raw, _ := strings.Cut(address, "?")
			query, err := url.ParseQuery(raw)
			if err != nil {
				t.Fatal(err)
			}
			refused := func(field, address string) {
				t.Helper()
				w.refused(t, http.StatusBadRequest, field, op.method, address, body, c.header...)
			}
			with := func(name string, values ...string) string {
				q := maps.Clone(query)
				q[name] = values
				return path + "?" + q.Encode()
			}
			refused("surprise", with("surprise", "1"))
			refused("Limit", with("Limit", "1"))
			refused("", path+"?%zz")
			refused("", path+"?a=1;b=2")
			var names []string
			for _, p := range op.params {
				switch p.in {
				case "path":
					id, segments := "", strings.Split(path, "/")
					for i, s := range strings.Split(op.path, "/") {
						if s == "{"+p.name+"}" {
							id = segments[i]
							for _, bad := range wrong[id] {
								segments[i] = url.PathEscape(bad)
								refused(p.name, strings.Join(segments, "/")+strings.TrimPrefix(address, path))
							}
						}
					}
					if id == "" {
						t.Errorf("no value for %s", p.name)
					}
				case "query":
					names = append(names, p.name)
					value := query.Get(p.name)
					if len(wrong[value]) == 0 && !strings.HasPrefix(value, "https://") {
						t.Errorf("the test does not know wrong values for %s=%q", p.name, value)
					}
					for _, bad := range wrong[value] {
						refused(p.name, with(p.name, bad))
					}
					refused(p.name, with(p.name, value, value))
					refused(p.name, with(p.name, ""))
					if p.required {
						q := maps.Clone(query)
						delete(q, p.name)
						refused(p.name, path+"?"+q.Encode())
					}
				}
			}
			for name := range query {
				if !slices.Contains(names, name) {
					t.Errorf("the test sends %s", name)
				}
			}
			if op.body == nil && op.content == nil {
				rec := w.send(op.method, address, `{}`, c.header...)
				if rec.Code != http.StatusBadRequest || !strings.Contains(problemOf(t, rec.Body.Bytes()).Detail, "no body") {
					t.Errorf("a body that nobody reads: %d %s", rec.Code, rec.Body)
				}
			}
			if op.content != nil {
				headers := slices.Clone(c.header)
				if i := slices.Index(headers, "Content-Type"); i >= 0 {
					headers = slices.Delete(headers, i, i+2)
				}
				headers = append(headers, "Content-Type", "application/x-www-form-urlencoded") // what a page of another site can send
				w.refused(t, http.StatusUnsupportedMediaType, "Content-Type", op.method, address, "a=b", headers...)
			}
		})
	}
}

func TestRevision(t *testing.T) {
	w := newWorld(t)
	for _, bad := range []string{"", "7", `W/"7"`, "*", `"0"`, `"-1"`, `"07"`, `"x"`, `"`, `""`, `"7", "8"`, `"7" `, `"99999999999999999999"`} {
		if bad == `"7" ` { // the server cuts this one, and then it is right
			continue
		}
		w.refused(t, http.StatusBadRequest, "If-Match", "PATCH", "/roles/"+id1, `{"name":"x"}`, "If-Match", bad)
	}
	w.refused(t, http.StatusBadRequest, "If-Match", "PATCH", "/roles/"+id1, `{"name":"x"}`, "If-Match", `"3"`, "If-Match", `"4"`)
}

// A role that cannot be read may hold a deny. A change that says nothing about the grants would drop it.
func TestBrokenRoleKeepsItsGrants(t *testing.T) {
	w := newWorld(t) // whose roles are broken
	rec := w.send("PATCH", "/roles/"+id1, `{"name":"x"}`, "If-Match", `"3"`)
	if p := problemOf(t, rec.Body.Bytes()); rec.Code != http.StatusConflict || p.Kind != core.Conflict {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
	if got := w.took(); len(got) != 1 {
		t.Errorf("asked %s", got)
	}
	rec = w.send("PATCH", "/roles/"+id1, `{"grants":[{"action":"tool:call","resource":"tool/whoami"}]}`, "If-Match", `"3"`)
	if got := w.took(); rec.Code != http.StatusOK || len(got) != 2 {
		t.Errorf("with new grants: %d, asked %s", rec.Code, got)
	}
}

// What a client with a document shows is the document's at that moment, and storing it would freeze it. About a client of another
// authorization server, that server decides. The service refuses these members for both.
func TestWhatIsDecidedElsewhereIsNotStored(t *testing.T) {
	const base = "Clients.UpdateClient(#1, {%sClientID:a ClientID Kind:%s Name:x Agent:#1 Approved:true Scopes:[a Scopes a Scopes]%s Revision:3})"
	const own = " RedirectURIs:[a RedirectURIs a RedirectURIs] GrantTypes:[a GrantTypes a GrantTypes] AuthMethod:a AuthMethod JWKS:{\"type\":\"object\"} JWKSURI:a JWKSURI"
	for name, c := range map[string]struct{ issuer, kind, body, want string }{
		"document":        {"", "metadata", `{"name":"x"}`, fmt.Sprintf(base, "", "metadata", "")},
		"another server":  {"https://id.example.com", "registered", `{"name":"x"}`, fmt.Sprintf(base, "Issuer:https://id.example.com ", "registered", "")},
		"registered here": {"", "registered", `{"name":"x"}`, fmt.Sprintf(base, "", "registered", own)},
		"keys taken away": {
			"", "registered", `{"name":"x","auth_method":"none","jwks":null,"jwks_uri":null}`,
			fmt.Sprintf(base, "", "registered", " RedirectURIs:[a RedirectURIs a RedirectURIs] GrantTypes:[a GrantTypes a GrantTypes] AuthMethod:none"),
		},
		// The service then says why it cannot be: dropping it here would look like a change that worked.
		"asked for anyway": {"", "metadata", `{"name":"x","auth_method":"none"}`, fmt.Sprintf(base, "", "metadata", " AuthMethod:none")},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.client = func(now *admin.Client) { now.Issuer, now.Kind = c.issuer, c.kind }
			if rec := w.send("PATCH", "/clients/"+id1, c.body); rec.Code != http.StatusOK {
				t.Fatalf("answered %d %s", rec.Code, rec.Body)
			}
			if got := w.took(); got[1] != c.want {
				t.Errorf("asked %s\n want %s", got[1], c.want)
			}
		})
	}
}

// Whoever sent something wrong reads what would be right.
func TestAdvice(t *testing.T) {
	w := newWorld(t)
	const (
		binding = `{"role":"` + id1 + `","kind":"agent","subject":"` + id1 + `"}`
		token   = `{"name":"n","agent":"` + id1 + `","scopes":["mcp"],"life_seconds":60}`
		ask     = `{"agent":"` + id1 + `","resource":"tool/x"}`
		anID    = "an id such as 019b0a4e-5c1d-7e52-a3a4-0c52d3a1f0b7"
		aTime   = "a time such as 2026-12-31T00:00:00Z; in an address, + is written as %2B"
	)
	for _, tt := range []struct{ method, address, body, member, value, at, want string }{
		{"POST", "/bindings", binding, "role", `7`, "role", anID},
		{"POST", "/bindings", binding, "role", `"x"`, "role", anID},
		{"POST", "/bindings", binding, "role", `null`, "role", anID},
		{"POST", "/bindings", binding, "kind", `"robot"`, "kind", "one of user, group, agent"},
		{"POST", "/bindings", binding, "kind", `null`, "kind", "one of user, group, agent"},
		{"POST", "/bindings", binding, "expires_at", `"tomorrow"`, "expires_at", aTime},
		{"POST", "/me/tokens", token, "expires_at", `null`, "expires_at", aTime},
		{"POST", "/me/tokens", token, "networks", `["x"]`, "networks/0", "a network such as 192.0.2.0/24"},
		{"POST", "/me/tokens", token, "name", `7`, "name", "a text without the character NUL"},
		{"POST", "/me/tokens", token, "name", `null`, "name", "a text without the character NUL"},
		{"POST", "/me/tokens", token, "scopes", `"mcp"`, "scopes", "a list"},
		{"POST", "/me/tokens", token, "life_seconds", `1.5`, "life_seconds", "a whole number"},
		{"POST", "/audit/verifications", `{}`, "day", `"x"`, "day", "a day such as 2026-12-31"},
		{"POST", "/simulations", ask, "from", `"x"`, "from", "an address such as 192.0.2.10"},
		{"POST", "/simulations", ask, "args", `7`, "args", "an object"},
		{"PATCH", "/users/" + id1, `{}`, "active", `null`, "active", "true or false"},
		{"PATCH", "/users/" + id1, `{}`, "active", `"yes"`, "active", "true or false"},
	} {
		p := w.refused(t, http.StatusBadRequest, tt.at, tt.method, tt.address, withMember(t, tt.body, tt.member, tt.value))
		if want := fmt.Sprintf("%q has to be %s", tt.at, tt.want); p.Detail != want {
			t.Errorf("%s %s: %s\nwant %s", tt.member, tt.value, p.Detail, want)
		}
	}
	for address, want := range map[string]string{
		"/tokens?user=x":               "user has to be " + anID,
		"/tokens?dead=1":               "dead has to be true or false",
		"/users?limit=x":               "limit has to be a whole number",
		"/users?limit=0":               "limit has to be between 1 and 200",
		"/audit/events?from=2026":      "from has to be " + aTime,
		"/audit/events?decision=maybe": "decision has to be one of allow, deny",
	} {
		_, query, _ := strings.Cut(address, "?")
		name, _, _ := strings.Cut(query, "=")
		if p := w.refused(t, http.StatusBadRequest, name, "GET", address, ""); p.Detail != want {
			t.Errorf("%s: %s\nwant %s", address, p.Detail, want)
		}
	}
}

func TestLifeOfAToken(t *testing.T) {
	w := newWorld(t)
	for _, address := range []string{"/tokens", "/me/tokens"} {
		for _, life := range []string{``, `,"life_seconds":0`, `,"life_seconds":-1`, `,"life_seconds":315360001`, `,"life_seconds":60,"expires_at":"2027-01-01T00:00:00Z"`} {
			w.refused(t, http.StatusBadRequest, "life_seconds", "POST", address, `{"name":"n","agent":"`+id2+`","scopes":["mcp"]`+life+`}`)
		}
	}
}

func TestGrantsAreExplained(t *testing.T) {
	w := newWorld(t)
	for grants, field := range map[string]string{
		`[{"action":"tool:call","resource":"tool/x","wher":{}}]`:            "grants/0/wher",
		`[{"action":"tool:cal","resource":"tool/x"}]`:                       "grants/0/action",
		`[{"action":"tool:call","resource":"tool/x","where":{"path":[7]}}]`: "grants/0/where/path",
		`{}`: "grants",
		`[` + strings.Repeat(`{"action":"tool:call","resource":"tool/x"},`, authz.MaxGrants) + `{"action":"tool:call","resource":"tool/x"}]`: "grants",
	} {
		w.refused(t, http.StatusBadRequest, field, "POST", "/roles", `{"name":"x","grants":`+grants+`}`)
	}
	// As many as authz takes fit into a body.
	big := `[` + strings.TrimSuffix(strings.Repeat(`{"action":"tool:call","resource":"tool/`+strings.Repeat("x", 60)+`"},`, authz.MaxGrants), ",") + `]`
	if rec := w.send("POST", "/roles", `{"name":"x","grants":`+big+`}`); rec.Code != http.StatusCreated {
		t.Errorf("a large role: %d %s", rec.Code, rec.Body)
	}
}

func TestDeepAndOddArguments(t *testing.T) {
	w := newWorld(t)
	question := func(args string) string { return `{"agent":"` + id2 + `","resource":"tool/x","args":` + args + `}` }
	w.refused(t, http.StatusBadRequest, "", "POST", "/simulations", question(`{"a":`+strings.Repeat("[", 100)+strings.Repeat("]", 100)+`}`))
	w.refused(t, http.StatusBadRequest, "args/a", "POST", "/simulations", question(`{"a":1e999}`))
	w.refused(t, http.StatusBadRequest, "args/a", "POST", "/simulations", question(`{"a":123456789012345678901234567890}`))
	w.refused(t, http.StatusBadRequest, "args/a", "POST", "/simulations", question(`{"a":1,"a":2}`))
	w.refused(t, http.StatusBadRequest, "args/a/1", "POST", "/simulations", question(`{"a":["b","\u0000"]}`))
	w.refused(t, http.StatusBadRequest, "from", "POST", "/simulations", withMember(t, question(`{}`), "from", `""`))
	if rec := w.send("POST", "/simulations", question(`{"a":[1,{"b":null}],"c":-0.5}`)); rec.Code != http.StatusOK {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
}

// A script that relies on the header would create things twice.
func TestIdempotencyKeyIsRefused(t *testing.T) {
	w := newWorld(t)
	n := 0
	for i := range w.api.ops {
		if op := &w.api.ops[i]; op.location != nil {
			n++
			path, body := calls[op.id][0].of(op)
			w.refused(t, http.StatusBadRequest, "Idempotency-Key", op.method, path, body, "Idempotency-Key", "one")
		}
	}
	if n < 7 {
		t.Errorf("%d operations create something", n)
	}
}

// A text of a caller goes into an answer only in part.
func TestLongNames(t *testing.T) {
	w := newWorld(t)
	long := strings.Repeat("é", 5000)
	for _, rec := range []int{
		w.send("GET", "/users?"+url.QueryEscape(long)+"=1", "").Body.Len(),
		w.send("POST", "/groups", `{"`+long+`":1}`).Body.Len(),
		w.send("POST", "/groups", `{"`+long+`":1,"`+long+`":1}`).Body.Len(),
	} {
		if rec > 1500 {
			t.Errorf("an answer of %d bytes", rec)
		}
	}
}

// Whatever comes in, nothing panics and nothing is our fault, and what is let through is what the document describes.
func FuzzRequest(f *testing.F) {
	ops := operations()
	for i := range ops {
		for _, c := range calls[ops[i].id] {
			address, body := c.of(&ops[i])
			path, query, _ := strings.Cut(address, "?")
			_, last, _ := strings.Cut(path[1:], "/")
			last, _, _ = strings.Cut(last, "/")
			f.Add(uint8(i), last, query, body)
		}
		if ops[i].content != nil {
			f.Add(uint8(i), "crm", "path=a", "\x00")
		}
	}
	f.Add(uint8(3), id1, "a=%zz", "{\"name\":\"\\ud800\"}")
	f.Add(uint8(7), id1, "limit=1&limit=2", `{"name":"x","name":"y"}`)
	w := newWorld(f)
	w.role = intact
	r := newRules(f, w.api.Document())
	f.Fuzz(func(t *testing.T, n uint8, id, query, body string) {
		op := &w.api.ops[int(n)%len(w.api.ops)]
		path := wildcard.ReplaceAllLiteralString(op.path, url.PathEscape(id))
		if u, err := url.Parse(path + "?" + query); err != nil || strings.Contains(u.Path, "//") || u.Fragment != "" || slices.Contains(strings.Split(u.Path, "/"), "..") ||
			slices.Contains(strings.Split(u.Path, "/"), ".") || strings.ContainsAny(query, " \t\r\n\x7f") || strings.ContainsFunc(query, func(r rune) bool { return r < ' ' }) || id == "" {
			t.Skip() // not a line that arrives here
		}
		w.took()
		rec := w.send(op.method, path+"?"+query, body, "If-Match", `"3"`)
		asked := w.took()
		if rec.Code >= 500 {
			t.Fatalf("%s %q: %d %s", op.at, body, rec.Code, rec.Body)
		}
		if len(asked) == 0 {
			if rec.Code < 400 {
				t.Fatalf("%s: %d without asking anybody", op.at, rec.Code)
			}
			if err := r.problem(rec.Body.Bytes()); err != nil {
				t.Fatalf("%v\n%s", err, rec.Body)
			}
			return
		}
		if op.body != nil {
			if err := r.request(op, []byte(body)); err != nil {
				t.Fatalf("%s took %q, which the document forbids: %v", op.at, body, err)
			}
		}
		all := fmt.Sprint(asked)
		if op.content != nil {
			all = strings.Replace(all, body, "", 1) // a file may have any bytes, and whoever reads it judges them
		}
		if strings.Contains(all, "00000000-0000-0000-0000-000000000000") || strings.Contains(all, "\x00") {
			t.Fatalf("%s asked %s", op.at, all)
		}
	})
}
