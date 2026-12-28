package connector

import (
	"net/http"
	"strings"
	"testing"
)

func TestParseChallenge(t *testing.T) {
	for in, want := range map[string]challenge{
		`Bearer`: {},
		``:       {},
		`Bearer resource_metadata="https://a.example.com/x", scope="a b"`: {metadata: "https://a.example.com/x", scope: "a b"},
		`bearer RESOURCE_METADATA = "https://a.example.com/x" , error=x`:  {metadata: "https://a.example.com/x", code: "x"},
		`Bearer error="insufficient_scope",scope=a`:                       {code: "insufficient_scope", scope: "a"},
		`Basic realm="Bearer scope=no", Bearer scope="yes"`:               {scope: "yes"},
		`Bearer scope="yes", Basic scope="no", error="no"`:                {scope: "yes"},
		`Negotiate dGVzdA==, Bearer error="x"`:                            {code: "x"},
		`Bearer scope="a \"b\" \\", error=y`:                              {scope: `a "b" \`, code: "y"},
		`Bearer scope="first", scope="second"`:                            {scope: "first"},
		`Bearer scope="open`:                                              {},
		`Digest scope=no`:                                                 {},
		`scope=no`:                                                        {},
		`Bearer error=, scope=z`:                                          {scope: "z"},
		"Basic realm=x\nBearer error=second":                              {code: "second"},
		`(((`:                                                             {},
	} {
		h := http.Header{}
		for line := range strings.SplitSeq(in, "\n") {
			h.Add("WWW-Authenticate", line)
		}
		if got := parseChallenge(h); got != want {
			t.Errorf("%s: %+v", in, got)
		}
	}
}

func FuzzChallenge(f *testing.F) {
	for _, s := range []string{`Bearer a="b\"c", d=e`, `Basic x, Bearer scope="a b"`, `Bearer "`, `=,=,"`, `Bearer scope=`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		c := parseChallenge(http.Header{"Www-Authenticate": {line}})
		for _, got := range []string{c.metadata, c.scope, c.code} {
			if len(got) > len(line) {
				t.Errorf("%q has grown to %q", line, got)
			}
		}
		if (c != challenge{}) && !strings.Contains(strings.ToLower(line), "bearer") {
			t.Errorf("%q: %+v is not about a bearer token", line, c)
		}
		for _, right := range rightsOf(strings.Fields(c.scope)) {
			if !ValidRight(right) || strings.ContainsAny(right, " \"\\\n") {
				t.Errorf("%q", right)
			}
		}
	})
}

func FuzzTokens(f *testing.F) {
	for _, body := range []string{
		`{"access_token":"access-0123456789","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh-0123456789","scope":"a b"}`,
		`{"access_token":"access-0123456789","expires_in":"3600"}`, `{"access_token":"access-0123456789","expires_in":1e400,"refresh_token":null}`,
		`{"error":"invalid_grant","error_description":"x"}`, `{"error":{"code":1}}`, `<html>`, ``,
	} {
		f.Add(200, []byte(body))
		f.Add(400, []byte(body))
	}
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		got, bad := parseTokens(&heard{status: status, body: body})
		if (got == nil) == (bad == nil) {
			t.Fatalf("%+v and %v", got, bad)
		}
		if got != nil && (!tokenLike(got.access) || got.refresh != "" && !tokenLike(got.refresh) || got.life < 0 || len(got.rights(nil, nil)) > maxRights || status < 200 || status > 299) {
			t.Errorf("%d %q: %+v", status, body, got)
		}
		if bad != nil && known(bad.code) != bad.code {
			t.Errorf("%q: a word of the server stays: %q", body, bad.code)
		}
	})
}
