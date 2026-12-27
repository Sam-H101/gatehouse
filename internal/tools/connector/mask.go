package connector

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/url"
	"slices"
	"strings"
)

// hidden stands where a credential was. It is not longer than the shortest credential, so an answer never grows.
const hidden = "[secret]"

// masker takes the credentials of a connector out of what its API answers. Some APIs repeat the request in their errors, and an open "echo" would
// hand the credential to everybody who may use one operation.
type masker struct {
	r       *strings.Replacer
	max     int // the length of the longest form
	secrets []string
	forms   []string
}

// newMasker knows the secrets in the forms in which they travel or are printed.
func newMasker(secrets ...string) *masker {
	var forms []string
	for _, s := range secrets {
		if len(s) < MinCredential {
			continue
		}
		escaped, _ := json.Marshal(s) // a string always works
		inJSON := strings.Trim(string(escaped), `"`)
		forms = append(forms, s, inJSON, html.EscapeString(s), url.QueryEscape(s), url.PathEscape(s), lowerEscapes(url.QueryEscape(s)), lowerEscapes(url.PathEscape(s)),
			base64.StdEncoding.EncodeToString([]byte(s)), base64.RawStdEncoding.EncodeToString([]byte(s)),
			base64.URLEncoding.EncodeToString([]byte(s)), base64.RawURLEncoding.EncodeToString([]byte(s)))
	}
	// The longest first: where two forms begin at the same place, the shorter one would leave the end of the other.
	slices.SortFunc(forms, func(a, b string) int { return cmp.Or(cmp.Compare(len(b), len(a)), cmp.Compare(a, b)) })
	m := &masker{secrets: secrets, forms: slices.Compact(forms)}
	var pairs []string
	for _, f := range m.forms {
		pairs = append(pairs, f, hidden)
		m.max = max(m.max, len(f))
	}
	m.r = strings.NewReplacer(pairs...)
	return m
}

// and makes a masker that knows another secret as well.
func (m *masker) and(secret string) *masker {
	if m == nil {
		return newMasker(secret)
	}
	return newMasker(append(slices.Clone(m.secrets), secret)...)
}

// in reports whether there is a credential in a file, where nothing can be taken out.
func (m *masker) in(b []byte) bool {
	return m != nil && slices.ContainsFunc(m.forms, func(f string) bool { return bytes.Contains(b, []byte(f)) })
}

func (m *masker) longest() int {
	if m == nil {
		return 0
	}
	return m.max
}

func (m *masker) text(s string) string {
	if m == nil {
		return s
	}
	return m.r.Replace(s)
}

// lowerEscapes writes %2F as %2f.
func lowerEscapes(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			for j := i + 1; j <= i+2; j++ {
				if b[j] >= 'A' && b[j] <= 'F' {
					b[j] += 'a' - 'A'
				}
			}
			i += 2
		}
	}
	return string(b)
}
