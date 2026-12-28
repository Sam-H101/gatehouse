package connector

import (
	"net/http"
	"slices"
	"strings"
)

// challenge is what a server says in WWW-Authenticate about the bearer token that it wants, or that it did not take (RFC 6750, 3, and RFC 9728, 5.1). Every
// word of it is text of the server.
type challenge struct {
	metadata string // resource_metadata: where the server describes how to sign in
	scope    string
	code     string // error
}

// insufficient: the token is good and does not have the right for this. Another token of the same sign-in would not have it either.
func (c *challenge) insufficient() bool { return c.code == "insufficient_scope" }

// parseChallenge looks for Bearer among all that a server offers. There can be several lines and several schemes in a line. What was said first counts.
func parseChallenge(h http.Header) (c challenge) {
	for _, line := range h.Values("WWW-Authenticate") {
		bearerParams(line, func(name, value string) {
			for _, m := range []struct {
				name string
				to   *string
			}{{"resource_metadata", &c.metadata}, {"scope", &c.scope}, {"error", &c.code}} {
				if name == m.name && *m.to == "" {
					*m.to = value
				}
			}
		})
	}
	return c
}

// bearerParams goes through one line: scheme name=value, name="value", scheme ... A comma stands between parameters and also between schemes, so a word is the
// name of a scheme when no "=" follows it.
func bearerParams(line string, found func(name, value string)) {
	const between = " \t,"
	scheme := ""
	for rest := strings.TrimLeft(line, between); rest != ""; rest = strings.TrimLeft(rest, between) {
		end := strings.IndexFunc(rest, func(r rune) bool { return !tokenRune(r) })
		if end < 0 {
			return // the name of a scheme without parameters
		}
		if end == 0 { // nothing that could stand here
			rest = rest[1:]
			continue
		}
		word := rest[:end]
		value, isParam := strings.CutPrefix(strings.TrimLeft(rest[end:], " \t"), "=")
		if !isParam {
			scheme, rest = word, rest[end:]
			continue
		}
		var text string
		if text, rest, isParam = paramValue(strings.TrimLeft(value, " \t")); !isParam {
			return
		}
		if strings.EqualFold(scheme, "Bearer") {
			found(strings.ToLower(word), text)
		}
	}
}

// paramValue reads a value and returns what is behind it. Not ok: a quote that nobody closed.
func paramValue(s string) (value, rest string, ok bool) {
	if !strings.HasPrefix(s, `"`) {
		end := strings.IndexAny(s, " \t,")
		if end < 0 {
			end = len(s)
		}
		return s[:end], s[end:], true
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '"':
			return b.String(), s[i+1:], true
		case s[i] == '\\' && i+1 < len(s):
			i++
		}
		b.WriteByte(s[i])
	}
	return "", "", false
}

func tokenRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)
}

const (
	maxRights = 50
	maxRight  = 100
	// Lasting is the one right that Gatehouse knows by name: with it, a server gives a token that new ones can be had for.
	Lasting = "offline_access"
)

// rightsOf keeps the words that can be a scope (RFC 6749, 3.3), each once, and not more than a person can look through.
func rightsOf(words []string) []string {
	out := []string{}
	for _, w := range words {
		if len(out) == maxRights {
			break
		}
		if ValidRight(w) && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

// ValidRight reports whether a word can be a scope, and is short enough to be shown.
func ValidRight(w string) bool {
	return w != "" && len(w) <= maxRight && !strings.ContainsFunc(w, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' })
}
