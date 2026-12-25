// Package scan finds credentials in text by their form and masks them. It is a net below the rules that keep secrets out of
// tool results in the first place: it knows common formats and nothing else, so it can miss one.
package scan

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// rule recognises one format. Looking for a fixed text first keeps the search fast: expressions run only where it occurs.
type rule struct {
	kind   string
	prefix string
	re     *regexp.Regexp // matched at the prefix; a group limits what is masked
	inWord bool           // may follow a letter, a digit or an underscore: the format is too special for an accident
	check  func(string) bool
}

const (
	private = "-----BEGIN "
	endMark = "-----END "
)

func rules(kind, expression string, inWord bool, prefixes ...string) (out []rule) {
	for _, p := range prefixes {
		out = append(out, rule{kind: kind, prefix: p, inWord: inWord, re: regexp.MustCompile(`\A` + regexp.QuoteMeta(p) + expression)})
	}
	return out
}

var all = slices.Concat(
	rules("gatehouse token", `[0-9A-Za-z]{43}_[0-9a-f]{8}`, true, "ght_"),
	rules("gatehouse token", `[0-9A-Za-z]{20,}(?:_[0-9a-f]{8})?`, false, "ght_"),
	rules("github token", `[0-9A-Za-z_]{36,}`, false, "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
	rules("github token", `[0-9A-Za-z_]{60,}`, false, "github_pat_"),
	rules("gitlab token", `[0-9A-Za-z_.-]{20,}`, false, "glpat-", "gldt-", "glrt-", "glcbt-", "glptt-", "glft-", "glsoat-", "gloas-", "glagent-"),
	rules("slack token", `[0-9A-Za-z-]{10,}`, false, "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-", "xoxe.", "xapp-"),
	rules("aws access key", `[0-9A-Z]{16}\b`, false, "AKIA", "ASIA"),
	rules("aws secret key", `["']?\s{0,5}[=:]\s{0,5}["']?([0-9A-Za-z/+]{40})`, true, "aws_secret_access_key", "AWS_SECRET_ACCESS_KEY", "SecretAccessKey"),
	rules("azure key", `[0-9A-Za-z+/]{40,}={0,2}`, false, "AccountKey=", "SharedAccessKey="),
	rules("google key", `[0-9A-Za-z_-]{35}`, false, "AIza"),
	rules("google token", `[0-9A-Za-z_-]{24,}`, false, "GOCSPX-", "ya29."),
	rules("stripe key", `[0-9A-Za-z]{16,}`, false, "sk_live_", "rk_live_", "sk_test_", "rk_test_", "whsec_"),
	rules("model provider key", `[0-9A-Za-z_-]{20,}`, false, "sk-ant-", "sk-proj-", "sk-svcacct-"),
	rules("model provider key", `[0-9A-Za-z]{40,}`, false, "sk-"),
	rules("package registry token", `[0-9A-Za-z]{36}`, false, "npm_"),
	rules("package registry token", `[0-9A-Za-z_-]{50,}`, false, "pypi-"),
	rules("package registry token", `[0-9A-Za-z_-]{20,}`, false, "dckr_pat_"),
	rules("access token", `[0-9A-Za-z]{30,}`, false, "hf_"),
	rules("access token", `[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}`, false, "SG."),
	rules("age key", `[0-9A-Z]{50,}`, false, "AGE-SECRET-KEY-1"),
	rules("signed token", `[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}(?:\.[0-9A-Za-z_-]*){1,3}`, false, "eyJ"),
	checked(hasDigit, rules("bearer token", `([0-9A-Za-z._~+/-]{20,}=*)`, false, "Bearer ", "bearer ", "BEARER ")),
	checked(isBasic, rules("password", `([0-9A-Za-z+/]{8,}={0,2})`, false, "Basic ", "basic ", "BASIC ")),
	checked(isPassword, rules("password", `[^\s/:@"'<>\\]{0,100}:([^\s/@"'<>\\]{3,200})@`, true, "://")),
)

func checked(f func(string) bool, rs []rule) []rule {
	for i := range rs {
		rs[i].check = f
	}
	return rs
}

func hasDigit(s string) bool { return strings.ContainsAny(s, "0123456789") }

func isBasic(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && utf8.Valid(b) && bytes.IndexByte(b, ':') >= 0
}

// isPassword leaves placeholders such as ${PASSWORD} readable.
func isPassword(s string) bool { return !strings.ContainsAny(s[:1], "$<{*[%") }

type span struct {
	from, to int
	kind     string
}

// Mask replaces every credential it finds by "[masked: <kind>]" and counts them by kind. found is nil when there is none, and
// then masked is text itself.
func Mask(text string) (masked string, found map[string]int) {
	spans := find(text)
	if len(spans) == 0 {
		return text, nil
	}
	var b strings.Builder
	found, last := map[string]int{}, 0
	for _, s := range spans {
		found[s.kind]++
		b.WriteString(text[last:s.from])
		b.WriteString("[masked: " + s.kind + "]")
		last = s.to
	}
	b.WriteString(text[last:])
	return b.String(), found
}

// find returns what to mask, in order and without overlaps.
func find(text string) []span {
	spans := privateKeys(text)
	for i := range all {
		r := &all[i]
		for at := 0; ; {
			n := strings.Index(text[at:], r.prefix)
			if n < 0 {
				break
			}
			from := at + n
			at = from + len(r.prefix)
			if !r.inWord && from > 0 && isWord(text[from-1]) {
				continue
			}
			m := r.re.FindStringSubmatchIndex(text[from:])
			if m == nil {
				continue
			}
			lo, hi := m[0], m[1]
			if len(m) == 4 {
				lo, hi = m[2], m[3]
			}
			if r.check != nil && !r.check(text[from+lo:from+hi]) {
				continue
			}
			spans = append(spans, span{from + lo, from + hi, r.kind})
			at = max(at, from+hi)
		}
	}
	slices.SortStableFunc(spans, func(a, b span) int { return a.from - b.from })
	out := spans[:0]
	for _, s := range spans {
		if n := len(out); n > 0 && s.from < out[n-1].to {
			out[n-1].to = max(out[n-1].to, s.to)
			continue
		}
		out = append(out, s)
	}
	return out
}

func isWord(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_'
}

const (
	maxKey  = 64 << 10 // from BEGIN to END
	keyLine = 40       // base64 characters in a row that make a body a key and not a text about keys
)

// privateKeys finds PEM blocks with a private key, also inside source code or JSON, where line ends are written as \n. A block
// without an end was cut off somewhere: then everything that still looks like its body goes.
func privateKeys(text string) (spans []span) {
	next := -1 // where the next end is; looked for once and not again for every beginning
	for at := 0; ; {
		n := strings.Index(text[at:], private)
		if n < 0 {
			return spans
		}
		from := at + n
		at = from + len(private)
		label, _, ok := strings.Cut(text[at:min(len(text), at+80)], "-----")
		if !ok || !strings.HasSuffix(label, "PRIVATE KEY") && !strings.HasSuffix(label, "PRIVATE KEY BLOCK") {
			continue
		}
		body := at + len(label) + len("-----")
		window := text[body:min(len(text), body+maxKey)]
		if next < body {
			if next = strings.Index(text[body:], endMark); next >= 0 {
				next += body
			} else {
				next = len(text)
			}
		}
		length, to := next-body, next+len(endMark)
		if length < len(window) {
			if dashes := strings.Index(text[to:min(len(text), to+80)], "-----"); dashes >= 0 {
				to += dashes + len("-----")
			}
		} else {
			length = 0
			for length < len(window) && (isBase64(window[length]) || strings.IndexByte(" \t\r\n\\", window[length]) >= 0) {
				length++
			}
			to = body + length
		}
		if !hasKeyLine(window[:length]) {
			continue
		}
		spans = append(spans, span{from, to, "private key"})
		at = to
	}
}

func isBase64(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '+' || c == '/' || c == '='
}

func hasKeyLine(s string) bool {
	run := 0
	for i := range len(s) {
		if !isBase64(s[i]) {
			run = 0
		} else if run++; run >= keyLine {
			return true
		}
	}
	return false
}

// MaskJSON masks credentials in the names and strings of a JSON value. Numbers keep every digit. The error means that raw is
// not strict JSON, or that two names became equal; then the value must not be used.
func MaskJSON(raw json.RawMessage) (json.RawMessage, map[string]int, error) {
	if !raw.IsValid() {
		return nil, nil, errors.New("scan: not valid JSON")
	}
	if !suspicious(raw) {
		return raw, nil, nil
	}
	var out bytes.Buffer
	d, e := jsontext.NewDecoder(bytes.NewReader(raw)), jsontext.NewEncoder(&out)
	var found map[string]int
	for {
		k := d.PeekKind()
		var err error
		switch k {
		case '"':
			var t jsontext.Token
			if t, err = d.ReadToken(); err == nil {
				s, n := Mask(t.String())
				found = Add(found, n)
				err = e.WriteToken(jsontext.String(s))
			}
		case '{', '}', '[', ']':
			var t jsontext.Token
			if t, err = d.ReadToken(); err == nil {
				err = e.WriteToken(t)
			}
		default:
			var v jsontext.Value
			if v, err = d.ReadValue(); err == nil {
				err = e.WriteValue(v)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, errors.New("scan: the value cannot be masked")
		}
	}
	if found == nil {
		return raw, nil, nil
	}
	return bytes.TrimSpace(out.Bytes()), found, nil
}

// suspicious reports whether raw can hold anything to mask. An escaped character may hide it: \u0041 is A, and \/ is /.
func suspicious(raw []byte) bool {
	if bytes.Contains(raw, []byte(`\u`)) || bytes.Contains(raw, []byte(`\/`)) || bytes.Contains(raw, []byte(private)) {
		return true
	}
	return slices.ContainsFunc(all, func(r rule) bool { return bytes.Contains(raw, []byte(r.prefix)) })
}

// Add adds the counts of b to a.
func Add(a, b map[string]int) map[string]int {
	if a == nil {
		return b
	}
	for k, n := range b {
		a[k] += n
	}
	return a
}
