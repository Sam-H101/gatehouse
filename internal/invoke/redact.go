package invoke

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/invoke/scan"
)

// Bounds of the arguments in one audit event. The audit log lives long and is read by people who may not see the data itself.
const (
	auditFull  = 32 << 10 // bytes
	auditText  = 200      // bytes of one text
	auditItems = 30       // entries of one array or object
	auditDepth = 6
	masked     = "[masked]"
)

// auditArgs returns the arguments as the tool wants them in the audit log. args is nil when they could not be decoded; then
// only their hash is kept. canonical is what would run. content is catalog.Tool.Content.
func auditArgs(mode catalog.AuditArgs, content []string, args map[string]any, canonical json.RawMessage) (json.RawMessage, string) {
	hash := func() string {
		sum := sha256.Sum256(canonical)
		return hex.EncodeToString(sum[:])
	}
	switch {
	case mode == catalog.AuditNone:
		return nil, ""
	case args == nil || mode == catalog.AuditHash:
		return nil, hash()
	case mode == catalog.AuditFull:
		if len(canonical) <= auditFull {
			return canonical, ""
		}
		return nil, hash()
	}
	// Redacted, the default, and also for a mode that nobody knows.
	b, err := jsonv2.Marshal(redact("", args, 0, content), jsonv2.Deterministic(true))
	if err != nil || len(b) > auditFull {
		return nil, hash()
	}
	return b, ""
}

// redact keeps names and short plain values. It masks what stands under a name that sounds secret or looks like a credential,
// and cuts what is long. Of content it says how much there was.
func redact(name string, v any, depth int, content []string) any {
	if v != nil && secretName(name) {
		return masked
	}
	if v != nil && slices.Contains(content, name) {
		if s, ok := v.(string); ok {
			return fmt.Sprintf("[%d bytes]", len(s))
		}
		return masked
	}
	switch v := v.(type) {
	case string:
		return short(v, auditText)
	case map[string]any:
		if depth >= auditDepth {
			return "[...]"
		}
		out := make(map[string]any, min(len(v), auditItems)+1)
		hidden := namesSecret(v)
		for i, k := range slices.Sorted(maps.Keys(v)) {
			if i == auditItems {
				out["..."] = fmt.Sprintf("[%d more]", len(v)-i)
				break
			}
			if hidden && valueNames[strings.ToLower(k)] {
				out[k] = masked
				continue
			}
			out[short(k, 64)] = redact(k, v[k], depth+1, content)
		}
		return out
	case []any:
		if depth >= auditDepth {
			return "[...]"
		}
		out := make([]any, 0, min(len(v), auditItems)+1)
		for i, e := range v {
			if i == auditItems {
				out = append(out, fmt.Sprintf("[%d more]", len(v)-i))
				break
			}
			out = append(out, redact("", e, depth+1, content))
		}
		return out
	case nil, bool, int64, uint64, float64:
		return v
	}
	return fmt.Sprintf("[%T]", v) // nothing that a schema's Decode returns
}

// short masks before it cuts, because half a credential would not be recognised. Far behind the cut nothing matters.
func short(s string, n int) string {
	size := len(s)
	s, _ = scan.Mask(strings.ToValidUTF8(cutText(s, n+(16<<10)), "\ufffd"))
	if len(s) <= n {
		return s
	}
	return fmt.Sprintf("%s... [%d bytes]", cutText(s, n), size)
}

// cutText returns at most n bytes of s without breaking a character.
func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

var (
	secretParts = []string{
		"password", "passwd", "passphrase", "secret", "token", "credential", "apikey", "accesskey", "privatekey", "signingkey", "encryptionkey",
		"masterkey", "sshkey", "licensekey", "authorization", "cookie", "bearer", "signature", "connectionstring",
	}
	secretWords = []string{"pwd", "pass", "pin", "otp", "auth", "jwt", "dsn", "sig"}

	// {"name": "X-Api-Key", "value": "..."} is how lists of headers and variables look.
	labelNames = []string{"name", "key", "header", "field"}
	valueNames = map[string]bool{"value": true, "values": true, "val": true, "content": true, "data": true}
)

// secretName reports whether a name announces a secret: "client_secret", "X-Api-Key", "dbPassword", "PIN".
func secretName(name string) bool {
	if name == "" {
		return false
	}
	plain := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, cutText(name, 256))
	if slices.ContainsFunc(secretParts, func(p string) bool { return strings.Contains(plain, p) }) {
		return true
	}
	return slices.ContainsFunc(words(name), func(w string) bool { return slices.Contains(secretWords, w) })
}

// words cuts a name at separators and where a capital letter begins a new word.
func words(name string) []string {
	var b strings.Builder
	lower := false
	for _, r := range cutText(name, 256) {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			b.WriteByte(' ')
			lower = false
			continue
		case unicode.IsUpper(r) && lower:
			b.WriteByte(' ')
		}
		lower = !unicode.IsUpper(r)
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.Fields(b.String())
}

func namesSecret(m map[string]any) bool {
	for k, v := range m {
		if s, ok := v.(string); ok && slices.Contains(labelNames, strings.ToLower(k)) && secretName(s) {
			return true
		}
	}
	return false
}
