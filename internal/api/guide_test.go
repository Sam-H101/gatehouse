package api

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The examples in docs/api.md are requests that the API takes. A program would find out which of them have gone wrong, a reader would not.
func TestExamplesOfTheGuide(t *testing.T) {
	b, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatal(err)
	}
	var requests []example
	for _, block := range regexp.MustCompile("(?s)```sh\n(.*?)```").FindAllStringSubmatch(string(b), -1) {
		requests = append(requests, examples(t, block[1])...)
	}
	w := newWorld(t)
	w.role = intact
	asked := map[string]bool{}
	for _, x := range requests {
		w.took()
		rec := w.send(x.method, x.address, x.body, x.headers...)
		path, _, _ := strings.Cut(x.address, "?")
		if x.address == documentPath {
			if rec.Code != http.StatusOK {
				t.Errorf("%s: %d", x.address, rec.Code)
			}
			continue
		}
		op := w.at(x.method, path)
		if op == nil {
			t.Errorf("%s %s is not in the table", x.method, x.address)
			continue
		}
		asked[op.tag] = true
		if rec.Code != op.status || len(w.took()) == 0 {
			t.Errorf("%s %s %s\nanswered %d %s", x.method, x.address, x.body, rec.Code, rec.Body)
		}
	}
	if len(requests) < 20 || len(asked) < 8 {
		t.Errorf("found only %d requests about %v", len(requests), asked)
	}
}

func (w *world) at(method, path string) *operation {
	for i := range w.api.ops {
		op := &w.api.ops[i]
		pattern := "^" + wildcard.ReplaceAllString(op.path, "[^/]+") + "$"
		if op.method == method && regexp.MustCompile(pattern).MatchString(path) {
			return op
		}
	}
	return nil
}

type example struct {
	method, address, body string
	headers               []string
}

// examples finds the calls of curl, and of the function each, in a script. It knows as much of the shell as the guide uses.
func examples(t *testing.T, script string) (out []example) {
	variable := func(name string) string {
		switch name {
		case "API":
			return ""
		case "1":
			return "/users?limit=200" // of each
		case "next:+&cursor=$next":
			return "&cursor=next"
		case "REVISION":
			return "3"
		case "DAY":
			return "2026-12-30"
		case "TODAY":
			return "2026-12-31"
		case "AGENT", "BINDING", "CLIENT", "PERSON", "PROJECT", "ROLE", "TOKEN_ID":
			return id1
		}
		t.Errorf("the guide has a variable %q that this test does not know", name)
		return ""
	}
	for _, at := range regexp.MustCompile(`\b(curl -K gatehouse\.curl|each) `).FindAllStringIndex(script, -1) {
		words, rest := split(script[at[0]:], variable)
		if words[0] == "each" {
			out = append(out, example{method: http.MethodGet, address: words[1]})
			continue
		}
		x := example{method: http.MethodGet}
		sends := false
		for i := 3; i < len(words); i++ {
			switch words[i] {
			case "-X":
				i++
				x.method = words[i]
			case "-H":
				i++
				name, value, _ := strings.Cut(words[i], ": ")
				x.headers = append(x.headers, name, value)
			case "--json":
				i++
				x.body, sends = words[i], true
			default:
				if !strings.HasPrefix(words[i], "/") {
					t.Errorf("the guide has the word %q that this test does not know", words[i])
				}
				x.address = words[i]
			}
		}
		if x.body == "@-" {
			if !strings.HasPrefix(rest, "<<JSON") {
				t.Errorf("no text for the body of %s", x.address)
			}
			_, text, _ := strings.Cut(rest, "\n")
			text, _, _ = strings.Cut(text, "\nJSON\n")
			x.body = os.Expand(text, variable)
		}
		if sends && x.method == http.MethodGet { // what --json means
			x.method = http.MethodPost
		}
		out = append(out, x)
	}
	return out
}

// split reads the words of a command up to a pipe, a redirection, the end of the line or a closing parenthesis.
func split(s string, variable func(string) string) (words []string, rest string) {
	word, open := "", false
	end := func() {
		if open {
			words = append(words, word)
		}
		word, open = "", false
	}
	for s != "" {
		switch c := s[0]; {
		case strings.IndexByte("|<>)\n;&", c) >= 0:
			end()
			return words, s
		case c == ' ':
			end()
			s = s[1:]
		case c == '\'':
			text, after, _ := strings.Cut(s[1:], "'")
			word, open, s = word+text, true, after
		case c == '"':
			n := regexp.MustCompile(`^"((?:[^"\\]|\\.)*)"`).FindStringSubmatch(s)
			word, open, s = word+strings.ReplaceAll(os.Expand(n[1], variable), `\"`, `"`), true, s[len(n[0]):]
		default:
			word, open, s = word+string(c), true, s[1:]
		}
	}
	end()
	return words, ""
}
