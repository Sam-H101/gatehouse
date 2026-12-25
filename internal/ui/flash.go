package ui

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"example.com/gatehouse/internal/authn"
)

// A flash is a message for the page after a redirect. It travels in a cookie of its own and nothing is stored here. Its code is made with
// the value of the session's cookie, so nobody else can put words on a page: not a link, not another host of the domain, and not somebody
// who signed in on the same browser before.
type flash struct {
	Tone  Tone   `json:"tone"`
	Text  string `json:"text"`
	Path  string `json:"path"`  // the page it is for: another tab that loads first must not take it
	Until int64  `json:"until"` // Unix time
}

const (
	flashCookie = "__Host-gatehouse-flash"
	flashLife   = time.Minute
	flashText   = 300 // characters; a browser drops a cookie above 4 KiB without a word
)

func flashCode(session string, payload []byte) []byte {
	m := hmac.New(sha256.New, []byte(session))
	m.Write([]byte("gatehouse flash v1\x00"))
	m.Write(payload)
	return m.Sum(nil)
}

func newFlashCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: flashCookie, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

func setFlash(w http.ResponseWriter, r *http.Request, now time.Time, tone Tone, to, text string) {
	session := authn.SessionToken(r)
	if session == "" || text == "" {
		return
	}
	if u, err := url.Parse(to); err == nil {
		to = u.Path
	}
	payload, err := json.Marshal(flash{tone, cut(strings.ToValidUTF8(text, "\uFFFD"), flashText), to, now.Add(flashLife).Unix()})
	if err != nil {
		return // cannot happen: every text is valid
	}
	value := base64.RawURLEncoding.EncodeToString(append(flashCode(session, payload), payload...))
	http.SetCookie(w, newFlashCookie(value, int(flashLife/time.Second)))
}

// takeFlash returns the message for this page, if there is one, and removes it from the browser.
func takeFlash(w http.ResponseWriter, r *http.Request, now time.Time) *flash {
	c, err := r.Cookie(flashCookie)
	if err != nil {
		return nil
	}
	f, ok := readFlash(authn.SessionToken(r), c.Value, now)
	if ok && f.Path != r.URL.Path {
		return nil // for another tab, which may still load
	}
	http.SetCookie(w, newFlashCookie("", -1))
	if !ok {
		return nil
	}
	return &f
}

func readFlash(session, value string, now time.Time) (f flash, ok bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if session == "" || err != nil || len(b) < sha256.Size {
		return f, false
	}
	payload := b[sha256.Size:]
	if !hmac.Equal(b[:sha256.Size], flashCode(session, payload)) || json.Unmarshal(payload, &f) != nil {
		return flash{}, false
	}
	return f, now.Unix() <= f.Until
}

// cut shortens a text to n characters and shows that it did.
func cut(s string, n int) string {
	i := 0
	for at := range s {
		if i == n-1 {
			if rest := s[at:]; len([]rune(rest)) > 1 {
				return s[:at] + "…"
			}
			return s
		}
		i++
	}
	return s
}
