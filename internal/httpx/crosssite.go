package httpx

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"mime"
	"net/http"

	"example.com/gatehouse/internal/core"
)

const (
	// FormTokenField is the name of the hidden field in every form.
	FormTokenField = "_token"
	// AgainField says that a form was sent without our script from a page on which one click decides something. The answer is the question once more,
	// and only the button of that page decides. See ui.Deciding.
	AgainField = "_again"
	// FormTokenHeader carries the token of a request that a script makes, and of every upload.
	FormTokenHeader = "X-Form-Token" //nolint:gosec // the name of a header

	tokenSize = sha256.Size
)

// FormToken returns the token for the forms of a page. session is the secret value of the session's cookie. The token cannot be
// computed without it and does not reveal it. It looks different on every page, so that a compressed page tells nothing
// about it by its length.
func FormToken(session string) string {
	mask := make([]byte, tokenSize, 2*tokenSize)
	_, _ = rand.Read(mask) // never fails
	return base64.RawURLEncoding.EncodeToString(append(mask, xor(sessionMAC(session), mask)...))
}

func sessionMAC(session string) []byte {
	m := hmac.New(sha256.New, []byte(session))
	m.Write([]byte("gatehouse form token v1"))
	return m.Sum(nil)
}

func xor(a, b []byte) []byte {
	out := make([]byte, len(a))
	subtle.XORBytes(out, a, b)
	return out
}

func validFormToken(session, token string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(token) // skips line breaks, hence the check of the length
	if err != nil || len(b) != 2*tokenSize || len(token) != base64.RawURLEncoding.EncodedLen(2*tokenSize) || session == "" {
		return false
	}
	return hmac.Equal(xor(b[:tokenSize], b[tokenSize:]), sessionMAC(session))
}

// CrossSite protects requests that change something from being sent by other web sites, twice: by what the browser says about
// where the request comes from, and by the form token.
//
// session returns the value of the session cookie that authenticates the request, and "" when there is none or when a bearer
// token authenticates it; other sites cannot send one. It must be the very credential that authentication uses, or the check
// looks at the wrong one. Endpoints that other origins may call (MCP, the token endpoint) stay outside of this handler.
//
// refuse answers a request that is not let through, for pages in place of nil, which means WriteError.
//
// For a form it reads the body, so LimitBody has to come before it.
func CrossSite(session func(*http.Request) string, refuse func(http.ResponseWriter, *http.Request, error)) func(http.Handler) http.Handler {
	if refuse == nil {
		refuse = WriteError
	}
	origin := http.NewCrossOriginProtection()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := origin.Check(r); err != nil {
				refuse(w, r, core.Errorf(core.Forbidden, "the request was sent by another web site").Because(err))
				return
			}
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				next.ServeHTTP(w, r)
				return
			}
			if s := session(r); s != "" {
				token, err := formToken(r)
				if err != nil {
					refuse(w, r, err)
					return
				}
				if !validFormToken(s, token) {
					refuse(w, r, core.Errorf(core.Forbidden, "this page is out of date: reload it and try again"))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func formToken(r *http.Request) (string, error) {
	if t := r.Header.Get(FormTokenHeader); t != "" {
		return t, nil
	}
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/x-www-form-urlencoded" {
		return "", nil
	}
	if err := r.ParseForm(); err != nil {
		if _, ok := errors.AsType[*core.Error](err); ok {
			return "", err
		}
		return "", core.Errorf(core.Invalid, "the form could not be read").Because(err)
	}
	return r.PostForm.Get(FormTokenField), nil // PostForm: a token in the address would end up in logs
}
