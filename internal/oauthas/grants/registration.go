package grants

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Registration is what a client said about itself when it registered (RFC 7591). Nobody has checked any of it.
//
// The registration is not stored. It is the client id itself, as in appendix A.5.2 of the RFC, so that a flood of registrations costs
// nothing, and two installations of one program get one id and need one approval. The id is not signed, because it is worth nothing by
// itself: a client can do something once an administrator has approved exactly this id, which is what makes its content binding.
type Registration struct {
	Name         string   `json:"n"`
	RedirectURIs []string `json:"r"`
	// Refresh: the client can use refresh tokens. Every such client uses authorization codes and has no secret.
	Refresh bool `json:"t,omitzero"`
}

const (
	registrationPrefix = "self."
	maxRegistration    = 1600 // characters of the id: it is in every address of a sign-in and in every token
	maxRegisteredName  = 100
	maxRedirects       = 10
)

// Errors of ClientID. Their texts may go to the client.
var (
	ErrRedirect     = errors.New("a redirect address cannot be used")
	ErrRegistration = errors.New("the registration has no redirect address, or it is too long")
)

// ClientID returns the id of a client with this registration.
func (r Registration) ClientID() (string, error) {
	r.Name = plainName(r.Name)
	r.RedirectURIs = slices.Clone(r.RedirectURIs)
	for i, a := range r.RedirectURIs {
		if len(a) > maxRegistration {
			return "", ErrRegistration
		}
		u, err := redirect(a)
		if err != nil {
			return "", err
		}
		if u.Scheme == "http" && u.Port() != "" {
			// Any port fits a loopback address (RFC 8252, section 7.3). Some programs take another one for each installation, and each would
			// need an approval of its own.
			r.RedirectURIs[i] = withoutPort(u)
		}
	}
	slices.Sort(r.RedirectURIs)
	r.RedirectURIs = slices.Compact(r.RedirectURIs)
	b, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrRegistration, err)
	}
	id := registrationPrefix + base64.RawURLEncoding.EncodeToString(b)
	if n := len(r.RedirectURIs); n == 0 || n > maxRedirects || len(id) > maxRegistration {
		return "", ErrRegistration
	}
	return id, nil
}

// SelfRegistered returns the registration behind the id of a client that registered itself. It is false for every other id, and for one that
// ClientID does not make: a client has one id and not several that look alike.
func SelfRegistered(clientID string) (Registration, bool) {
	var r Registration
	text, ok := strings.CutPrefix(clientID, registrationPrefix)
	if !ok || len(clientID) > maxRegistration {
		return r, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || json.Unmarshal(b, &r) != nil {
		return Registration{}, false
	}
	if again, err := r.ClientID(); err != nil || again != clientID {
		return Registration{}, false
	}
	return r, true
}

// plainName keeps what can stand on a page without moving or hiding other text there.
func plainName(s string) string {
	s = strings.Map(func(c rune) rune {
		if c == utf8.RuneError || !unicode.IsPrint(c) || unicode.In(c, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			return -1
		}
		return c
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > maxRegisteredName {
		s = strings.TrimSpace(string([]rune(s)[:maxRegisteredName]))
	}
	return s
}

// redirect holds an address to the rules for every client, so that nobody waits for an approval that cannot be given. Only our own addresses are
// not known here: the approval refuses those.
func redirect(s string) (*url.URL, error) {
	if err := (Addresses{}).Redirect(s); err != nil {
		return nil, fmt.Errorf("%w: it %w", ErrRedirect, err)
	}
	return url.Parse(s)
}

func withoutPort(u *url.URL) string {
	c := *u
	c.Host = u.Hostname()
	if strings.Contains(c.Host, ":") {
		c.Host = strings.TrimSuffix(net.JoinHostPort(c.Host, ""), ":")
	}
	return c.String()
}
