package authn

import (
	"errors"
	"net/http"
	"time"

	"golang.org/x/oauth2"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// Changes that give something away need a recent proof of who the person is (auth.fresh_sign_in). What counts is when the provider last
// saw that proof, and not when the browser came back from there: with single sign-on a provider sends people back without asking
// anything, and then everybody at an open browser could renew the session by one click.
//
// So every sign-in asks the provider for that time, and signing in again demands a new proof and checks that there was one. A provider
// that has answered an old time is not believed. One that names no time at all breaks OpenID Connect. It is believed unless
// auth.issuers[].require_auth_time is set, with a warning in the log and a mark in the audit log.

const (
	// anyAge makes a provider name the time of the proof, which it has to do when a request limits its age, and demands nothing by that.
	anyAge = "31536000" // a year
	// clockSkew is how far a provider's clock may be off before its times are compared with ours instead of with each other.
	clockSkew = 5 * time.Minute
	// sameMoment allows for clocks that differ a little and for times in whole seconds.
	sameMoment = 30 * time.Second
	// soon is how much time has to be left when somebody opens a form that needs a recent sign-in, for filling it in.
	soon = 2 * time.Minute
)

var (
	errOtherPerson = errors.New("somebody else signed in")
	errNotAsked    = errors.New("the provider did not ask for a new proof of who the person is")
)

const (
	msgOtherPerson = "You signed in as somebody else. To go on as that person, sign out of Gatehouse first."
	msgNotAsked    = "Your sign-in provider did not ask you to prove who you are, so this does not count as signing in again. " +
		"Sign out at the provider, then sign in again."
)

// proofOptions are the parameters of an authorization request that are about the proof.
func proofOptions(anew bool) []oauth2.AuthCodeOption {
	if anew {
		return []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0")}
	}
	return []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("max_age", anyAge)}
}

// provenAt returns when the person proved who they are, on our clock and never in the future. It is false when the provider does not say
// so, or says something that cannot be true. issued is the time in the ID token, which was made a moment ago: the difference between two times
// of the provider is right even when its clock is not.
func provenAt(claim any, issued, now time.Time) (time.Time, bool) {
	seconds, ok := claim.(float64)
	if !ok || seconds < 1 || seconds > 1<<33 {
		return time.Time{}, false
	}
	if d := now.Sub(issued); d > clockSkew || d < -clockSkew {
		issued = now
	}
	age := issued.Sub(time.Unix(int64(seconds), 0))
	if age < -clockSkew {
		return time.Time{}, false
	}
	return now.Add(-max(age, 0)), true
}

// RequireFresh goes around a page with a form that needs a recent sign-in, inside Require. Whoever opens it too late signs in again first and
// comes back. Without it they would hear so only after they have filled in the form, and would lose it. It is a convenience: the
// decision about the change itself is made by admin.Guard.
func (s *Sessions) RequireFresh(next http.Handler) http.Handler {
	fresh := s.o.Auth.FreshSignIn
	fresh -= min(soon, fresh/2)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := core.PrincipalFrom(r.Context())
		if r.Method == http.MethodGet && p != nil && p.Credential == core.Session && s.o.Now().Sub(p.SignedInAt) > fresh {
			noStore(w)
			http.Redirect(w, r, httpx.SignInAgain(r), http.StatusSeeOther) //nolint:gosec // G710: a fixed path of ours with escaped parameters
			return
		}
		next.ServeHTTP(w, r)
	})
}
