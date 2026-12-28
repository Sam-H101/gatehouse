package ui

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"
	"uuid"

	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
)

// Handler is a screen, or what a form does, for somebody who is signed in. It either answers and returns nil, or it returns an error and
// has not answered.
type Handler func(w http.ResponseWriter, r *http.Request, p *core.Principal) error

const (
	formSize = 256 << 10 // the largest form is a role with its grants or a client with its keys
	formTime = 10 * time.Second

	// Code has up to 256 KiB, and a form writes some of its characters as three or six.
	codeSize = 2 << 20
	codeTime = 60 * time.Second
)

// Handle makes an http.Handler. It is the only way in for a screen: nobody gets through without a session, a request that changes
// something needs the token of our own forms whatever stands in front of this handler, and errors become pages.
//
// It does not ask the policy. The service layer does that for each method, and a screen shows what it returns.
func (u *UI) Handle(h Handler) http.Handler { return u.handle(h, formSize, formTime) }

// HandleCode is Handle for a form with a CodeField, which can be much larger than any other.
func (u *UI) HandleCode(h Handler) http.Handler { return u.handle(h, codeSize, codeTime) }

func (u *UI) handle(h Handler, size int64, within time.Duration) http.Handler {
	run := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := core.PrincipalFrom(r.Context())
		if p == nil || p.Credential != core.Session || authn.SessionToken(r) == "" { // without a cookie the token of a form was not checked
			u.refuse(w, r, core.Errorf(core.Unauthenticated, "your session has ended"))
			return
		}
		sw := &startedWriter{ResponseWriter: w}
		err := h(sw, r, p)
		switch {
		case err == nil:
		case sw.started: // a download that broke off; the browser sees it, because the answer does not end as it should
			logFailure(r, core.Public(err), err)
			panic(http.ErrAbortHandler)
		default:
			u.refuse(w, r, err)
		}
	})
	guarded := httpx.LimitBody(size, within)(httpx.CrossSite(authn.SessionToken, u.refuse)(run))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > size { // LimitBody would answer with JSON
			u.refuse(w, r, core.Errorf(core.TooLarge, "this form is larger than %d KiB", size>>10))
			return
		}
		guarded.ServeHTTP(w, r)
	})
}

type startedWriter struct {
	http.ResponseWriter
	started bool
}

func (w *startedWriter) WriteHeader(status int) {
	w.started = w.started || status >= 200
	w.ResponseWriter.WriteHeader(status)
}

func (w *startedWriter) Write(b []byte) (int, error) {
	w.started = true
	return w.ResponseWriter.Write(b)
}
func (w *startedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Done ends an action that worked: the browser goes to another page of ours, which shows the message once. A reload does not repeat
// the action.
//
//	return s.ui.Done(w, r, ui.AgentPath(a.Slug), "The agent "+a.Name+" was created.")
func (u *UI) Done(w http.ResponseWriter, r *http.Request, to, message string) error {
	return u.leave(w, r, to, Good, message)
}

// Stop is Done for an action that did not work and has no form to show again. The message comes from a *core.Error. A refusal has a page of its
// own: whoever has no right to the action may not be able to open the page that it would lead to.
func (u *UI) Stop(w http.ResponseWriter, r *http.Request, to string, err error) error {
	f, ok := faultsOf(err)
	if !ok || core.Is(err, core.Forbidden) {
		return err
	}
	if e := core.Public(err); httpx.Status(e.Kind) >= http.StatusInternalServerError {
		logFailure(r, e, err)
	}
	return u.leave(w, r, to, Bad, f[0].Text)
}

// Tell is Done for something that came out in another way than hoped for. tone says how to take the message.
func (u *UI) Tell(w http.ResponseWriter, r *http.Request, to string, tone Tone, message string) error {
	return u.leave(w, r, to, tone, message)
}

// Explain is what a person may read about an error, for a page that goes on after it. The log hears of the errors that are our own.
func Explain(r *http.Request, err error) string {
	e := core.Public(err)
	if httpx.Status(e.Kind) >= http.StatusInternalServerError {
		logFailure(r, e, err)
	}
	return sentence(e.Message)
}

func (u *UI) leave(w http.ResponseWriter, r *http.Request, to string, tone Tone, message string) error {
	if local := authn.LocalPath(to); local != to {
		return errors.New("ui: a redirect that does not stay here")
	}
	setFlash(w, r, u.o.Now(), tone, to, message)
	http.Redirect(w, r, to, http.StatusSeeOther) //nolint:gosec // G710: LocalPath has checked it
	return nil
}

// Retry shows a form again, with what is wrong: at the field that the error names, and in a list above the form. Pass the view with
// the values that were entered. An error that the person cannot correct at the form is returned as it is.
//
//	if err != nil {
//		return s.ui.Retry(w, r, err, s.agentForm(in))
//	}
func (u *UI) Retry(w http.ResponseWriter, r *http.Request, err error, v View) error {
	f, ok := faultsOf(err)
	if !ok {
		return err
	}
	e := core.Public(err)
	v.Status, v.faults = httpx.Status(e.Kind), f
	if v.Status >= http.StatusInternalServerError {
		logFailure(r, e, err)
	}
	retryAfter(w, e)
	return u.Show(w, r, v)
}

// refuse shows an error of a handler, inside the frame if possible.
func (u *UI) refuse(w http.ResponseWriter, r *http.Request, err error) {
	e := core.Public(err)
	if e.Kind == core.NeedsSignIn {
		v := View{Title: "Sign in again", Status: http.StatusForbidden, Body: signInAgain(sentence(e.Message), httpx.SignInAgain(r))}
		if err := u.Show(w, r, v); err == nil {
			return
		}
	}
	if core.PrincipalFrom(r.Context()) == nil || e.Kind == core.Unauthenticated {
		Refuse(w, r, err)
		return
	}
	status := httpx.Status(e.Kind)
	if status >= http.StatusInternalServerError {
		logFailure(r, e, err)
	}
	retryAfter(w, e)
	if err := u.Show(w, r, View{Title: statusTitle(status), Status: status, Body: errorBody(failure(r, status, sentence(e.Message)))}); err != nil {
		httpx.WriteError(w, r, err)
	}
}

// Refuse shows an error of a handler that has no UI at hand. Only the text of a *core.Error reaches the person.
func Refuse(w http.ResponseWriter, r *http.Request, err error) {
	e := core.Public(err)
	status := httpx.Status(e.Kind)
	if status >= http.StatusInternalServerError {
		logFailure(r, e, err)
	}
	retryAfter(w, e)
	ErrorPage(w, r, status, sentence(e.Message))
}

func logFailure(r *http.Request, e *core.Error, err error) {
	log := httpx.Logger(r.Context())
	if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
		log.DebugContext(r.Context(), "the browser went away")
		return
	}
	log.LogAttrs(r.Context(), slog.LevelError, "a page failed", slog.String("kind", string(e.Kind)), slog.String("error", httpx.ErrorText(core.ForLog(err))))
}

func retryAfter(w http.ResponseWriter, e *core.Error) {
	if e.Kind == core.Limited || e.Kind == core.Unavailable {
		w.Header().Set("Retry-After", httpx.RetryAfter(e.RetryAfter))
	}
}

// ErrorPage shows an error to a person, without the navigation. It is an authn.ErrorPage.
func ErrorPage(w http.ResponseWriter, r *http.Request, status int, message string) {
	send(w, r, status, bare(statusTitle(status), errorBody(failure(r, status, message))))
}

// NotFound answers for every address that does not exist.
func NotFound(w http.ResponseWriter, r *http.Request) {
	ErrorPage(w, r, http.StatusNotFound, "There is nothing at this address.")
}

func statusTitle(status int) string {
	if t := http.StatusText(status); t != "" {
		return t
	}
	return "Error"
}

// problem is what an error page says.
type problem struct {
	Message string
	Request string // id for the support
	SignIn  string // address of the sign-in, when that is what helps
	Back    string // address of the form that was sent; our script fills it in again
}

func failure(r *http.Request, status int, message string) problem {
	p := problem{Message: message}
	if id := httpx.RequestID(r.Context()); id != (uuid.UUID{}) {
		p.Request = id.String()
	}
	if status == http.StatusUnauthorized {
		p.SignIn = "/?return=" + url.QueryEscape(back(r))
	} else if r.Method == http.MethodPost {
		p.Back = back(r)
	}
	return p
}

// back is the page that a person looks at when a request is sent, to return to after a sign-in. It comes from the browser, so it is
// good for a link of ours and for nothing else.
func back(r *http.Request) string {
	from := r.Header.Get("Referer")
	switch {
	case r.Header.Get("HX-Request") != "":
		from = r.Header.Get("HX-Current-URL")
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		return authn.LocalPath(r.URL.RequestURI())
	}
	u, err := url.Parse(from)
	if err != nil {
		return "/"
	}
	return authn.LocalPath(u.RequestURI())
}
