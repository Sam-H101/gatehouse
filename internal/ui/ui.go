// Package ui is the web user interface: pages that the server renders, and the few files they need. It decides nothing about
// permissions. This version has what the MCP endpoint needs: the sign-in page, a start page, and the page on which a person decides
// about a call that waits.
package ui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"path"
	"time"
	"uuid"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/snapshot"
)

//go:embed static
var embedded embed.FS

type file struct {
	content     []byte
	contentType string
	version     string
}

// files are read once. A version in the address changes with the content, so browsers may keep a file for ever.
var files = func() map[string]file {
	out := map[string]file{}
	err := fs.WalkDir(embedded, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := embedded.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		out[path.Base(p)] = file{b, mime.TypeByExtension(path.Ext(p)), hex.EncodeToString(sum[:8])}
		return nil
	})
	if err != nil {
		panic(err) // the files are embedded, so this cannot happen
	}
	return out
}()

func asset(name string) string { return "/static/" + name + "?v=" + files[name].version }

// Static serves the embedded files below /static/. They are the same for everybody and hold nothing secret.
func Static(w http.ResponseWriter, r *http.Request) {
	f, ok := files[r.PathValue("file")]
	if !ok {
		NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", f.contentType)
	h.Set("ETag", `"`+f.version+`"`)
	h.Set("Cache-Control", "no-cache")
	if r.URL.Query().Get("v") == f.version {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(f.content))
}

// SignIn is the part of authn.SignIn that pages need.
type SignIn interface {
	Choices(returnPath string) []authn.Choice
	SignOutTarget(ctx context.Context) *url.URL
}

// Decisions is the part of approvals.DB that pages need.
type Decisions interface {
	Get(ctx context.Context, viewer *core.Principal, id uuid.UUID, may approvals.Approver) (approvals.Record, error)
	Decide(ctx context.Context, who *core.Principal, id uuid.UUID, d approvals.Decision, may approvals.Approver) (approvals.Record, error)
}

// Snapshots gives the current policy and catalogue. snapshot.Source fits.
type Snapshots interface {
	Get() (*snapshot.Snapshot, error)
}

// Options are the parts that the pages work with. All but the last are required.
type Options struct {
	SignIn    SignIn
	Snapshots Snapshots
	Decisions Decisions
	Audit     audit.Recorder
	Endpoint  string // address of the MCP endpoint
	Now       func() time.Time
}

// UI holds the pages.
type UI struct{ o Options }

// New checks the options.
func New(o Options) (*UI, error) {
	if o.SignIn == nil || o.Snapshots == nil || o.Decisions == nil || o.Audit == nil || o.Endpoint == "" {
		return nil, errors.New("ui: a part is missing")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &UI{o}, nil
}

// Home is the start page: for visitors the choice of a sign-in provider, for others who they are.
func (u *UI) Home(w http.ResponseWriter, r *http.Request) {
	if core.PrincipalFrom(r.Context()) == nil {
		show(w, r, http.StatusOK, signInPage(frame{Title: "Sign in"}, u.o.SignIn.Choices(r.URL.Query().Get("return"))))
		return
	}
	show(w, r, http.StatusOK, homePage(u.frame(w, r, "Start"), u.o.Endpoint))
}

// frame prepares a page for the person who is signed in.
func (u *UI) frame(w http.ResponseWriter, r *http.Request, title string) frame {
	f := frame{Title: title, Person: core.PrincipalFrom(r.Context()).UserName, Token: httpx.FormToken(authn.SessionToken(r))}
	if target := u.o.SignIn.SignOutTarget(r.Context()); target != nil {
		// Otherwise the browser stops silently on the way to the provider's own sign-out.
		if err := httpx.AllowFormTarget(w, target); err != nil {
			httpx.Logger(r.Context()).WarnContext(r.Context(), "sign-out will not lead to the provider", "error", err)
		}
	}
	return f
}

// show renders first and sends then, so that a page is complete or not sent at all.
func show(w http.ResponseWriter, r *http.Request, status int, page templ.Component) {
	var b bytes.Buffer
	if err := page.Render(r.Context(), &b); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes()) // the browser may be gone
}

// ErrorPage shows an error to a person. It is an authn.ErrorPage.
func ErrorPage(w http.ResponseWriter, r *http.Request, status int, message string) {
	request := ""
	if id := httpx.RequestID(r.Context()); id != (uuid.UUID{}) {
		request = id.String()
	}
	title := http.StatusText(status)
	if title == "" {
		title = "Error"
	}
	show(w, r, status, errorPage(frame{Title: title}, message, request))
}

// Refuse shows an error of a handler. Only the text of a *core.Error reaches the person.
func Refuse(w http.ResponseWriter, r *http.Request, err error) {
	e := core.Public(err)
	status := httpx.Status(e.Kind)
	if status >= http.StatusInternalServerError {
		log := httpx.Logger(r.Context())
		if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
			log.DebugContext(r.Context(), "the browser went away")
		} else {
			log.LogAttrs(r.Context(), slog.LevelError, "a page failed", slog.String("kind", string(e.Kind)), slog.String("error", httpx.ErrorText(err)))
		}
	}
	if e.Kind == core.Limited || e.Kind == core.Unavailable {
		w.Header().Set("Retry-After", httpx.RetryAfter(e.RetryAfter))
	}
	ErrorPage(w, r, status, sentence(e.Message))
}

// NotFound answers for every address that does not exist.
func NotFound(w http.ResponseWriter, r *http.Request) {
	ErrorPage(w, r, http.StatusNotFound, "There is nothing at this address.")
}
