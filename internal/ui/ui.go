package ui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"time"

	"github.com/a-h/templ"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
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
		kind := mime.TypeByExtension(path.Ext(p))
		if path.Ext(p) == ".js" { // the table of the operating system can say something else, and then the browser refuses to run it
			kind = "text/javascript; charset=utf-8"
		}
		sum := sha256.Sum256(b)
		out[path.Base(p)] = file{b, kind, hex.EncodeToString(sum[:8])}
		return nil
	})
	if err != nil {
		panic(err) // the files are embedded, so this cannot happen
	}
	return out
}()

// icons are the names of the symbols in icons.svg.
var icons = func() map[string]bool {
	out := map[string]bool{}
	for _, m := range regexp.MustCompile(`<symbol id="([a-z-]+)"`).FindAllSubmatch(files["icons.svg"].content, -1) {
		out[string(m[1])] = true
	}
	return out
}()

func asset(name string) string { return "/static/" + name + "?v=" + files[name].version }

// htmxIntegrity pins the one library that the pages use, htmx 2.0.11. A browser does not run a file with another content.
const htmxIntegrity = "sha384-2OatzQy1H+Zd/IIrjr1TcuDGqLXeHhbooAyJY1KdQMKnr4LZ22k31GBLdYKHmVjg"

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

// Account says what the person may do, for the navigation. admin.Account fits.
type Account interface {
	Me(ctx context.Context, p *core.Principal) (*admin.Me, error)
}

// Options are the parts that the pages work with. SignIn and Start are required.
type Options struct {
	SignIn SignIn
	// Start is the start page for somebody who is signed in.
	Start Handler

	// Account and Menu make the navigation. Without them it has only the start page.
	Account Account
	Menu    []Entry
	Now     func() time.Time
}

// UI holds what all pages share.
type UI struct{ o Options }

// New checks the options.
func New(o Options) (*UI, error) {
	if o.SignIn == nil || o.Start == nil {
		return nil, errors.New("ui: a part is missing")
	}
	if len(o.Menu) > 0 && o.Account == nil {
		return nil, errors.New("ui: a menu needs an Account that says who may see what")
	}
	for _, e := range o.Menu {
		if e.Text == "" || authn.LocalPath(e.Path) != e.Path || !icons[e.Icon] || e.Area < AreaWork || e.Area > AreaPersonal {
			return nil, fmt.Errorf("ui: the menu entry %q (%s) has no text, no address here, no area or an unknown icon", e.Text, e.Path)
		}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &UI{o}, nil
}

// Home is the start page: for visitors the choice of a sign-in provider, for others Options.Start.
func (u *UI) Home(w http.ResponseWriter, r *http.Request) {
	switch {
	case core.PrincipalFrom(r.Context()) == nil && r.Header.Get("HX-Request") != "":
		// A part of a page was asked for, and the session had ended. The sign-in page must not appear inside that page.
		Refuse(w, r, core.Errorf(core.Unauthenticated, "your session has ended"))
	case core.PrincipalFrom(r.Context()) == nil:
		send(w, r, http.StatusOK, bare("Sign in", signInBody(u.o.SignIn.Choices(r.URL.Query().Get("return")))))
	default:
		u.Handle(u.o.Start).ServeHTTP(w, r)
	}
}

// Show answers with a whole page. A screen does not have to know whether htmx asked: that takes the part it wants out of the page.
func (u *UI) Show(w http.ResponseWriter, r *http.Request, v View) error {
	if v.Status == 0 {
		v.Status = http.StatusOK
	}
	if v.Bare {
		f := frame{scene: u.scene(r)}
		if p := core.PrincipalFrom(r.Context()); p != nil {
			f.PersonID = p.UserID.String()
		}
		return render(w, r.WithContext(context.WithValue(r.Context(), sceneKey{}, f.scene)), v.Status, alone(v.Title, f.PersonID, v.Body))
	}
	if target := u.o.SignIn.SignOutTarget(r.Context()); target != nil {
		// Otherwise the browser stops silently on the way to the provider's own sign-out.
		if err := httpx.AllowFormTarget(w, target); err != nil {
			httpx.Logger(r.Context()).WarnContext(r.Context(), "sign-out will not lead to the provider", "error", err)
		}
	}
	f := u.frame(w, r, &v)
	return render(w, r.WithContext(context.WithValue(r.Context(), sceneKey{}, f.scene)), v.Status, layout(f, v))
}

// Part answers with a piece of a page, for the few requests of htmx that have an address of their own, such as the search of a
// PickField.
func (u *UI) Part(w http.ResponseWriter, r *http.Request, c templ.Component) error {
	return render(w, r.WithContext(context.WithValue(r.Context(), sceneKey{}, u.scene(r))), http.StatusOK, c)
}

// render makes the whole answer first and sends it then, so that a page is complete or not sent at all.
func render(w http.ResponseWriter, r *http.Request, status int, c templ.Component) error {
	var b bytes.Buffer
	if err := c.Render(r.Context(), &b); err != nil {
		return fmt.Errorf("ui: render: %w", err)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes()) // the browser may be gone
	return nil
}

func send(w http.ResponseWriter, r *http.Request, status int, c templ.Component) {
	if err := render(w, r, status, c); err != nil {
		httpx.WriteError(w, r, err)
	}
}
