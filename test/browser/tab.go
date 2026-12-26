package browser

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/audits"
	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/security"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

const (
	patience = 10 * time.Second // for something to appear
	oneCall  = 20 * time.Second // for one command of the browser
	interval = 25 * time.Millisecond
)

// Keys for Press.
const (
	TabKey    = kb.Tab
	Enter     = kb.Enter
	Escape    = kb.Escape
	Space     = " "
	Up        = kb.ArrowUp
	Down      = kb.ArrowDown
	Backspace = kb.Backspace
)

// Size is a kind of screen.
type Size struct {
	Width, Height int64
	Touch         bool
}

// The sizes that the pages are made for.
var (
	Phone   = Size{390, 844, true}
	Tablet  = Size{768, 1024, true}
	Laptop  = Size{1024, 768, false}
	Desktop = Size{1440, 900, false}

	sizes = []Size{Phone, Tablet, Laptop, Desktop}
)

// Tab is a page in a browser profile of its own. Its methods end the test when something is not as it should be, so they belong to the
// goroutine of the test.
type Tab struct {
	*state
	within string
}

type state struct {
	t    testing.TB
	site *Site
	ctx  context.Context
	size Size
	dark bool
	mute bool // the scripts of the pages are switched off

	mu       sync.Mutex
	problems []string
	expected []int
	leaving  bool // the page may ask whether to leave it
	asked    bool // and it has
}

// Tab opens an empty tab: a desktop with light colours, in UTC, that wants no animations.
func (s *Site) Tab() *Tab {
	s.t.Helper()
	ctx, stop := chromedp.NewContext(s.browser, chromedp.WithNewBrowserContext(func(p *target.CreateBrowserContextParams) {
		p.ProxyServer, p.ProxyBypassList = s.proxy, "<-loopback>" // by itself a browser looks for *.localhost on its own machine
	}))
	s.t.Cleanup(stop)
	return s.tab(ctx)
}

// Beside opens a second tab of the same person: both have the same cookies.
func (b *Tab) Beside() *Tab {
	b.t.Helper()
	ctx, stop := chromedp.NewContext(b.ctx)
	b.t.Cleanup(stop)
	return b.site.tab(ctx)
}

func (s *Site) tab(ctx context.Context) *Tab {
	s.t.Helper()
	b := &Tab{state: &state{t: s.t, site: s, ctx: ctx}}
	b.must("open a tab", chromedp.Do(ctx))
	b.must("listen", chromedp.Listen(ctx, b.event))
	yes := true
	call(b, network.Enable, network.EnableParams{})
	call(b, log.Enable, cdp.Empty{})
	call(b, audits.Enable, cdp.Empty{})
	call(b, page.Enable, page.EnableParams{})
	call(b, security.SetIgnoreCertificateErrors, security.SetIgnoreCertificateErrorsParams{Ignore: true})
	call(b, emulation.SetFocusEmulationEnabled, emulation.SetFocusEmulationEnabledParams{Enabled: yes})
	b.Zone("UTC")
	b.Show(Desktop, false)
	s.t.Cleanup(b.report) // runs before the tab is closed
	return b
}

// call gives the browser a command.
func call[P, R any](b *Tab, c cdp.Command[P, R], params P) R {
	b.t.Helper()
	ctx, stop := context.WithTimeout(b.ctx, oneCall)
	defer stop()
	r, err := chromedp.Call(ctx, c, params)
	b.must(fmt.Sprintf("%T", params), err)
	return r
}

func (b *Tab) must(what string, err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatalf("%s: %v", what, err)
	}
}

// ---- What goes wrong by itself ----

// toldAnyway is what htmx writes about an answer with an error, which is judged by its status, and about a request that a newer one replaced. The end
// of a request (afterRequest) comes together with the reason for it, and the other reasons count.
var toldAnyway = regexp.MustCompile(`^"(Response Status Error Code |htmx:(sendAbort|afterRequest), )`)

func (b *Tab) event(ev any) {
	switch e := ev.(type) {
	case *runtime.EventExceptionThrown:
		text := e.ExceptionDetails.Text
		if e.ExceptionDetails.Exception != nil {
			text += " " + e.ExceptionDetails.Exception.Description
		}
		b.problem("a script failed: %s (%s:%d)", text, e.ExceptionDetails.URL, e.ExceptionDetails.LineNumber+1)
	case *runtime.EventConsoleAPICalled:
		if e.Type == runtime.ConsoleAPICalledTypeError || e.Type == runtime.ConsoleAPICalledTypeWarning || e.Type == runtime.ConsoleAPICalledTypeAssert {
			var words []string
			for _, a := range e.Args {
				words = append(words, string(a.Value)+a.Description)
			}
			if text := strings.Join(words, " "); !toldAnyway.MatchString(text) {
				b.problem("the console has: %s", text)
			}
		}
	case *log.EventEntryAdded:
		if e.Entry.Source != log.EntrySourceNetwork && e.Entry.Level != log.EntryLevelInfo && e.Entry.Level != log.EntryLevelVerbose { // the network is watched below
			b.problem("the console has: %s (%s)", e.Entry.Text, e.Entry.URL)
		}
	case *audits.EventIssueAdded:
		if d := e.Issue.Details.ContentSecurityPolicyIssueDetails; d != nil {
			b.problem("the content security policy stopped %s of %q", d.ViolatedDirective, d.BlockedURL)
		}
	case *network.EventLoadingFailed:
		if !e.Canceled && e.ErrorText != "net::ERR_ABORTED" { // the page went away, or a newer search replaced an older one
			b.problem("a request failed: %s %s %s", e.Type, e.ErrorText, e.BlockedReason)
		}
	case *network.EventResponseReceived:
		if s := int(e.Response.Status); s >= 400 {
			b.mu.Lock()
			i := slices.Index(b.expected, s)
			if i >= 0 {
				b.expected = slices.Delete(b.expected, i, i+1)
			}
			b.mu.Unlock()
			if i < 0 {
				b.problem("%s was answered with %d", e.Response.URL, s)
			}
		}
	case *page.EventJavascriptDialogOpening:
		b.mu.Lock()
		leave := b.leaving && e.Type == page.DialogTypeBeforeunload
		b.asked = b.asked || leave
		b.mu.Unlock()
		if !leave {
			b.problem("a dialog of the browser: %s %s", e.Type, e.Message)
		}
		go func() { // nothing on the page goes on before somebody answers, and an event must not wait
			ctx, stop := context.WithTimeout(b.ctx, oneCall)
			defer stop()
			_, _ = chromedp.Call(ctx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: leave})
		}()
	}
}

func (b *Tab) problem(format string, args ...any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.problems = append(b.problems, fmt.Sprintf(format, args...))
}

// Problems returns what went wrong by itself so far, and forgets it. Nobody has to call it: the test fails at the end if there is
// anything left.
func (b *Tab) Problems() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.problems
	b.problems = nil
	return p
}

// Expect announces answers with an error, each of them once.
func (b *Tab) Expect(status ...int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expected = append(b.expected, status...)
}

func (b *Tab) report() {
	for _, p := range b.Problems() {
		b.t.Error(p)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.expected) > 0 && !b.t.Failed() {
		b.t.Errorf("no request was answered with %v", b.expected)
	}
}

// ---- How the browser is set ----

// Show changes the size of the window and the colours that the system asks for. The page stays as it is.
func (b *Tab) Show(size Size, dark bool) {
	b.t.Helper()
	b.size, b.dark = size, dark
	call(b, emulation.SetDeviceMetricsOverride, emulation.SetDeviceMetricsOverrideParams{Width: size.Width, Height: size.Height, DeviceScaleFactor: 1, Mobile: size.Touch})
	call(b, emulation.SetTouchEmulationEnabled, emulation.SetTouchEmulationEnabledParams{Enabled: size.Touch, MaxTouchPoints: 1})
	scheme := "light"
	if dark {
		scheme = "dark"
	}
	call(b, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{
		{Name: "prefers-color-scheme", Value: scheme}, {Name: "prefers-reduced-motion", Value: "reduce"},
	}})
}

// Zone sets the time zone of the reader, such as "America/New_York".
func (b *Tab) Zone(name string) {
	b.t.Helper()
	call(b, emulation.SetTimezoneOverride, emulation.SetTimezoneOverrideParams{TimezoneID: name})
}

// Scripts switches the scripts of the pages on or off, from the next page on.
func (b *Tab) Scripts(on bool) {
	b.t.Helper()
	b.mute = !on
	call(b, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: !on})
}

// Clipboard allows or forbids that a page writes to the clipboard.
func (b *Tab) Clipboard(allowed bool) {
	b.t.Helper()
	ctx, stop := context.WithTimeout(b.ctx, oneCall)
	defer stop()
	p := browser.SetPermissionParams{
		Permission: &browser.PermissionDescriptor{Name: "clipboard-write"}, Setting: browser.PermissionSettingDenied, Origin: Origin,
		BrowserContextID: chromedp.FromContext(b.ctx).BrowserContextID,
	}
	if allowed {
		p.Setting = browser.PermissionSettingGranted
	}
	_, err := chromedp.CallBrowser(ctx, browser.SetPermission, p)
	b.must("set a permission", err)
}

// ---- Moving around ----

// Open loads a page: a path of the site, or a whole address.
func (b *Tab) Open(path string) {
	b.t.Helper()
	path = whole(path)
	b.leave(func() {
		if e := call(b, page.Navigate, page.NavigateParams{URL: path}).ErrorText; e != "" {
			b.t.Fatalf("open %s: %s", path, e)
		}
	})
}

func whole(path string) string {
	if strings.HasPrefix(path, "/") {
		return Origin + path
	}
	return path
}

// Back is the button of the browser.
func (b *Tab) Back() {
	b.t.Helper()
	b.leave(func() { b.Eval(`setTimeout(() => history.back())`) }) // after the answer: the page that gives it is about to go
}

// Reload loads the page again.
func (b *Tab) Reload() {
	b.t.Helper()
	b.leave(func() { call(b, page.Reload, page.ReloadParams{}) })
}

// Leave does something that leads away from a page with a draft, and says yes when the browser asks whether to leave it. It has to ask.
func (b *Tab) Leave(act func()) {
	b.t.Helper()
	b.mu.Lock()
	b.leaving, b.asked = true, false
	b.mu.Unlock()
	act()
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.asked {
		b.t.Error("the page can be left without a question")
	}
	b.leaving = false
}

// Follow clicks something that leads to another page, a link or the button of a form, and waits for that page.
func (b *Tab) Follow(name string) {
	b.t.Helper()
	b.leave(func() { b.Click(name) })
}

// Decide presses a button on which one click decides. Without scripts the page asks once more.
func (b *Tab) Decide(name string) {
	b.t.Helper()
	b.Follow(name)
	if b.mute {
		b.See("Press the button once more")
		b.Follow(name)
	}
}

// leave does something that replaces the page, and waits until the new one is there.
func (b *Tab) leave(act func()) {
	b.t.Helper()
	b.Eval(`window.__old = true`)
	act()
	b.until("another page", func() (string, bool) {
		v, err := eval[string](b, `window.__old ? "the old page" : document.readyState`)
		return v, err == nil && v == "complete"
	})
}

// URL is the address without the origin, when it is one of the site.
func (b *Tab) URL() string {
	b.t.Helper()
	return strings.TrimPrefix(Get[string](b, `location.href`), Origin)
}

// At waits until the browser shows this address.
func (b *Tab) At(path string) {
	b.t.Helper()
	b.until("the address "+path, func() (string, bool) {
		v, err := eval[string](b, `location.href`)
		v = strings.TrimPrefix(v, Origin)
		return v, err == nil && v == path
	})
}

// ---- Reading and doing ----

// In looks only at the first visible thing that fits a CSS selector: a row, a section.
//
//	tab.In("tbody tr:nth-child(2)").Click("Disable")
func (b *Tab) In(selector string) *Tab { return &Tab{b.state, selector} }

type looked struct {
	Error    string   `json:"error"`
	X        float64  `json:"x"`
	Y        float64  `json:"y"`
	Typed    bool     `json:"typed"`
	Text     string   `json:"text"`
	Index    int      `json:"index"`
	Problems []string `json:"problems"`
	List     []string `json:"list"`
}

//go:embed look.js
var lookScript string

func (b *Tab) look(what, name, value string) (looked, error) {
	on, err := json.Marshal(map[string]string{"name": name, "value": value, "within": b.within})
	if err != nil {
		return looked{}, err
	}
	return eval[looked](b, fmt.Sprintf("(%s)(%q, %s)", strings.TrimSpace(lookScript[strings.Index(lookScript, "\n"):]), what, on))
}

// until asks again until something is so.
func (b *Tab) until(what string, f func() (string, bool)) {
	b.t.Helper()
	end := time.Now().Add(patience)
	for {
		got, ok := f()
		if ok {
			return
		}
		if time.Now().After(end) {
			at, _ := eval[string](b, `location.href`)
			b.t.Fatalf("%s: not within %s, at %s\nthere is: %s\nproblems: %s", what, patience, at, got, strings.Join(b.Problems(), "\n"))
		}
		time.Sleep(interval)
	}
}

// Click clicks a link, a button, a checkbox or an option, with the pointer and where it is.
func (b *Tab) Click(name string) {
	b.t.Helper()
	at := b.locate("click", name, "")
	b.must("click", b.do(chromedp.MouseClickXY(at.X, at.Y)))
}

// lure is a page that opens another one as soon as the button of the mouse goes down.
const lure = `<!doctype html><html lang="en"><title>Win a prize</title><link rel="icon" href="data:,"><h1>Double click to win a prize</h1>
<script>addEventListener("mousedown", () => { location.href = new URLSearchParams(location.search).get("to"); })</script></html>`

// slow makes the time of a page a hundredth of ours until __quick is called. A page refuses clicks in its first moment, and the second click of a person
// falls into it. The one of a test does so only when the machine has nothing else to do, or when the moment lasts longer.
const slow = `(() => {
  const times = 100, now = performance.now, wait = window.setTimeout, stamp = Object.getOwnPropertyDescriptor(Event.prototype, "timeStamp");
  performance.now = () => now.call(performance) / times;
  window.setTimeout = (f, ms, ...more) => wait(f, ms * times, ...more);
  Object.defineProperty(Event.prototype, "timeStamp", { ...stamp, get() { return stamp.get.call(this) / times; } });
  window.__quick = () => {
    performance.now = now;
    window.setTimeout = wait;
    Object.defineProperty(Event.prototype, "timeStamp", stamp);
    dispatchEvent(new Event("focus")); // the moment begins anew, and lasts as long as it should
  };
})()`

// Lure is a double click on a page of another site, which opens a page of ours between the two clicks. The second one goes to where the button of this
// name stands when the person opens the page themselves. The caller looks at what has come of it.
func (b *Tab) Lure(path, button string) {
	b.t.Helper()
	const host = "prize.example.net"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, lure)
	}))
	defer s.Close()
	b.site.Route(host+":80", s.Listener.Addr().String())
	press := func(at looked, count int64, wait time.Duration) {
		b.t.Helper()
		for _, what := range []input.DispatchMouseEventType{input.DispatchMouseEventTypeMousePressed, input.DispatchMouseEventTypeMouseReleased} {
			ctx, stop := context.WithTimeout(b.ctx, wait)
			_, err := chromedp.Call(ctx, input.DispatchMouseEvent, input.DispatchMouseEventParams{Type: what, X: at.X, Y: at.Y, Button: input.MouseButtonLeft, ClickCount: count})
			stop()
			// The first click leaves the page, and the browser never answers for an event that the old page took with it. Whether the new one came is what
			// leave looks at.
			if count > 1 || !errors.Is(err, context.DeadlineExceeded) {
				b.must("click", err)
			}
		}
	}
	b.Open(path)
	at := b.locate("click", button, "")
	b.Open("http://" + host + "/?to=" + url.QueryEscape(whole(path)))
	id := call(b, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: slow}).Identifier
	b.leave(func() { press(at, 1, 2*time.Second) })
	press(at, 2, oneCall)
	late, err := eval[bool](b, `document.documentElement.matches(".settled")`)
	call(b, page.RemoveScriptToEvaluateOnNewDocument, page.RemoveScriptToEvaluateOnNewDocumentParams{Identifier: id})
	if err == nil && late {
		b.t.Fatal("the second click came after the moment in which a page refuses clicks")
	}
	_, _ = eval[bool](b, `window.__quick?.() ?? true`) // when the click has worked after all, there is another page, and the caller sees it
}

// Point moves the pointer to something without clicking.
func (b *Tab) Point(x, y float64) {
	b.t.Helper()
	call(b, input.DispatchMouseEvent, input.DispatchMouseEventParams{Type: input.DispatchMouseEventTypeMouseMoved, X: x, Y: y})
}

func (b *Tab) locate(what, name, value string) looked {
	b.t.Helper()
	var at looked
	b.until(what+" “"+name+"”", func() (string, bool) {
		var err error
		at, err = b.look(what, name, value)
		if err != nil {
			return err.Error(), false
		}
		return at.Error, at.Error == ""
	})
	return at
}

// Fill enters a value into the field with this label. For a list it is the text of the choice, and for a date with a time 2026-05-04T12:30.
func (b *Tab) Fill(label, value string) {
	b.t.Helper()
	if !b.locate("field", label, value).Typed {
		return
	}
	if value == "" {
		b.Press(Backspace)
		return
	}
	call(b, input.InsertText, input.InsertTextParams{Text: value})
}

// Value is what a field holds. For a checkbox it is "true" or "false".
func (b *Tab) Value(label string) string {
	b.t.Helper()
	return b.locate("value", label, "").Text
}

// Type presses the keys of a text one after the other, wherever the focus is.
func (b *Tab) Type(text string) {
	b.t.Helper()
	for _, key := range text { // one by one: a program has hundreds of them, and the limit is for one command
		b.must("type", b.do(chromedp.KeyEvent(string(key))))
	}
}

// Press presses keys: Enter, Escape, Down. Somebody has had time to read the page before.
func (b *Tab) Press(keys ...string) {
	b.t.Helper()
	b.locate("calm", "", "")
	for _, r := range strings.Join(keys, "") {
		events := kb.Encode(r)
		if len(events) == 3 {
			// The text belongs to the key that goes down. As an event of its own it would come through even when the page has taken the key for
			// itself, and Enter in an open list would send the form behind it. No browser does that.
			events[0].Text, events[0].UnmodifiedText = events[1].Text, events[1].UnmodifiedText
			events = slices.Delete(events, 1, 2)
		}
		for _, e := range events {
			call(b, input.DispatchKeyEvent, *e)
		}
	}
}

// Text is what can be read on the page.
func (b *Tab) Text() string {
	b.t.Helper()
	v, err := b.look("text", "", "")
	b.must("read the page", err)
	return v.Text
}

// See waits until all of these can be read. Lines and spaces do not matter.
func (b *Tab) See(texts ...string) {
	b.t.Helper()
	for _, x := range texts {
		b.until("see “"+x+"”", func() (string, bool) {
			v, err := b.look("text", "", "")
			return v.Text, err == nil && strings.Contains(v.Text, x)
		})
	}
}

// Miss waits until none of these can be read.
func (b *Tab) Miss(texts ...string) {
	b.t.Helper()
	for _, x := range texts {
		b.until("no longer see “"+x+"”", func() (string, bool) {
			v, err := b.look("text", "", "")
			return v.Text, err == nil && !strings.Contains(v.Text, x)
		})
	}
}

// Focused waits until the focus is on something, given by a part of its description: its tag, id and name.
func (b *Tab) Focused(on string) {
	b.t.Helper()
	b.until("the focus on "+on, func() (string, bool) {
		v, err := b.look("focus", "", "")
		return v.Text, err == nil && strings.Contains(v.Text, on)
	})
}

func (b *Tab) do(a chromedp.Action[chromedp.Void]) error {
	ctx, stop := context.WithTimeout(b.ctx, oneCall)
	defer stop()
	return chromedp.Do(ctx, a)
}

// Eval runs a script in the page. The policy of the page does not hold for it.
func (b *Tab) Eval(script string) {
	b.t.Helper()
	b.must(script, b.do(chromedp.Evaluate[chromedp.Void](script, chromedp.EvalAwaitPromise)))
}

// Get runs a script and returns its value.
func Get[T any](b *Tab, script string) T {
	b.t.Helper()
	v, err := eval[T](b, script)
	b.must(script, err)
	return v
}

func eval[T any](b *Tab, script string) (T, error) {
	ctx, stop := context.WithTimeout(b.ctx, oneCall)
	defer stop()
	v, err := chromedp.Run(ctx, chromedp.Evaluate[T](script, chromedp.EvalAwaitPromise))
	if err != nil && b.ctx.Err() != nil {
		return v, errors.Join(err, context.Cause(b.ctx))
	}
	return v, err
}

// SignIn signs in as somebody whom the test provider knows: alice, bob or carol. Alice administrates. The site is one of Gateway.
func (b *Tab) SignIn(name string) {
	b.t.Helper()
	b.Open("/")
	b.Follow("Continue with Example")
	b.password(name)
	b.At("/")
	b.See("Signed in as " + name)
}

// password answers the form of the provider.
func (b *Tab) password(name string) {
	b.t.Helper()
	b.until("the form of the provider", func() (string, bool) {
		v, err := eval[bool](b, `!!document.querySelector("#login") && !!document.querySelector("#password")`)
		return "", err == nil && v
	})
	who, _ := json.Marshal(name + "@example.com")
	b.leave(func() {
		b.Eval(fmt.Sprintf(`login.value = %s; password.value = "password"; login.form.requestSubmit()`, who))
	})
}
