// Package guides follows the guides of the tool families, docs/files.md, docs/repositories.md, docs/connectors.md, docs/mcp-servers.md and docs/code.md, with a
// real browser and a real MCP client. Behind the pages are a real datanode and a real executor. What has to be entered is read from the guides: a field, a button or a role
// that is no longer there, or a tool that answers something else than the guide says, fails a test.
package guides

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/app"
	"example.com/gatehouse/internal/config"
	"example.com/gatehouse/internal/datanode/datanodetest"
	"example.com/gatehouse/internal/testutil/testworker"
	"example.com/gatehouse/internal/tlsid"
	"example.com/gatehouse/test/browser"
)

var worker string

func TestMain(m *testing.M) { testworker.Main(m, &worker, false) }

// guide is one of the documents, and what has been on the pages so far.
type guide struct {
	t     *testing.T
	in    *browser.Installation
	node  *datanodetest.Node
	alice *browser.Tab // an administrator

	certs    string // the folder with those of all roles
	executor *relay

	text  string
	steps string // the part that goes step by step
	seen  strings.Builder
	used  []string // tools, in the order of the calls
}

// open starts an installation with all roles and signs alice in.
func open(t *testing.T, file, project string) *guide {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../docs", file))
	if err != nil {
		t.Fatal(err)
	}
	g := &guide{t: t, text: string(b)}
	from := strings.Index(string(b), "\n## Step by step")
	if from < 0 {
		t.Fatal("the guide has other headings now")
	}
	g.steps = string(b)[from+1:]
	if to := strings.Index(g.steps[3:], "\n## "); to > 0 {
		g.steps = g.steps[:to+3]
	}

	dir := t.TempDir()
	if _, err := tlsid.Generate(t.Context(), dir, tlsid.GenerateOptions{Roles: []string{tlsid.Gateway, tlsid.Datanode, tlsid.Executor}, Valid: 24 * time.Hour, RenewBefore: time.Hour}); err != nil {
		t.Fatal(err)
	}
	g.node = datanodetest.StartWith(t, worker, dir, nil)
	g.certs, g.executor = dir, newRelay(t)
	g.executor.lead(runExecutor(t, dir))
	g.in = browser.Gateway(t, func(c *config.Config) {
		c.Egress.PrivateNetworks = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
		c.Internal.CertDir, c.Internal.ExecutorAddr, c.Internal.DatanodeAddr = filepath.Join(dir, tlsid.Gateway), g.executor.addr, g.node.Addr
	})
	g.alice = g.in.Tab()
	g.alice.SignIn("alice")

	// "If you have no project yet, create one under Projects."
	if !strings.Contains(g.steps, "create one under *Projects*, such as `"+project+"`") {
		t.Fatalf("the guide does not begin with a project %s", project)
	}
	g.menu("Projects")
	g.first("projects", "New project")
	g.alice.Fill("Name", project)
	g.alice.Fill("Short name", strings.ReplaceAll(strings.ToLower(project), " ", "-"))
	g.follow("Create project")
	return g
}

// relay stands between the gateway and its executor, so that a test can put another one in its place: one that was restarted with other settings.
type relay struct {
	addr string

	mu   sync.Mutex
	to   string
	open map[net.Conn]bool
}

func newRelay(t *testing.T) *relay {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{addr: l.Addr().String(), open: map[net.Conn]bool{}}
	var all sync.WaitGroup
	all.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			all.Go(func() { r.carry(c) })
		}
	})
	t.Cleanup(func() {
		_ = l.Close()
		r.lead("")
		all.Wait()
	})
	return r
}

// lead ends all connections. New ones go to this address.
func (r *relay) lead(to string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.to = to
	for c := range r.open {
		_ = c.Close()
	}
}

func (r *relay) carry(from net.Conn) {
	defer func() { _ = from.Close() }()
	r.mu.Lock()
	address := r.to
	r.mu.Unlock()
	to, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		return // the gateway tries again
	}
	defer func() { _ = to.Close() }()
	r.mu.Lock()
	if r.to != address {
		r.mu.Unlock()
		return
	}
	r.open[from], r.open[to] = true, true
	r.mu.Unlock()
	var both sync.WaitGroup
	for _, x := range [][2]net.Conn{{from, to}, {to, from}} {
		both.Go(func() {
			_, _ = io.Copy(x[0], x[1])
			_, _ = from.Close(), to.Close() // the other direction has nobody left
		})
	}
	both.Wait()
	r.mu.Lock()
	delete(r.open, from)
	delete(r.open, to)
	r.mu.Unlock()
}

// runExecutor runs one in this process and returns its address. keys are the lines of its setting manifest_keys.
func runExecutor(t *testing.T, dir string, keys ...string) string {
	t.Helper()
	file, known := filepath.Join(dir, "executor.yaml"), ""
	if len(keys) > 0 {
		known = `, manifest_keys: ["` + strings.Join(keys, `", "`) + `"]`
	}
	text := fmt.Sprintf(`
roles: [executor]
shutdown_delay: 0s
http: {admin_listen: "127.0.0.1:0"}
internal: {listen: "127.0.0.1:0", cert_dir: %s}
executor: {worker: %s, slots: 4%s}
`, filepath.Join(dir, tlsid.Executor), worker, known)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(file, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := app.New(t.Context(), app.Options{Config: cfg, Version: "test", Log: slog.New(slog.DiscardHandler), Replica: "executor"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- a.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-ended; err != nil {
			t.Errorf("the executor ended with %v", err)
		}
	})
	return a.InternalAddr().String()
}

// look remembers what is on the page. The names of fields and buttons are part of it.
func (g *guide) look() {
	g.t.Helper()
	g.seen.WriteString(strings.Join(strings.Fields(g.alice.Text()), " ") + "\n")
}

// follow presses something that leads to another page.
func (g *guide) follow(name string) {
	g.t.Helper()
	g.look()
	g.alice.Follow(name)
	g.look()
}

// menu opens a page of the navigation. The path at the top of a page can have the same name.
func (g *guide) menu(name string) {
	g.t.Helper()
	g.alice.In("#menu").Follow(name)
	g.look()
}

// first presses a button of a list that is still empty. There is a second one above the list, and it does the same.
func (g *guide) first(list, name string) {
	g.t.Helper()
	g.alice.In("#" + list).Follow(name)
	g.look()
}

// has says that this text stands in the steps, so that a test does nothing else than the guide.
func (g *guide) has(texts ...string) {
	g.t.Helper()
	for _, s := range texts {
		if !strings.Contains(g.steps, s) {
			g.t.Fatalf("the guide does not say %q any more", s)
		}
	}
}

// part goes on with another part of the guide.
func (g *guide) part(heading string) {
	g.t.Helper()
	_, rest, ok := strings.Cut(g.text, "\n## "+heading+"\n")
	if !ok {
		g.t.Fatalf("the guide has no part %q", heading)
	}
	g.steps, _, _ = strings.Cut(rest, "\n## ")
}

// section is one step of the guide.
func (g *guide) section(heading string) string {
	g.t.Helper()
	_, rest, ok := strings.Cut(g.steps, "\n### "+heading+"\n")
	if !ok {
		g.t.Fatalf("the guide has no step %q", heading)
	}
	text, _, _ := strings.Cut(rest, "\n### ")
	return text
}

var row = regexp.MustCompile("(?m)^\\| ([^|]+) \\| (?:`([^`]+)`|([^|`]+?)) ?(?:\\..*)?\\|$")

// fill enters the table of a step into the form on the page. other has what the guide cannot know, by the name of the field.
func (g *guide) fill(heading string, other map[string]string) {
	g.t.Helper()
	fields := 0
	for _, m := range row.FindAllStringSubmatch(g.section(heading), -1) {
		label, value := m[1], strings.TrimSpace(m[2]+m[3])
		if label == "Field" || strings.HasPrefix(label, "---") {
			continue
		}
		if v, ok := other[label]; ok {
			value = v
		}
		fields++
		if label == "Project" {
			g.pick(label, value)
			continue
		}
		g.alice.Fill(label, value)
	}
	if fields < 3 {
		g.t.Fatalf("only %d fields were read in %q", fields, heading)
	}
}

// pick types the beginning of a name and takes the choice that the page offers.
func (g *guide) pick(label, name string) {
	g.t.Helper()
	g.alice.Fill(label, name[:len(name)-1])
	g.alice.In("[role=listbox]").Click(name)
}

// paste puts lines into a field that takes several.
func (g *guide) paste(label string, lines ...string) {
	g.t.Helper()
	g.alice.Click(label)
	g.alice.Eval(`{ const d = new DataTransfer(); d.setData("text", ` + quoted(strings.Join(lines, "\n")) + `);
		document.activeElement.dispatchEvent(new ClipboardEvent("paste", { clipboardData: d, bubbles: true, cancelable: true })) }`)
}

// makeRole makes the role of a step.
func (g *guide) makeRole(heading, name string) {
	g.t.Helper()
	text := g.section(heading)
	m := regexp.MustCompile("(?ms)^```json\n(.*?)^```$").FindStringSubmatch(text)
	if m == nil || !strings.Contains(text, "`"+name+"`") {
		g.t.Fatalf("the guide has no role %s in %q", name, heading)
	}
	g.menu("Roles")
	g.follow("New role")
	g.alice.Fill("Name", name)
	g.follow("Edit as JSON")
	g.alice.Fill("Grants as JSON", m[1])
	g.alice.Miss("This allows nothing.") // what the text means comes a moment later, and moves the button down
	g.follow("Create role")
	g.alice.See("The role " + name + " was created")
}

// assign gives a role to people and agents, in the project.
func (g *guide) assign(name, project string, to ...string) {
	g.t.Helper()
	for _, who := range to {
		g.menu("Role assignments")
		g.follow("Assign a role")
		g.pick("Who gets it", who)
		g.pick("Role", name)
		g.alice.Click("Only in one project")
		g.pick("Project", project)
		g.follow("Assign the role")
		g.alice.See("now has the role " + name)
	}
}

// role makes the role of a step, and gives it to the agent "My assistant" and to bob, in the project. It returns the token of bob's app, which may do what
// scopes say, in the words of the page.
func (g *guide) role(heading, name, project string, scopes ...string) string {
	g.t.Helper()
	bob := g.in.Tab()
	bob.SignIn("bob") // only whoever has been here can get a role

	g.menu("Agents")
	g.first("agents", "New agent")
	g.alice.Fill("Name", "My assistant")
	g.alice.Fill("Short name", "my-assistant")
	g.follow("Create agent")

	g.makeRole(heading, name)
	g.assign(name, project, "My assistant", "bob")

	bob.Follow("My account")
	bob.In("main nav").Follow("API tokens")
	bob.Follow("Create a token")
	bob.Fill("Name", "First try")
	for _, s := range scopes {
		bob.Click(s)
	}
	bob.Follow("Create token")
	return browser.Get[string](bob, `document.querySelector("[data-secret]").value`)
}

// names checks that every page and button that the steps name in italics has been there. except are words that the guide only stresses.
func (g *guide) names(except ...string) {
	g.t.Helper()
	names := regexp.MustCompile(`(?:^|[^*])\*([^*\n]+)\*(?:[^*]|$)`).FindAllStringSubmatch(g.steps, -1)
	if len(names) < 4 {
		g.t.Errorf("the guide names only %d buttons and pages", len(names))
	}
	for _, m := range names {
		if !slices.Contains(except, m[1]) && !strings.Contains(g.seen.String(), m[1]) {
			g.t.Errorf("the guide names %q, and no page has it", m[1])
		}
	}
	// The talk with the app at the end uses the tools that the test has called, in this order.
	var talk []string
	for _, m := range regexp.MustCompile(`(?s)\*\*App\*\* \(calls (.*?)\)`).FindAllStringSubmatch(g.steps, -1) {
		for _, tool := range regexp.MustCompile("`([a-z_]+)`").FindAllStringSubmatch(m[1], -1) {
			talk = append(talk, tool[1])
		}
	}
	if len(talk) > 0 && !slices.Equal(talk, g.used) {
		g.t.Errorf("in the guide the app calls %v, and here it has called %v", talk, g.used)
	}
}

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

// connect is an app with a token, once it sees tools. want are all that it should have.
func (g *guide) connect(token string, want ...string) *mcp.ClientSession {
	g.t.Helper()
	h := g.in.Client(g.t)
	h.Transport = bearer{token, h.Transport}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "guide", Version: "1"}, nil).Connect(g.t.Context(), &mcp.StreamableClientTransport{Endpoint: browser.Origin + "/mcp", HTTPClient: h, MaxRetries: -1}, nil)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { _ = cs.Close() })
	slices.Sort(want)
	var got []string
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		list, err := cs.ListTools(g.t.Context(), nil)
		if err != nil {
			g.t.Fatal(err)
		}
		got = nil
		for _, tool := range list.Tools {
			got = append(got, tool.Name)
		}
		if slices.Sort(got); slices.Equal(got, want) {
			return cs
		}
	}
	g.t.Fatalf("the app has the tools %v, want %v", got, want)
	return nil
}

// call uses a tool as an app does, and returns what a model reads.
func (g *guide) call(cs *mcp.ClientSession, tool string, args map[string]any) (text string, failed bool) {
	g.t.Helper()
	g.used = append(g.used, tool)
	r, err := cs.CallTool(g.t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		g.t.Fatalf("%s: %v", tool, err)
	}
	for _, c := range r.Content {
		if x, ok := c.(*mcp.TextContent); ok {
			text += x.Text + "\n"
		}
	}
	return text, r.IsError
}

// answer is a call that has to work and to say something.
func (g *guide) answer(cs *mcp.ClientSession, tool string, args map[string]any, want ...string) string {
	g.t.Helper()
	text, failed := g.call(cs, tool, args)
	for _, s := range want {
		if failed || !strings.Contains(text, s) {
			g.t.Fatalf("%s %v (failed: %v) does not say %q:\n%s", tool, args, failed, s, text)
		}
	}
	return text
}

// asks is a call that needs a word of bob. It returns the page on which he can say it.
func (g *guide) asks(cs *mcp.ClientSession, tool string, args map[string]any) string {
	g.t.Helper()
	text, _ := g.call(cs, tool, args)
	m := regexp.MustCompile(regexp.QuoteMeta(browser.Origin) + `(/confirm/[0-9a-f-]{36})`).FindStringSubmatch(text)
	if m == nil {
		g.t.Fatalf("%s does not ask: %s", tool, text)
	}
	return m[1]
}

// confirmed is a call that bob allows. The page has to show what is asked.
func (g *guide) confirmed(cs *mcp.ClientSession, tool string, args map[string]any, shows ...string) string {
	g.t.Helper()
	page := g.asks(cs, tool, args)
	bob := g.in.Tab()
	bob.SignIn("bob")
	bob.Open(page)
	bob.See(append(shows, tool, "My assistant")...)
	bob.Decide("Allow this call once")
	bob.See("This call was allowed.")
	text, failed := g.call(cs, tool, args)
	g.used = g.used[:len(g.used)-1] // the same call once more
	if failed {
		g.t.Fatalf("%s after the decision: %s", tool, text)
	}
	return text
}

func quoted(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// choose puts a file into the field for one.
func choose(tab *browser.Tab, name, content string) {
	tab.Eval(`{ const d = new DataTransfer(); d.items.add(new File([` + quoted(content) + `], ` + quoted(name) + `)); document.querySelector("input[type=file]").files = d.files }`)
}
