package guides

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/testutil/authserver"
	"example.com/gatehouse/internal/ui"
	"example.com/gatehouse/test/browser"
)

// loginHost is where people sign in at the server of these tests. Only the browser goes there, so no name has to be resolved.
const loginHost = "login.example.com"

var approval = template.Must(template.New("").Parse(`<!doctype html><html lang="en"><head><title>Sign in</title><link rel="icon" href="data:,"></head>
<body><h1>Somebody wants to use your account</h1><p>For {{.For}}, with the rights {{.Rights}}.</p><p><a href="{{.Allow}}">Allow the access</a></p></body></html>`))

// signInServer starts an MCP server where a person signs in, on a page of another host.
func signInServer(t *testing.T, change ...func(*authserver.Site)) *authserver.Site {
	t.Helper()
	return authserver.New(t, append(change, func(s *authserver.Site) {
		s.Metadata = func(m map[string]any) { m["authorization_endpoint"] = "https://" + loginHost + authserver.Authorize }
		s.Before = func(w http.ResponseWriter, r *http.Request, _ url.Values) bool {
			if r.URL.Path != authserver.Authorize || r.URL.Query().Has("allowed") {
				return false
			}
			q := r.URL.Query()
			rights := q.Get("scope")
			q.Set("allowed", "yes")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = approval.Execute(w, map[string]string{"For": q.Get("resource"), "Rights": rights, "Allow": "?" + q.Encode()})
			return true
		}
	})...)
}

// allow goes on to the server and back.
func (g *guide) allow(site *authserver.Site, says ...string) {
	g.t.Helper()
	g.look()
	g.alice.Follow("Go on and sign in") // the page that comes now goes on by itself
	g.alice.See(append(says, "Somebody wants to use your account", site.Address())...)
	g.alice.Follow("Allow the access")
	g.look()
}

// tab opens one of the ways to sign in.
func (g *guide) tab(name string) {
	g.t.Helper()
	g.look()
	g.alice.In(".tabs").Follow(name)
	g.look()
}

// docs/mcp-servers.md, the part about a server where a person signs in. The server and its authorization server are in this process.
func TestSignInAtAServer(t *testing.T) {
	t.Parallel()
	const project = "Warehouse"
	site := signInServer(t)
	g := open(t, "mcp-servers.md", project)
	g.in.Route(loginHost+":443", site.Host+":"+site.Port)
	receives := site.Host + ":" + site.Port
	g.part("A server where a person signs in with a browser")

	g.has("Open *Connectors*, *New connector*, *An MCP server*", "Enter a name, a short name, the project", "Press *Create connector*", "choose *Sign in with a browser*",
		"save *No sign-in* and press *Test the connection*. When it wants a person, the page says so and leads you to the right place")
	g.menu("Connectors")
	g.follow("New connector")
	g.follow("An MCP server")
	g.alice.Fill("Name", "Songs")
	g.alice.Fill("Short name", "songs")
	g.pick("Project", project)
	g.alice.Fill("Address of the MCP server", site.Address())
	g.alice.Fill("Private networks that it may reach", "127.0.0.1/32")
	g.alice.Click("Certificates of the MCP server")
	g.alice.Fill("Certificates to trust", site.CA)
	g.follow("Create connector")
	g.tab("No sign-in")
	g.follow("Save")
	g.follow("Test the connection")
	g.alice.See("it wants a person to sign in with a browser")
	g.follow("Sign in with a browser")

	g.has("Press *Ask the server*", "Nobody gets anything yet, and nothing changes", "When they can belong to different owners, the page warns you", "you have to type the\nname of the first one")
	g.follow("Ask the server")
	g.alice.See("These hosts can belong to different owners", receives, loginHost, "This goes on after you have left, until somebody signs out here.")
	g.alice.Fill("Host that gets the access", receives)

	g.has("Leave out what the tools do\nnot need", "*Client ID* is empty for most servers too")
	g.alice.Click("songs:write")
	g.alice.Click("Client ID") // it is folded away
	g.alice.See("/auth/connector/")

	g.has("Press *Go on and sign in*", "which can lead you on to another host", "The server sends you back, and the page of the connector says that you are signed in")
	g.allow(site, "with the rights songs:read offline_access.")
	g.alice.At("/connectors/songs")
	g.alice.See("You are signed in at the server.", "The account at the server", "Signed in by alice", "songs:read")
	g.alice.Miss("songs:write", "Asked for and not given")

	g.has("Press *Test*", "in the steps [3 to 6](#3-test-the-connection) above", "take that one first and call it once, for example in the *Tool console*")
	g.follow("Test")
	g.alice.See("with the account of the person who signed in")
	g.follow("Test the connection")
	g.alice.See("The MCP server answered", "It calls itself Songs 1.")
	g.follow("Go on to the tools")
	g.follow("Read its tools")
	g.follow("Read its tools")
	g.alice.Click("who")
	g.follow("Take the chosen ones")
	g.connector("Songs")
	g.follow("Switch some on")
	g.alice.Click("who")
	g.follow("Switch on")
	g.part("Step by step, with the sample server") // its last step has a role, and this server has another tool
	g.steps = strings.ReplaceAll(g.steps, "api_inventory_get_*", "api_songs_*")
	token := g.role("6. Allow it", "inventory-helper", project, "Get data from internal systems and send data to them")
	app := g.connect(token, "api_songs_who")
	g.answer(app, "api_songs_who", map[string]any{}, "the account of ada used who")
	g.walk([]string{"/connectors"}, false, "/connectors/*", "/connectors/*/sign-in", "/connectors/*/sign-in?kind")

	g.part("A server where a person signs in with a browser")
	g.menu("Tool console")
	g.has("### When the sign-in ends", "press the button in its notice, such as *Sign in again*")
	site.End()
	site.Expire()
	g.connector("Songs")
	g.follow("Test")
	g.follow("Test the connection")
	g.alice.See("does not accept the sign-in")
	g.follow("Sign in again")
	g.follow("Ask the server")
	if g.alice.Value("songs:read") != "true" || g.alice.Value("songs:write") != "false" {
		t.Error("the choice of rights is not there any more")
	}
	g.alice.Fill("Host that gets the access", receives)
	g.allow(site)
	g.alice.See("You are signed in at the server.")
	g.answer(app, "api_songs_who", map[string]any{}, "the account of ada used who")

	g.has("*Sign out* on the page of the connector ends the sign-in for everybody", "*Switch off* takes only the tools away", "Press *Sign in with another account*, or sign out")
	g.alice.In("main").Click("Sign out")
	g.look()
	g.alice.In("dialog").Follow("Sign out")
	g.look()
	g.alice.See("Gatehouse is signed out, and the server has ended the access.", "Nobody is signed in at the server")
	if site.Alive() {
		t.Error("the server still accepts the access")
	}
	if text, failed := g.call(app, "api_songs_who", map[string]any{}); !failed || !strings.Contains(text, "until an administrator has opened the connector songs and signed in there") {
		t.Errorf("after signing out: %s", text)
	}

	// "Then the page with the rights says so and asks for a Client ID."
	site.Do(func(s *authserver.Site) {
		s.Metadata = func(m map[string]any) {
			m["authorization_endpoint"] = "https://" + loginHost + authserver.Authorize
			m["revocation_endpoint"] = "https://clients.example.com" + authserver.Revoke // "Most servers have no such host". Nothing is sent there
			delete(m, "registration_endpoint")
		}
	})
	g.has("Then the page with the rights says so and asks for a *Client ID*", "copy it from the page", "enter it under *Client secret*")
	g.follow("Sign in with a browser")
	g.follow("Ask the server")
	g.alice.See("The server does not let Gatehouse register itself.", "Also takes part", "clients.example.com")
	file := g.document(browser.Get[string](g.alice, `[...document.querySelectorAll("main code")].map((x) => x.textContent).find((x) => x.includes("/auth/connector/"))`))
	site.Add(file.ClientID, "", file.RedirectURIs...)
	g.alice.Fill("Client ID", file.ClientID)
	g.alice.Fill("Host that gets the access", receives)
	g.allow(site)
	g.alice.See("You are signed in at the server.")
	if n := len(site.Requests(authserver.Register)); n != 2 {
		t.Errorf("Gatehouse has registered itself %d times", n)
	}
	g.names()
}

type clientDocument struct {
	ClientID     string   `json:"client_id"`
	RedirectURIs []string `json:"redirect_uris"`
}

// document is the file for servers that know an app by one, with the redirect address of this installation.
func (g *guide) document(redirect string) *clientDocument {
	g.t.Helper()
	m := regexp.MustCompile("(?ms)^```json\n(.*?)^```$").FindStringSubmatch(g.section("A server that wants a client ID"))
	if m == nil {
		g.t.Fatal("the guide has no document")
	}
	var x clientDocument
	if err := json.Unmarshal([]byte(m[1]), &x); err != nil || len(x.RedirectURIs) != 1 {
		g.t.Fatalf("%+v, %v", x, err)
	}
	here, err := url.Parse(redirect)
	if err != nil {
		g.t.Fatal(err)
	}
	if there, err := url.Parse(x.RedirectURIs[0]); err != nil || len(there.Path) != len(here.Path) || !strings.HasPrefix(here.Path, "/auth/connector/") {
		g.t.Errorf("the guide has the redirect address %s, and the page %s", x.RedirectURIs[0], redirect)
	}
	x.RedirectURIs[0] = redirect
	return &x
}

// The names of the tools are those that the guide speaks of. What they do is made up.
const songTools = `{"tools":[
	{"name":"account-usage","description":"Shows the account.","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":true}},
	{"name":"library-list","description":"Lists songs.","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":true}},
	{"name":"library-search","description":"Finds songs.","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":true}},
	{"name":"audio-retrieve","description":"Reads one song.","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":true}},
	{"name":"audio-lyrics-alignment","description":"Reads the words of a song.","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":true}},
	{"name":"audio-create","description":"Makes a song.","inputSchema":{"type":"object","properties":{"title":{"type":"string"}}},"annotations":{"readOnlyHint":false,"destructiveHint":false}},
	{"name":"audio-wait","description":"Waits for a song.","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":true}},
	{"name":"audio-remove","description":"Is not in the guide.","inputSchema":{"type":"object","properties":{}}}]}`

// docs/mcp-servers.md, the example. The address of the real server is only read from the form: nothing here ever asks it for anything.
func TestExampleWithASignIn(t *testing.T) {
	t.Parallel()
	site := signInServer(t, func(s *authserver.Site) {
		s.Tools, s.Rights = songTools, []string{"library:read", "library:search", "library:write", "credits:spend"}
	})
	g := open(t, "mcp-servers.md", "Warehouse")
	g.in.Route(loginHost+":443", site.Host+":"+site.Port)
	g.part("Example: Suno")
	const project = "Music"
	g.has("create one under *Projects*, such as `" + project + "`")
	g.menu("Projects")
	g.follow("New project")
	g.alice.Fill("Name", project)
	g.alice.Fill("Short name", "music")
	g.follow("Create project")

	link := regexp.MustCompile(`(?m)^https://gatehouse\.example\.com(/new/connector\?\S+)$`).FindStringSubmatch(g.section("1. Make the connector"))
	if link == nil {
		t.Fatal("the guide has no link")
	}
	g.alice.Open(link[1])
	g.alice.See("A link has filled in this form")
	g.look() // the limits are unfolded, because the link has changed one
	filled := map[string]string{}
	for _, name := range []string{"Name", "Short name", "Address of the MCP server", "Time for a call"} {
		filled[name] = g.alice.Value(name)
	}
	g.fill("1. Make the connector", nil)
	for name, value := range filled {
		if got := g.alice.Value(name); got != value && got+"0s" != value {
			t.Errorf("the link fills in %s with %q, and the table says %q", name, value, got)
		}
	}
	// From here on it is the server of this test.
	g.alice.Fill("Address of the MCP server", site.Address())
	g.alice.Fill("Private networks that it may reach", "127.0.0.1/32")
	g.alice.Click("Certificates of the MCP server")
	g.alice.Fill("Certificates to trust", site.CA)
	g.follow("Create connector")

	g.has("Choose *Sign in with a browser*, press *Ask the server*, and read the page", "To make songs, `credits:spend` has to be ticked", "Press *Go on and sign in*")
	g.tab("Sign in with a browser")
	g.follow("Ask the server")
	g.alice.Click("library:write")
	g.alice.Fill("Host that gets the access", site.Host+":"+site.Port)
	g.allow(site, "with the rights library:read library:search credits:spend offline_access.")
	g.alice.See("You are signed in at the server.")

	g.has("Press *Test*, *Go on to the tools* and *Read its tools*", "look at the column *Effect*")
	g.follow("Test")
	g.follow("Test the connection")
	g.follow("Go on to the tools")
	g.follow("Read its tools")
	g.follow("Read its tools")
	var tools []string
	for _, row := range regexp.MustCompile("(?m)^\\| [^|]+ \\| (`.*`) \\|$").FindAllStringSubmatch(g.section("3. Choose the tools"), -1) {
		for _, m := range regexp.MustCompile("`([a-z-]+)`").FindAllStringSubmatch(row[1], -1) {
			tools = append(tools, strings.ReplaceAll(m[1], "-", "_")+" "+m[1])
		}
	}
	if len(tools) != 7 {
		t.Fatalf("the guide names the tools %q", tools)
	}
	for _, name := range tools {
		g.alice.Click(name)
	}
	g.follow("Take the chosen ones")
	g.alice.In("main").Follow("audio_create")
	g.look()
	g.connector("Suno")
	g.follow("Switch some on")
	for _, name := range tools {
		g.alice.Click(name)
	}
	g.follow("Switch on")
	g.alice.See("7 tools are on now.")
	g.menu("Tool console")

	g.has("needs the scope `api:call`", "Give the second one, in addition, to those who may spend credits")
	token := g.role("4. Two roles", "songs-listener", project, "Get data from internal systems and send data to them")
	look := []string{"api_suno_account_usage", "api_suno_library_list", "api_suno_library_search", "api_suno_audio_retrieve", "api_suno_audio_lyrics_alignment"}
	app := g.connect(token, look...)
	g.answer(app, "api_suno_account_usage", map[string]any{}, "the account of ada used account-usage")
	_, second, _ := strings.Cut(g.section("4. Two roles"), "The second one makes songs.")
	g.steps = "\n### The second role\n" + second
	g.makeRole("The second role", "songs-maker")
	g.assign("songs-maker", project, "My assistant", "bob")
	app = g.connect(token, append(look, "api_suno_audio_create", "api_suno_audio_wait")...)
	g.confirmed(app, "api_suno_audio_create", map[string]any{"title": "Waiting room"}, "Waiting room")
	g.answer(app, "api_suno_audio_wait", map[string]any{}, "used audio-wait")
	g.part("Example: Suno")
	g.unasked(app, "api_suno_audio_create", func(title string) map[string]any { return map[string]any{"title": title} }, "used audio-create")
	g.names()
}

// unasked follows somebody who does not want to be asked about each call of a tool any more: one role allows it, one person at a browser says so, the next calls run
// with whatever the app sends, and when that person takes it back, the next call asks again. Nothing here stands in for the gateway, the browser or the app.
func (g *guide) unasked(app *mcp.ClientSession, tool string, args func(title string) map[string]any, says string) {
	g.t.Helper()
	bob := g.in.Tab()
	bob.SignIn("bob")
	bob.Open(ui.StandingPath)
	bob.See("You have not switched off any question")
	bob.Miss("Ask me again")

	bob.Open(g.asks(app, tool, args("The first of many")))
	bob.See("Every app that acts as My assistant can then use "+tool+" for you without asking, whatever it sends, but no more than 10 calls a day.", "1 hour", "1 day", "7 days", "30 days")
	bob.Miss("90 days", "1 year")
	bob.Check("a call with an offer")
	g.seen.WriteString(bob.Text())
	bob.Click("7 days")
	bob.Decide("Allow, and stop asking")
	bob.See("This call was allowed. The app can make it now.", "You are not asked about this tool any more", "every app that acts as My assistant can use "+tool+" for you without asking.")
	for _, title := range []string{"The first of many", "Another one", "One more"} { // the first one is the call that was on the page
		g.answer(app, tool, args(title), says)
	}

	bob.Open(ui.ApprovalsPath)
	bob.Follow("Without asking")
	bob.At(ui.StandingPath)
	bob.See(tool, "My assistant", "2 times")
	bob.Check("what bob allowed")
	bob.Walk()
	g.seen.WriteString(bob.Text())
	// The log says of such a call that nobody was asked, and why.
	var event string
	for end := time.Now().Add(10 * time.Second); event == "" && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if err := g.in.DB.Pool.QueryRow(g.t.Context(), `SELECT coalesce(max(event_id::text), '') FROM audit.events WHERE tool = $1 AND status = 'ok' AND detail::jsonb ? 'standing'`, tool).Scan(&event); err != nil {
			g.t.Fatal(err)
		}
	}
	g.alice.Open(ui.AuditPath + "/" + event)
	g.alice.See("Without asking", "The person was not asked about this call, because they had allowed the tool for a while.")
	g.alice.Check("a call that nobody was asked about")

	bob.Follow("Ask me again")
	bob.See("you are asked again from the next one on.", "You have not switched off any question")
	bob.Open(g.asks(app, tool, args("Not without me")))
	bob.See("This call waits for your decision.", "Not without me", "Stop asking for this tool")
	bob.Decide("Deny")
	bob.See("This call was denied.")
}
