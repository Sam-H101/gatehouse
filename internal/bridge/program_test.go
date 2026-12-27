package bridge

import (
	"bufio"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The tests start this test program again as the MCP server behind the bridge. It is written by hand and not with the SDK, because it has to send what
// the SDK would not. Its first argument says that it is a copy, and this variable which program it plays.
const (
	asProgram = "as-program"
	which     = "BRIDGE_TEST_PROGRAM"
)

func TestMain(m *testing.M) { os.Exit(begin(m)) }

// begin runs the tests only where nothing says that this is a copy. A copy that runs the tests starts copies that do the same, without an end, until
// the machine has no memory left. So neither the argument nor the variable alone decides, and the parent process is asked as well.
func begin(m *testing.M) (exit int) {
	name, set := os.LookupEnv(which)
	switch parent, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", os.Getppid())); {
	case len(os.Args) > 1 && os.Args[1] == asProgram:
		return play(name)
	case set:
		say("a copy without the argument %q", asProgram)
		return 2
	case err == nil && parent == self():
		say("a copy that was started without saying that it is one")
		return 2
	}
	return m.Run()
}

func self() string {
	path, err := os.Readlink("/proc/self/exe")
	if err != nil {
		panic(err)
	}
	return path
}

// copyOf is a command that plays a program.
func copyOf(name string) *exec.Cmd {
	c := exec.Command(self(), asProgram) //nolint:noctx // some have to live longer than whoever starts them
	c.Env = append(os.Environ(), which+"="+name)
	c.Stderr = os.Stderr
	return c
}

const (
	schemaOfEcho = `{"type":"object","properties":{"zebra":{"type":"string"},"ant":{"type":"integer","maximum":9007199254740993}},"required":["zebra"],"x-own":true}`
	outputOfEcho = `{"type":"object","properties":{"z":{},"a":{}},"$comment":"kept"}`
	everything   = `{"content":[{"type":"text","text":"<b>&","annotations":{"audience":["user"],"priority":0.5}},{"type":"image","data":"AAEC","mimeType":"image/png"},` +
		`{"type":"audio","data":"AAEC","mimeType":"audio/wav"},{"type":"resource_link","uri":"file:///a","name":"a","size":3},` +
		`{"type":"resource","resource":{"uri":"file:///a","text":"t","_meta":{"k":1}}},{"type":"hologram","depth":3}],` +
		`"structuredContent":{"z":12345678901234567890,"a":[1.50,null]},"_meta":{"example.com/k":{"z":1,"a":2}},"own":1}`
	pageOne = `{"tools":[
		{"name":"echo","title":"Echo","description":"Says it again","inputSchema":` + schemaOfEcho + `,"outputSchema":` + outputOfEcho + `,
		 "annotations":{"title":"E","readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},"_meta":{"example.com/m":{"z":1,"a":2}}},
		{"name":"careless","inputSchema":{"properties":{"b":{},"a":{}}}},
		{"name":"empty","inputSchema":{}},
		{"name":"absent"},
		{"name":"list","inputSchema":[]},
		{"name":"task","inputSchema":{"type":"object"},"execution":{"taskSupport":"required"}},
		{"name":"header","inputSchema":{"type":"object","properties":{"a":{"type":"object","x-mcp-header":"A"}}}},
		7
	],"nextCursor":"two"}`
)

// server is the state of the program.
type server struct {
	writing sync.Mutex
	mu      sync.Mutex
	cancel  map[string]chan struct{}
	more    bool // the tools have changed
}

type message struct {
	ID     jsontext.Value `json:"id"`
	Method string         `json:"method"`
	Params struct {
		Name      string         `json:"name"`
		Arguments jsontext.Value `json:"arguments"`
		Cursor    string         `json:"cursor"`
		RequestID jsontext.Value `json:"requestId"`
		Meta      jsontext.Value `json:"_meta"`
	} `json:"params"`
}

func (s *server) send(line string) {
	s.writing.Lock()
	defer s.writing.Unlock()
	_, _ = os.Stdout.WriteString(strings.ReplaceAll(line, "\n", " ") + "\n")
}

func (s *server) result(id jsontext.Value, result string) {
	s.send(`{"jsonrpc":"2.0","id":` + string(id) + `,"result":` + result + `}`)
}

func (s *server) refuse(id jsontext.Value, e string) {
	s.send(`{"jsonrpc":"2.0","id":` + string(id) + `,"error":` + e + `}`)
}

func say(format string, args ...any) { _, _ = fmt.Fprintf(os.Stderr, format+"\n", args...) }

func text(v any) string {
	b, _ := json.Marshal(fmt.Sprint(v))
	return `{"content":[{"type":"text","text":` + string(b) + `}]}`
}

func play(name string) int {
	switch name {
	default:
		say("there is no program %q", name)
		return 2
	case "tools", "modern", "talkative", "loop", "no-tools":
	case "ends":
		say("%s", strings.Repeat("thinking\n", 100)+"no, thank you")
		return 7
	case "silent":
		_, _ = os.Stdin.Read(make([]byte, 1)) // the greeting
		select {}
	case "stubborn-child":
		signal.Ignore(syscall.SIGTERM)
		time.Sleep(time.Hour)
	case "orphan":
		// Until the parent has ended. With the race detector that takes a second.
		for parent, end := os.Getppid(), time.Now().Add(5*time.Second); os.Getppid() == parent && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		}
		say("orphan %d is now a child of %d", os.Getpid(), os.Getppid())
		return 0
	case "leaves-orphan":
		say("orphan is %d", child("orphan"))
		return 0
	case "stubborn":
		signal.Ignore(syscall.SIGTERM)
		say("stubborn child is %d", child("stubborn-child"))
	}
	if name == "talkative" {
		fmt.Println("Welcome to the inventory, version 1.2")
		fmt.Println(`{"jsonrpc":"2.0","broken`)
	}
	s := &server{cancel: map[string]chan struct{}{}}
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			say("the input has ended")
			if name == "stubborn" {
				time.Sleep(time.Hour)
			}
			return 0
		}
		var m message
		if err := json.Unmarshal(line, &m); err != nil {
			say("cannot read %q: %v", line, err)
			return 1
		}
		s.answer(name, m)
	}
}

func child(name string) int {
	c := copyOf(name)
	c.Stdout = os.Stdout // and holds it open, as a program does that starts others without care
	if err := c.Start(); err != nil {
		say("%v", err)
		return 0
	}
	return c.Process.Pid
}

func (s *server) answer(name string, m message) {
	const info = `"serverInfo":{"name":"inventory","title":"Inventory","version":"1.2"},"instructions":"Look first."`
	switch m.Method {
	case "initialize":
		if name == "modern" {
			say("modern refuses initialize")
			s.refuse(m.ID, `{"code":-32601,"message":"initialize is gone"}`)
			return
		}
		s.result(m.ID, `{"protocolVersion":"2025-11-25","capabilities":{"tools":{"listChanged":true},"prompts":{},"logging":{}},`+info+`}`)
	case "server/discover":
		s.result(m.ID, `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private",
			"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"modern","version":"2"}},"instructions":"Look first."}`)
	case "tools/list":
		s.list(name, m)
	case "tools/call":
		if m.Params.Name == "deaf" {
			say("no more reading")
			select {}
		}
		if m.Params.Name == "busy" { // reads nothing meanwhile, as programs do that work through one call after the other
			say("busy")
			s.call(m, nil)
			return
		}
		cancelled := make(chan struct{})
		s.mu.Lock() // before the next message is read, which can be the end of this call
		s.cancel[string(m.ID)] = cancelled
		s.mu.Unlock()
		go s.call(m, cancelled)
	case "notifications/cancelled":
		s.mu.Lock()
		if c := s.cancel[string(m.Params.RequestID)]; c != nil {
			close(c)
			delete(s.cancel, string(m.Params.RequestID))
			say("the call was cancelled")
		}
		s.mu.Unlock()
	case "notifications/initialized":
		say("greeted")
	default:
		if len(m.ID) > 0 {
			s.refuse(m.ID, `{"code":-32601,"message":"unknown method"}`)
		}
	}
}

func (s *server) list(name string, m message) {
	s.mu.Lock()
	more := s.more
	s.mu.Unlock()
	switch {
	case name == "loop":
		s.result(m.ID, `{"tools":[],"nextCursor":"again"}`)
	case name == "no-tools":
		s.refuse(m.ID, `{"code":-32601,"message":"no tools here"}`)
	case m.Params.Cursor == "":
		s.result(m.ID, pageOne)
	case more:
		s.result(m.ID, `{"tools":[{"name":"grown","inputSchema":{"type":"object"}}]}`)
	default:
		tools := []string{}
		for _, n := range []string{"tell", "everything", "fails", "refuses", "asks", "nothing", "rubbish", "wait", "grow", "end", "big", "orphan", "deaf", "busy"} {
			tools = append(tools, `{"name":"`+n+`","inputSchema":{"type":"object"}}`)
		}
		s.result(m.ID, `{"tools":[`+strings.Join(tools, ",")+`]}`)
	}
}

func (s *server) call(m message, cancelled chan struct{}) {
	args := struct {
		N int `json:"n"`
	}{}
	_ = json.Unmarshal(m.Params.Arguments, &args)
	switch m.Params.Name {
	case "echo":
		s.result(m.ID, `{"content":[],"structuredContent":{"arguments":`+string(m.Params.Arguments)+`,"meta":`+orNull(m.Params.Meta)+`}}`)
	case "tell": // the variables that the test asks for
		var out []string
		for _, v := range os.Environ() {
			if strings.HasPrefix(v, "GATEHOUSE_") || strings.HasPrefix(v, "SECRET_") || strings.HasPrefix(v, "PLAIN_") {
				out = append(out, v)
			}
		}
		s.result(m.ID, text(strings.Join(out, "|")+"|"+strings.Join(os.Args[2:], "|")))
	case "everything":
		s.result(m.ID, everything)
	case "fails":
		s.result(m.ID, `{"content":[{"type":"text","text":"out of stock"}],"isError":true}`)
	case "refuses":
		s.refuse(m.ID, `{"code":-32042,"message":"not today","data":{"until":"tomorrow"}}`)
	case "asks":
		s.result(m.ID, `{"resultType":"input_required","inputRequests":{"a":{"method":"elicitation/create","params":{"message":"Your password?"}}},"requestState":"x"}`)
	case "rubbish":
		s.result(m.ID, `{"content":"none"}`)
	case "wait":
		say("waiting")
		select {
		case <-cancelled:
		case <-time.After(time.Duration(args.N) * time.Millisecond):
			s.result(m.ID, text("waited"))
		}
	case "busy":
		time.Sleep(time.Duration(args.N) * time.Millisecond)
		s.result(m.ID, text("done"))
	case "grow":
		s.mu.Lock()
		s.more = true
		s.mu.Unlock()
		s.send(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`)
		s.result(m.ID, text("grown"))
	case "end":
		os.Exit(args.N)
	case "big":
		s.result(m.ID, `{"content":[{"type":"text","text":"`+strings.Repeat("x", args.N)+`"}]}`)
	case "orphan":
		if err := copyOf("leaves-orphan").Run(); err != nil {
			say("%v", err)
		}
		s.result(m.ID, text("started"))
	default:
		s.refuse(m.ID, `{"code":-32602,"message":"unknown tool"}`)
	}
}

func orNull(v jsontext.Value) string {
	if len(v) == 0 {
		return "null"
	}
	return string(v)
}
