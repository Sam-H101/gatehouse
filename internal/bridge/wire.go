package bridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/sys/unix"
)

// maxMessage bounds one message in either direction.
const maxMessage = 16 << 20

// stuck is how long the program may read nothing while something waits for it. Many programs read nothing while a call runs, so this is longer than Gatehouse
// waits for any call.
const stuck = 3 * time.Minute

const cancelled = "notifications/cancelled"

var errTooLong = fmt.Errorf("the program sent a message of more than %d MiB", maxMessage>>20)

// wire carries the messages between the SDK's client and the program: one per line. The transports of the SDK do nearly that. This one exists because
//
//   - the client decodes results into its own types and loses what those do not know: the order of a schema's properties, new members, new types of
//     content. Whoever asks with an answer in the context gets the bytes of the program;
//   - many programs print a greeting or a warning to their standard output. The SDK ends the connection there, and this one passes over the line.
type wire struct {
	in  *os.File
	out *os.File
	log *slog.Logger

	read    *bufio.Reader
	writing chan struct{} // has room for one: whoever writes. A caller can stop waiting for it, unlike for a mutex
	stuck   time.Duration

	mu      sync.Mutex
	waiting map[jsonrpc.ID]*answer
	unsent  map[string]bool // the ids of calls that were given up before the program got anything of them
	broken  error           // why the connection ended, when it was not the end of the output
}

func newWire(p *program, o *Options) *wire {
	return &wire{
		in: p.stdin, out: p.stdout, read: bufio.NewReaderSize(p.stdout, 64<<10), writing: make(chan struct{}, 1), stuck: o.stuck,
		waiting: map[jsonrpc.ID]*answer{}, unsent: map[string]bool{}, log: o.Log,
	}
}

// answer takes the result of one request as the program wrote it.
type answer struct{ result []byte }

type answerKey struct{}

// Connect is for the client: there is only this one connection.
func (w *wire) Connect(context.Context) (mcp.Connection, error) { return w, nil }

// SessionID is part of the interface. Over pipes there are no sessions.
func (w *wire) SessionID() string { return "" }

// ask runs a request of the client and returns the bytes of its result.
func (w *wire) ask(ctx context.Context, request func(context.Context) error) ([]byte, error) {
	a := &answer{}
	defer w.forget(a)
	if err := request(context.WithValue(ctx, answerKey{}, a)); err != nil {
		return nil, err
	}
	if a.result == nil {
		return nil, errors.New("the program sent no result")
	}
	return a.result, nil
}

// forget is for requests that never get an answer, because the caller went away.
func (w *wire) forget(a *answer) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for id, x := range w.waiting {
		if x == a {
			delete(w.waiting, id)
		}
	}
}

func (w *wire) Write(ctx context.Context, m jsonrpc.Message) error {
	b, err := jsonrpc.EncodeMessage(m)
	if err != nil {
		return err
	}
	r, _ := m.(*jsonrpc.Request)
	if r != nil && r.IsCall() {
		if a, ok := ctx.Value(answerKey{}).(*answer); ok {
			w.mu.Lock()
			w.waiting[r.ID] = a
			w.mu.Unlock()
		}
	}
	if r != nil && r.Method == cancelled {
		if w.wasUnsent(r) {
			return nil
		}
		ctx = context.WithoutCancel(ctx) // the client gives this up after five seconds, and a busy program would do the work for nobody. No caller waits here
	}
	select {
	case w.writing <- struct{}{}:
	case <-ctx.Done():
		if r != nil && r.IsCall() {
			w.mu.Lock()
			w.unsent[fmt.Sprint(r.ID.Raw())] = true
			w.mu.Unlock()
		}
		return ctx.Err()
	}
	written := make(chan error, 1)
	go func() {
		defer func() { <-w.writing }()
		written <- w.send(append(b, '\n'))
	}()
	select {
	case err := <-written:
		return err
	case <-ctx.Done(): // the message goes on to its end, because half a line would spoil the next one
		return ctx.Err()
	}
}

// wasUnsent reports whether a message is about the end of a call that the program has never seen. It need not hear of it, and while it reads nothing there can be
// any number of them.
func (w *wire) wasUnsent(r *jsonrpc.Request) bool {
	about, err := decode[struct {
		ID jsontext.Value `json:"requestId"`
	}](r.Params)
	if err != nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	is := w.unsent[string(about.ID)]
	delete(w.unsent, string(about.ID))
	return is
}

// send writes one line, however long the program takes for what is before it, as long as it goes on reading. One that has stopped will not read anything any
// more, and the connection ends, so that whatever looks after the bridge starts both again.
func (w *wire) send(line []byte) error {
	for before := w.unread(); ; {
		if err := w.in.SetWriteDeadline(time.Now().Add(w.stuck)); err != nil {
			return err
		}
		n, err := w.in.Write(line)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return err
		}
		line = line[n:]
		now := w.unread()
		if now < before+n {
			before = now
			continue
		}
		err = fmt.Errorf("the program has not read its input for %v", w.stuck)
		w.fail(err)
		_ = w.Close()
		return err
	}
}

// unread is how many bytes are in the pipe to the program.
func (w *wire) unread() (n int) {
	c, err := w.in.SyscallConn()
	if err != nil {
		return 0
	}
	_ = c.Control(func(fd uintptr) { n, _ = unix.IoctlGetInt(int(fd), unix.TIOCINQ) })
	return n
}

func (w *wire) fail(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.broken = err
}

func (w *wire) Read(context.Context) (jsonrpc.Message, error) {
	for {
		line, err := w.line()
		if err != nil {
			return nil, err
		}
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		m, err := jsonrpc.DecodeMessage(line)
		if err != nil {
			// Not the line itself: it can be a broken message with somebody's data.
			w.log.Warn("the program wrote a line to its standard output that is no MCP message, and it was passed over", "bytes", len(line))
			continue
		}
		if r, ok := m.(*jsonrpc.Response); ok && r.Error == nil {
			w.keep(r)
		}
		return m, nil
	}
}

// keep gives the result to whoever waits for its bytes. The client gets one that says nothing: it would only fail over what it does not know.
func (w *wire) keep(r *jsonrpc.Response) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if a, ok := w.waiting[r.ID]; ok {
		delete(w.waiting, r.ID)
		a.result = r.Result
		r.Result = []byte(`{"content":[],"tools":[]}`)
	}
}

func (w *wire) line() (line []byte, err error) {
	for {
		part, err := w.read.ReadSlice('\n')
		if len(line)+len(part) > maxMessage {
			w.fail(errTooLong)
			return nil, errTooLong
		}
		line = append(line, part...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err // an unfinished line at the end of the output is no message
		}
	}
}

// Close is called by the client when the connection has ended or shall end. Whoever started the program ends it.
func (w *wire) Close() error {
	_ = w.in.Close()
	return w.out.Close()
}

func (w *wire) why() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.broken
}

// decode reads what the program sent. What it does not know is ignored, and names are compared exactly.
func decode[T any](b []byte) (v T, err error) {
	err = json.Unmarshal(b, &v)
	return v, err
}
