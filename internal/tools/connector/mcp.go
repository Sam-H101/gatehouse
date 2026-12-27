package connector

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/tools/connector/mcpwire"
)

// Limits of a list of tools. A server with more is not one that a person could look through.
const (
	mostPages = 50
	mostTools = 2000
	maxList   = 4 << 20 // bytes of all pages together, and of each
	readWait  = time.Minute
)

// Offer is what an MCP server says about itself and its tools. All of it is text of somebody else: it becomes a tool only when a person has chosen it.
type Offer struct {
	Server   string // its name and version
	Protocol string // the revision that Gatehouse speaks with it
	Tools    []OfferedTool
	Skipped  []SkippedTool
	Sum      [32]byte // of the list as the server sent it
	Bytes    int      // of that list
}

// OfferedTool is a tool that an operation can be made of. The schemas have the form that Operation.Check wants, with as little changed as possible.
type OfferedTool struct {
	Name        string
	Title       string
	Description string
	Input       json.RawMessage
	Output      json.RawMessage // nil: none, or one that cannot be used
	Mutates     bool            // unless the server says that the tool only reads
	Destructive bool            // unless the server says that it only reads or only adds
}

// SkippedTool cannot be a tool here.
type SkippedTool struct{ Name, Reason string }

// ReadTools asks an MCP server for the list of its tools, with the settings and the credential that are stored. The error is a *core.Error for the
// person who asked. It says no more about the network than Probe does.
func (r *Runtime) ReadTools(ctx context.Context, s *Settings) (*Offer, error) {
	if s.Kind != MCP {
		return nil, core.Errorf(core.Conflict, "this connector leads to an HTTP API, which has no list of tools")
	}
	own := *s
	own.Timeout, own.MaxResponse = probeWait, maxList // the limits of the connector are for calls
	h, err := r.testHost(&own)
	if err != nil {
		return nil, core.Errorf(core.Invalid, "the settings of the connector cannot be used").Because(err)
	}
	defer h.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, readWait)
	defer cancel()
	defer h.greeter.part(ctx)

	first, stop := context.WithTimeout(ctx, probeWait)
	g, a, err := h.greeter.greeted(first)
	stop()
	if g == nil {
		return nil, h.cannotRead(ctx, a, err)
	}
	l := &list{offer: &Offer{Server: g.server, Protocol: g.revision}, names: map[string]int{}}
	cursor, seen := "", map[string]bool{}
	for page := 1; ; page++ {
		params := map[string]any{}
		if page > 1 {
			params["cursor"] = cursor
		}
		next, more, err := h.page(ctx, l, params)
		switch {
		case err != nil:
			return nil, err
		case !more:
			return l.done(), nil
		case page == mostPages:
			return nil, core.Errorf(core.Upstream, "the MCP server sends its list of tools in more than %d pages. Gatehouse does not read such a list", mostPages)
		case seen[next]:
			return nil, core.Errorf(core.Upstream, "the MCP server sends the same page of its list of tools again and again. Ask the owners of the server")
		}
		cursor, seen[next] = next, true
	}
}

// page reads one page of the list.
func (h *host) page(ctx context.Context, l *list, params map[string]any) (next string, more bool, err error) {
	short, cancel := context.WithTimeout(ctx, probeWait)
	defer cancel()
	a, _, err := h.converse(short, &request{op: &operation{method: http.MethodPost}, rpc: &message{method: mcpwire.ListTools, params: params}})
	if err != nil {
		return "", false, h.cannotRead(ctx, nil, err)
	}
	defer h.release(a)
	if a.reply == nil {
		return "", false, h.cannotRead(ctx, a, nil)
	}
	next, more, err = mcpwire.ParseTools(a.reply, func(t *mcpwire.Tool) error {
		return l.add(ctx, t, a.mask)
	})
	var known *core.Error
	switch {
	case errors.As(err, &known):
		return "", false, err
	case err != nil:
		return "", false, h.cannotRead(ctx, nil, unusable(err))
	}
	return next, more, nil
}

// cannotRead explains to a person why there is no list: either the answer of the server or the error that came instead.
func (h *host) cannotRead(ctx context.Context, a *answer, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return core.Errorf(core.Timeout, "the MCP server needs too long to send the list of its tools").Because(err)
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil && errors.Is(err, httpx.ErrResponseTooLarge):
		return errLongList
	case a != nil && a.fault != nil && a.fault.Code == mcpwire.MethodNotFound && !a.early:
		return core.Errorf(core.Upstream, "the MCP server answers, but it offers no tools")
	}
	return core.Errorf(core.Upstream, "%s", strings.TrimSuffix(h.trouble(ctx, a, err), ".")).Because(err)
}

var errLongList = core.Errorf(core.TooLarge, "the list of the tools of the MCP server is longer than %d bytes. Gatehouse does not read such a list", maxList)

// list collects the tools of all pages.
type list struct {
	offer *Offer
	names map[string]int // how often each was there
	count int
	raw   []byte // the sums of the tools
}

// add looks at one tool. What the server sent with it is masked: descriptions and schemas are shown to people and models, and some servers repeat what they
// were called with. The parts of t are gone after the call. Its error ends the reading; that of ctx does too, since looking at hundreds of large schemas takes a while.
func (l *list) add(ctx context.Context, t *mcpwire.Tool, mask *masker) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if l.count++; l.count > mostTools {
		return core.Errorf(core.TooLarge, "the MCP server has more than %d tools. Gatehouse does not read such a list", mostTools)
	}
	if l.offer.Bytes += len(t.Raw); l.offer.Bytes > maxList {
		return errLongList
	}
	sum := sha256.Sum256(t.Raw)
	l.raw = append(l.raw, sum[:]...)
	skip := func(reason string) error {
		l.offer.Skipped = append(l.offer.Skipped, SkippedTool{Name: cutText(mask.text(printed(t.Name)), maxShown), Reason: mask.text(printed(reason))})
		return nil
	}
	if t.Problem != "" {
		return skip(t.Problem)
	}
	if l.names[t.Name]++; l.names[t.Name] > 1 {
		return nil // done has more to say about it
	}
	if mask.text(t.Name) != t.Name {
		return skip("its name has the credential of the connector in it")
	}
	// Whether an argument goes into a header is decided by the schema that the server sent. A rule that is broken there must not be repaired here.
	if _, err := mcpwire.Mirrors(t.Input); err != nil {
		return skip(err.Error())
	}
	input, err := mcpwire.Arguments(ctx, t.Input)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return skip(err.Error())
	}
	o := &Operation{Remote: t.Name, Input: json.RawMessage(mask.text(string(input)))}
	if len(t.Output) > 0 {
		o.Output = json.RawMessage(mask.text(string(mcpwire.Answer(ctx, t.Output))))
	}
	if err := o.Check(); err != nil {
		return skip(core.Public(err).Message)
	}
	if len(o.Output) == 0 {
		o.Output = nil
	}
	l.offer.Tools = append(l.offer.Tools, OfferedTool{
		Name: t.Name, Title: mask.text(t.Title), Description: mask.text(t.Description), Input: o.Input, Output: o.Output,
		Mutates: !t.ReadOnly, Destructive: !t.ReadOnly && t.Destructive,
	})
	return nil
}

const maxShown = 200 // bytes of a name that cannot be used

// done takes out the tools whose name was there more than once: nobody can say which of them the server would run.
func (l *list) done() *Offer {
	once := l.offer.Tools[:0]
	for _, t := range l.offer.Tools {
		if n := l.names[t.Name]; n > 1 {
			l.offer.Skipped = append(l.offer.Skipped, SkippedTool{t.Name, fmt.Sprintf("the server has %d tools with this name, and nobody can say which one would run", n)})
			continue
		}
		once = append(once, t)
	}
	l.offer.Tools, l.offer.Sum = once, sha256.Sum256(l.raw)
	return l.offer
}
