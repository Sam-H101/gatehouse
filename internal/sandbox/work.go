package sandbox

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"example.com/gatehouse/internal/sandbox/wire"
)

// late is how long after its own deadline a process is ended. The process stops the program first, if it can, and says where it was.
const late = 250 * time.Millisecond

// work gives one order to a process and hands its messages to hear until the last one, which it returns. bytes is the most that all messages
// together may have.
func (p *Pool) work(ctx context.Context, c *child, o *wire.Order, doc []byte, bytes int, hear func(*wire.Message) error) (*wire.Message, error) {
	// A process that reads nothing would block the writes below, and a write to a pipe does not know about ctx.
	stop := context.AfterFunc(ctx, c.kill)
	defer stop()
	if err := c.shrink(o.Memory); err != nil {
		return nil, c.why(ctx, err)
	}
	if err := wire.Write(c.to, o); err != nil {
		return nil, c.why(ctx, err)
	}
	if err := wire.WriteDocument(c.to, doc); err != nil {
		return nil, c.why(ctx, err)
	}
	for {
		m, err := wire.Read[wire.Message](c.in)
		if err != nil {
			return nil, c.why(ctx, err)
		}
		if bytes -= len(m.Name) + len(m.Value) + len(m.Text) + len(m.Path) + len(m.Summary) + len(m.Output) + len(m.Params) + 1; bytes < 0 {
			return nil, fmt.Errorf("%w: it says too much", ErrHostile)
		}
		if m.Kind == wire.Done {
			return m, nil
		}
		if err := hear(m); err != nil {
			if errors.Is(err, wire.ErrMessage) || errors.Is(err, wire.ErrProtocol) {
				err = c.why(ctx, err)
			}
			return nil, err
		}
	}
}

// Do runs a program. The result has what the program printed and used also when there is an error.
func (p *Pool) Do(ctx context.Context, j Job) (r Result, err error) {
	if err := j.check(&p.o); err != nil {
		return r, err
	}
	leave, err := p.enter(1)
	if err != nil {
		return r, err
	}
	defer leave()
	c, err := p.take(ctx)
	if err != nil {
		return r, err
	}
	defer c.end()
	begin := time.Now()
	defer func() { r.Took = time.Since(begin) }()
	ctx, cancel := context.WithTimeout(ctx, j.Limits.Time+late)
	defer cancel()

	order := &wire.Order{
		Do: wire.Run, Memory: j.Limits.Memory, Source: j.Main, Modules: j.Modules, Functions: j.Functions, Input: present(j.Input), Steps: j.Limits.Steps,
		WallMS: max(1, j.Limits.Time.Milliseconds()), MaxOutput: j.Limits.Output, MaxLog: j.Limits.Log,
	}
	var log []byte
	most := j.Limits.Calls*(wire.MaxValue+200) + 2*j.Limits.Log + wire.MaxValue + wire.MaxErrorText + 200
	last, err := p.work(ctx, c, order, nil, most, func(m *wire.Message) error {
		switch m.Kind {
		case wire.Log:
			// It stops by itself at the limit, with one end of a line on top.
			if log = append(log, m.Text...); len(log) > j.Limits.Log+utf8.UTFMax {
				return fmt.Errorf("%w: it prints too much", wire.ErrProtocol)
			}
			return nil
		case wire.Call:
			if m.ID != uint64(r.Calls)+1 || !slices.Contains(j.Functions, m.Name) { //nolint:gosec // it is not negative
				return fmt.Errorf("%w: a call that it cannot make", wire.ErrProtocol) // a program has only what was declared, so this is no mistake of it
			}
			if r.Calls == j.Limits.Calls {
				return ErrCalls
			}
			r.Calls++
			a, err := j.Call(ctx, m.Name, m.Value)
			if err != nil {
				if ctx.Err() != nil {
					return c.why(ctx, err)
				}
				return err
			}
			if len(a.Value) > wire.MaxValue {
				a = Answer{Refusal: "the answer is too large for a program", Kind: "too_large"}
			}
			if err := wire.Write(c.to, &wire.Answer{ID: m.ID, Value: present(a.Value), Refusal: a.Refusal, Kind: a.Kind}); err != nil {
				return c.why(ctx, err)
			}
			return nil
		}
		return fmt.Errorf("%w: %.20q in a run", wire.ErrProtocol, m.Kind)
	})
	r.Log = string(log)
	if err != nil {
		return r, err
	}
	r.Steps = last.Steps
	switch last.End {
	case wire.EndOK:
		if len(last.Value) > j.Limits.Output {
			return r, fmt.Errorf("%w: a result over the limit", ErrHostile)
		}
		r.Output = last.Value
		return r, nil
	case wire.EndScript:
		return r, &ProgramError{Text: last.Text}
	}
	return r, limit(last.End)
}

// present makes no value of an empty one, which is not JSON.
func present(v jsontext.Value) jsontext.Value {
	if len(v) == 0 {
		return nil
	}
	return v
}

func limit(end string) error {
	switch end {
	case wire.EndSteps:
		return ErrSteps
	case wire.EndTime:
		return ErrTime
	case wire.EndOutput:
		return ErrOutput
	}
	return fmt.Errorf("%w: %.20q as its end", ErrHostile, end)
}

// function is the form of a name that a check can find.
var function = regexp.MustCompile(`^[\pL_][\pL\pN_]{0,99}\.[\pL_][\pL\pN_]{0,99}$`)

// Check compiles a program and its modules. Source that ends the process is no error: it is a problem of the program, and the text says so.
func (p *Pool) Check(ctx context.Context, s Source) (*Findings, error) {
	leave, err := p.enter(1)
	if err != nil {
		return nil, err
	}
	defer leave()
	c, err := p.take(ctx)
	if err != nil {
		return nil, err
	}
	defer c.end()
	asked := ctx
	ctx, cancel := context.WithTimeout(ctx, p.o.Time)
	defer cancel()
	f := &Findings{}
	order := &wire.Order{Do: wire.Check, Memory: p.o.Memory, Source: s.Main, Modules: s.Modules}
	last, err := p.work(ctx, c, order, nil, wire.MaxFrame, func(m *wire.Message) error {
		switch {
		case m.Kind == wire.Problem && len(f.Problems) < wire.MaxProblems:
			f.Problems = append(f.Problems, Problem{File: m.Path, Line: m.Line, Column: m.Column, Text: m.Text})
			return nil
		case m.Kind == wire.Uses && len(f.Functions) < wire.MaxFunctions && len(m.Name) <= wire.MaxReason:
			if function.MatchString(m.Name) {
				f.Functions = append(f.Functions, Use{Name: m.Name, File: m.Path, Line: m.Line, Column: m.Column})
			} else {
				f.Problems = append(f.Problems, Problem{File: MainFile, Line: 1, Column: 1, Text: "the name of a function is too long"})
			}
			return nil
		}
		return fmt.Errorf("%w: %.20q in a check", wire.ErrProtocol, m.Kind)
	})
	if asked.Err() != nil {
		return nil, asked.Err()
	}
	if errors.Is(err, ErrTime) || errors.Is(err, ErrMemory) || errors.Is(err, ErrCrashed) {
		return &Findings{Partial: true, Problems: []Problem{{
			File: MainFile, Line: 1, Column: 1, Text: "the program cannot be compiled within the limits of a run: it is too long or nested too deeply",
		}}}, nil
	}
	if err == nil && last.End != wire.EndOK {
		err = fmt.Errorf("%w: %.20q as the end of a check", ErrHostile, last.End)
	}
	if err != nil {
		return nil, err
	}
	f.Partial = last.Partial
	return f, nil
}

// ReadOpenAPI reads a document. A DocumentError says what is wrong with it.
func (p *Pool) ReadOpenAPI(ctx context.Context, doc []byte) (*Document, error) {
	places, memory := p.documentPlaces()
	leave, err := p.enter(places)
	if err != nil {
		return nil, err
	}
	defer leave()
	ctx, cancel := context.WithTimeout(ctx, documentTime)
	defer cancel()
	c, err := p.start(ctx, memory, documentTime) // those that wait have less memory
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrStart
	}
	defer c.end()
	d, count := &Document{}, 0
	order := &wire.Order{Do: wire.Document, Memory: memory, Size: len(doc)}
	last, err := p.work(ctx, c, order, doc, mostOfDocument, func(m *wire.Message) error {
		switch m.Kind {
		case wire.Title:
			d.Title = m.Text
			return nil
		case wire.Server:
			if d.Servers = append(d.Servers, m.Text); len(d.Servers) <= wire.MaxServers {
				return nil
			}
		case wire.Operation:
			d.Operations = append(d.Operations, Operation{
				ID: m.Name, Method: m.Method, Path: m.Path, Summary: m.Summary, Description: m.Text, Input: m.Value, Output: m.Output, Params: m.Params,
				Mutates: m.Mutates, Destructive: m.Destructive,
			})
			if count++; count <= wire.MaxOperations && goodOperation(m) {
				return nil
			}
		case wire.Skipped:
			d.Skipped = append(d.Skipped, Skipped{Method: m.Method, Path: m.Path, Reason: m.Text})
			if count++; count <= wire.MaxOperations {
				return nil
			}
		}
		return fmt.Errorf("%w: %.20q from a document", wire.ErrProtocol, m.Kind)
	})
	switch {
	case err != nil:
		return nil, err
	case last.End == wire.EndDocument:
		return nil, &DocumentError{Text: last.Text}
	case last.End != wire.EndOK:
		return nil, limit(last.End)
	}
	return d, nil
}

// mostOfDocument is the size of the largest answer about a document.
const mostOfDocument = wire.MaxDocument + wire.MaxOperations*(wire.MaxPath+wire.MaxReason+20) + wire.MaxServers*wire.MaxAddress + 4096

var (
	slug    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,34}$`)
	methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
)

// goodOperation checks what others build upon: the name becomes part of a tool, and only a reading method can be harmless.
func goodOperation(m *wire.Message) bool {
	return slug.MatchString(m.Name) && slices.Contains(methods, m.Method) && len(m.Path) > 0 && m.Path[0] == '/' &&
		m.Mutates == (m.Method != "GET" && m.Method != "HEAD") && m.Value.Kind() == '{' && m.Params.Kind() == '{'
}
