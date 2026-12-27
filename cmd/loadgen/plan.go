package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

// plan is the file that says what happens: which calls, how many a second, for how long, and what counts as good enough.
type plan struct {
	// URL is the address of the MCP endpoint, as apps know it.
	URL string `yaml:"url"`
	// Streams is the share of the apps that keep a listen stream open, 0 to 1.
	Streams float64 `yaml:"streams"`
	// OpenPerSecond is how many streams are opened in a second at the beginning. Default 100.
	OpenPerSecond float64 `yaml:"open_per_second"`
	// Reload lets an app ask for its list of tools again when its stream says that it has changed, as real ones do.
	Reload bool `yaml:"reload"`
	// Timeout is how long an app waits for an answer. Default 30s.
	Timeout time.Duration `yaml:"timeout"`
	// AtOnce is how many calls can be under way. One more is not sent and counts as an error, so that a server that hangs does not
	// take the memory of the generator. Default 10000.
	AtOnce int `yaml:"at_once"`
	// Every is the time between two looks at the metrics. Default 5s.
	Every   time.Duration `yaml:"every"`
	Stages  []stage       `yaml:"stages"`
	Calls   []*callSpec   `yaml:"calls"`
	Targets []target      `yaml:"targets"`
}

// stage is a time with a constant rate.
type stage struct {
	Name string        `yaml:"name"`
	Rate float64       `yaml:"rate"` // calls in a second
	For  time.Duration `yaml:"for"`
	// Burst is how many calls come at the same moment. The rate stays what it is: 50 at a rate of 25 are 50 calls every two seconds. Default 1.
	Burst int `yaml:"burst"`
	// Warmup marks a stage that no target is about.
	Warmup bool `yaml:"warmup"`
}

// due says when call i begins, from the start of the stage.
func (s *stage) due(i int64) time.Duration {
	return time.Duration(float64(i-i%int64(s.Burst)) / s.Rate * float64(time.Second))
}

// callSpec is one kind of request in the mix.
type callSpec struct {
	Name   string         `yaml:"name"`
	Weight float64        `yaml:"weight"`
	Tool   string         `yaml:"tool"`   // for a call of a tool
	Method string         `yaml:"method"` // for everything else, such as tools/list
	Args   map[string]any `yaml:"args"`   // arguments of the tool, or params of the method
	// Expect is the outcome that counts as right: ok (default), failed for a result that says that the tool failed, refused for a tool that the
	// caller may not use, or decision for a call that a person has to confirm.
	Expect outcome `yaml:"expect"`
	// Key sends an idempotency key of its own with each call, which is what careful apps do with calls that change something.
	Key bool `yaml:"key"`
	// Pages reads the whole list, page after page, as one call.
	Pages bool `yaml:"pages"`
	// Apps is a pattern for the names of the apps that send it, such as person-*. Empty: all of them.
	Apps string `yaml:"apps"`

	args []part
}

// target is what has to be true at the end of a stage. It is about calls, or about the metrics of what is watched.
type target struct {
	Stage string `yaml:"stage"` // name; empty: every stage that is no warmup
	// Call limits the target to one kind of call. Empty: all together.
	Call   string        `yaml:"call"`
	P50    time.Duration `yaml:"p50"`
	P95    time.Duration `yaml:"p95"`
	P99    time.Duration `yaml:"p99"`
	Max    time.Duration `yaml:"max"`
	Errors *float64      `yaml:"errors"` // the largest share of calls with another outcome than expected

	// Watch is a pattern for the names of what is watched, such as gateway-*. Each one has to reach the target.
	Watch string `yaml:"watch"`
	// CPU is the largest share of its processors that it may use in the mean.
	CPU float64 `yaml:"cpu"`
	// Histogram is a metric to which p50, p95 and p99 apply, for example the time that the gateway adds. Labels select from it.
	Histogram string            `yaml:"histogram"`
	Labels    map[string]string `yaml:"labels"`
}

func readPlan(file string) (*plan, error) {
	b, err := os.ReadFile(file) //nolint:gosec // G304: the person who starts the program names the file
	if err != nil {
		return nil, err
	}
	p, err := parsePlan(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return p, nil
}

func parsePlan(b []byte) (*plan, error) {
	p := &plan{OpenPerSecond: 100, Timeout: 30 * time.Second, AtOnce: 10_000, Every: 5 * time.Second}
	if err := yaml.Load(b, p, yaml.WithKnownFields()); err != nil {
		return nil, err
	}
	return p, p.check()
}

func (p *plan) check() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if u, err := url.Parse(p.URL); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		bad("url must be the address of the MCP endpoint")
	}
	if !(p.Streams >= 0 && p.Streams <= 1) {
		bad("streams is a share between 0 and 1")
	}
	if !(p.OpenPerSecond > 0) || p.Timeout <= 0 || p.AtOnce <= 0 || p.Every <= 0 {
		bad("open_per_second, timeout, at_once and every must be positive")
	}
	if len(p.Stages) == 0 {
		bad("there is no stage")
	}
	names := map[string]bool{}
	for i := range p.Stages {
		s := &p.Stages[i]
		if s.Name == "" {
			s.Name = strconv.Itoa(i + 1)
		}
		if names[s.Name] {
			bad("two stages are called %q", s.Name)
		}
		names[s.Name] = true
		if s.Burst == 0 {
			s.Burst = 1
		}
		if !(s.Rate > 0) || s.Rate > 1e6 || s.For <= 0 || s.Burst < 0 {
			bad("stage %s needs a rate and a time", s.Name)
		}
	}
	calls := map[string]bool{}
	total := 0.0
	for i, c := range p.Calls {
		if c == nil {
			bad("call %d is empty", i+1)
			continue
		}
		if err := c.prepare(); err != nil {
			bad("call %d (%s): %w", i+1, c.Name, err)
		}
		if calls[c.Name] {
			bad("two calls are called %q", c.Name)
		}
		calls[c.Name] = true
		total += c.Weight
	}
	if !(total > 0) {
		bad("no call has a weight")
	}
	for i, t := range p.Targets {
		if t.Stage != "" && !names[t.Stage] {
			bad("target %d is about the stage %q, which does not exist", i+1, t.Stage)
		}
		if t.Call != "" && !calls[t.Call] {
			bad("target %d is about the call %q, which does not exist", i+1, t.Call)
		}
		if err := t.check(); err != nil {
			bad("target %d %w", i+1, err)
		}
	}
	return errors.Join(errs...)
}

func (t *target) check() error {
	times := t.P50 > 0 || t.P95 > 0 || t.P99 > 0 || t.Max > 0
	switch {
	case t.Watch == "" && (t.CPU != 0 || t.Histogram != ""):
		return errors.New("needs watch to say whose metrics it means")
	case t.Watch != "" && (t.Call != "" || t.Errors != nil || t.Max > 0):
		return errors.New("is about metrics, which know nothing of call, errors and max")
	case t.Watch != "" && t.CPU <= 0 && (t.Histogram == "" || !times):
		return errors.New("needs cpu, or a histogram with p50, p95 or p99")
	case t.Watch == "" && !times && t.Errors == nil:
		return errors.New("demands nothing")
	}
	if _, err := path.Match(t.Watch, ""); err != nil {
		return errors.New("has a pattern that cannot be read")
	}
	return nil
}

func (c *callSpec) prepare() error {
	if (c.Tool == "") == (c.Method == "") {
		return errors.New("needs either a tool or a method")
	}
	if c.Name == "" {
		c.Name = c.Tool + c.Method
	}
	if c.Expect == "" {
		c.Expect = ok
	}
	if !slices.Contains([]outcome{ok, failed, refused, decision}, c.Expect) {
		return fmt.Errorf("cannot expect %q", c.Expect)
	}
	if !(c.Weight >= 0) {
		return errors.New("the weight must not be negative")
	}
	if _, err := path.Match(c.Apps, ""); err != nil {
		return fmt.Errorf("apps: %w", err)
	}
	if c.Pages && c.Method == "" {
		return errors.New("only a list has pages")
	}
	args := c.Args
	if args == nil {
		args = map[string]any{}
	}
	b, err := json.Marshal(args)
	if err != nil {
		return err
	}
	c.args, err = split(b)
	return err
}

// part is a piece of a text: fixed bytes, or a placeholder that is different in every call.
type part struct {
	fixed  []byte
	kind   string
	lo, hi int
}

// split finds the placeholders in the arguments: ${app} is the number of the app, ${call} a number that no other call has, and ${1-500} a random number
// in this range. What they become has only letters, digits and hyphens, so the JSON around them stays as it is.
func split(b []byte) ([]part, error) {
	var out []part
	for {
		i := bytes.Index(b, []byte("${"))
		if i < 0 {
			return append(out, part{fixed: b}), nil
		}
		j := bytes.IndexByte(b[i:], '}')
		if j < 0 {
			return nil, errors.New("a placeholder does not end")
		}
		out = append(out, part{fixed: b[:i]})
		word := string(b[i+2 : i+j])
		switch lo, hi, isRange := strings.Cut(word, "-"); {
		case word == "app" || word == "call":
			out = append(out, part{kind: word})
		case isRange:
			from, err1 := strconv.Atoi(lo)
			to, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil || from > to {
				return nil, fmt.Errorf("the range ${%s} cannot be read", word)
			}
			out = append(out, part{kind: "range", lo: from, hi: to})
		default:
			return nil, fmt.Errorf("the placeholder ${%s} is unknown", word)
		}
		b = b[i+j+1:]
	}
}

// fill writes the arguments of one call.
func (c *callSpec) fill(app int, call string, r *rand.Rand) []byte {
	var out []byte
	for _, p := range c.args {
		switch p.kind {
		case "app":
			out = strconv.AppendInt(out, int64(app), 10)
		case "call":
			out = append(out, call...)
		case "range":
			out = strconv.AppendInt(out, int64(p.lo+r.IntN(p.hi-p.lo+1)), 10)
		default:
			out = append(out, p.fixed...)
		}
	}
	return out
}
