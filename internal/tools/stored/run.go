package stored

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/codestore"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/executor"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"
	"example.com/gatehouse/internal/rpcrole"
)

// Outcomes that no executor reports.
const (
	interrupted = "interrupted" // nobody has heard of its end: the caller left, a replica went away, or a part of ours failed
	revoked     = "revoked"     // the version or the right to call it was taken away in the middle
)

// run is the handler of a program.
func (r *Runtime) run(ctx context.Context, c *catalog.Call, e *entry) (*catalog.Result, error) {
	ran := &catalog.Ran{Outcome: catalog.NotRun}
	c.Ran = ran
	defer func() { r.metrics.runs.WithLabelValues(e.tool.Name, ran.Outcome).Inc() }()
	p, err := r.programs.get(ctx, e)
	if err != nil {
		return nil, err
	}
	s := &session{r: r, c: c, e: e, m: e.manifest, values: r.o.Values.Of(e.collection), ran: ran}
	res, err := r.o.Executor.Do(ctx, executor.Run{
		ID: c.ID.String(), Program: p.Program, Input: jsontext.Value(c.Raw), Limits: limitsOf(e.manifest), Functions: functionsOf(e.manifest),
		Shares: []string{"tool/" + e.path, "caller/" + caller(c.Principal)}, Call: s.call,
	})
	if res == nil {
		return nil, cmp.Or(s.ended, s.notDone(err))
	}
	*ran = catalog.Ran{
		Outcome: executor.OutcomeName(res.Outcome), TookMS: res.Took.Milliseconds(), Steps: res.Steps, Calls: res.Calls, KVReads: ran.KVReads, KVWrites: ran.KVWrites,
		OutputBytes: len(res.Output),
	}
	r.metrics.seconds.WithLabelValues(e.tool.Name).Add(res.Took.Seconds())
	r.metrics.steps.WithLabelValues(e.tool.Name).Add(float64(res.Steps))
	if s.ended != nil {
		if ran.Outcome = interrupted; core.Is(s.ended, core.Forbidden) {
			ran.Outcome = revoked
		}
		return nil, s.ended
	}
	if err != nil {
		return nil, r.failed(ctx, c, e, s, res, err)
	}
	return result(res.Output)
}

// notDone is for a run without a result.
func (s *session) notDone(err error) error {
	if s.asked {
		s.ran.Outcome = interrupted // it had begun, and nobody knows how far it came
		return err
	}
	if rpcrole.IsBusy(err) {
		busy := core.Errorf(core.Limited, "all places for stored tools are taken at the moment. Nothing was done, so the same call can be made again shortly").Because(err)
		busy.RetryAfter = time.Second
		return busy
	}
	if !core.Is(err, core.Unavailable) {
		s.ran.Outcome = interrupted
	}
	return err
}

// failed makes the error for the app. The texts of the program stay here: they are for its author, who sees them in a test run.
func (r *Runtime) failed(ctx context.Context, c *catalog.Call, e *entry, s *session, res *executor.Result, err error) error {
	switch res.Outcome {
	case executorv1.Outcome_OUTCOME_HOSTILE:
		r.o.Log.ErrorContext(ctx, "ALARM: a published program broke out of its interpreter and was stopped by the sandbox. Revoke it and find out who has written, approved and published it",
			"tool", e.tool.Name, "version", e.number, "request", c.ID.String())
	case executorv1.Outcome_OUTCOME_BAD_SIGNATURE:
		r.programs.drop(e.sourceKey())
		r.o.Log.ErrorContext(ctx, "the executor does not accept the signature of a published version", "tool", e.tool.Name, "version", e.number, "reason", res.ForAuthor)
	case executorv1.Outcome_OUTCOME_SCRIPT_ERROR:
		// An app can do something about a call that was refused, but not about a mistake in the program. The text of the refusal can have words that the
		// program has chosen, such as a path, so only its kind is told.
		if s.refused.kind != "" && strings.Contains(res.ForAuthor, s.refused.text) {
			return core.Errorf(core.Upstream, "the tool stopped, because its call of %s failed: %s", s.refused.what, meaning[s.refused.kind])
		}
	}
	return err
}

// meaning says what a kind of error means for whoever has called the stored tool.
var meaning = map[string]string{
	string(core.Invalid):     "it did not accept the arguments. Check those of this tool against its description. If they are right, the mistake is inside this tool, and its author finds the reason in the audit log",
	string(core.NotFound):    "it did not find something, or you have no access to it",
	string(core.Conflict):    "something has changed in between. Look at the current state before you call this tool again",
	string(core.Forbidden):   "it is not allowed for you, or a person has to confirm each call of it. Then call that tool itself",
	string(core.Limited):     "there were too many calls. Wait before you call this tool again",
	string(core.TooLarge):    "something was too large. Ask this tool for less at once",
	string(core.Timeout):     "it took too long. Ask this tool for less at once",
	string(core.Unavailable): "it does not work at the moment. Try again later",
	string(core.Upstream):    "the system behind it did not answer as it should. Try again later",
	failed:                   "the system behind it refused the request",
}

func limitsOf(m *codestore.Manifest) executor.Limits {
	return executor.Limits{
		Time: time.Duration(m.Limits.TimeoutMS) * time.Millisecond, Memory: m.Limits.MemoryBytes, Output: m.Limits.MaxOutput, Calls: m.Limits.MaxCalls,
	}
}

// functionsOf are those that were signed, as far as this version of Gatehouse still gives them for the same capabilities.
func functionsOf(m *codestore.Manifest) []string {
	now := codestore.FunctionsOf(m.Capabilities, m.Mutates)
	return slices.DeleteFunc(slices.Clone(m.Functions), func(f string) bool { return !slices.Contains(now, f) })
}

// caller names a person, whichever agents act for them, or an agent that acts alone. The executor learns no id.
func caller(p *core.Principal) string {
	who := p.AgentID
	if p.HasUser() {
		who = p.UserID
	}
	h := sha256.Sum256(who[:])
	return hex.EncodeToString(h[:12])
}

// result turns what the program returned into a result: a text is the text, a dict is also the structured result, and nothing is "Done.".
func result(output jsontext.Value) (*catalog.Result, error) {
	if len(output) == 0 {
		return &catalog.Result{Text: "Done."}, nil
	}
	switch output.Kind() {
	case 'n':
		return &catalog.Result{Text: "Done."}, nil
	case '"':
		var text string
		if err := jsonv2.Unmarshal(output, &text); err != nil {
			return nil, fmt.Errorf("the executor gave an output that is not JSON (%T)", err)
		}
		if strings.TrimSpace(text) == "" {
			text = "The tool returned an empty text."
		}
		return &catalog.Result{Text: text}, nil
	case '{':
		return &catalog.Result{Text: string(output), Structured: json.RawMessage(output)}, nil
	}
	return &catalog.Result{Text: string(output)}, nil
}
