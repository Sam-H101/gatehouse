package invoke

import (
	"cmp"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
)

// detail is the part of an audit event that has no column. The names are part of the data of running systems.
type detail struct {
	Via         string          `json:"via,omitzero"`
	Args        json.RawMessage `json:"args,omitzero"`
	ArgsSHA     string          `json:"args_sha256,omitzero"`
	ToolVersion string          `json:"tool_version,omitzero"`
	Credential  core.Credential `json:"credential,omitzero"`
	Grant       string          `json:"grant,omitzero"`
	Client      string          `json:"client,omitzero"`
	Approval    string          `json:"approval,omitzero"` // the decision that was used, or that is waited for
	Standing    string          `json:"standing,omitzero"` // the standing permission because of which nobody was asked
	Within      *within         `json:"within,omitzero"`
	Through     string          `json:"through,omitzero"` // tool_invoke, when the app called the tool with it
	Run         *catalog.Ran    `json:"run,omitzero"`     // of stored code
	Masked      map[string]int  `json:"masked,omitzero"`  // credentials in the result, by kind
	Truncated   bool            `json:"truncated,omitzero"`
	Error       core.Kind       `json:"error,omitzero"`
	// Invalid is what the schema of the tool says about the arguments: which one is wrong and what is wanted there, never its value. The author of a stored
	// tool, whose app hears only that something inside of the tool is wrong, finds it here.
	Invalid string `json:"invalid,omitzero"`
}

// within is the call that made this one.
type within struct {
	Request string `json:"request"`
	Tool    string `json:"tool"`
	Depth   int    `json:"depth"`
}

// announce fixes what the audit log will say about the arguments, before a handler can touch them. For a call that changes
// something, or runs stored code, it returns only after the log has it.
func (c *call) announce(ctx context.Context) error {
	c.auditArgs()
	if !c.tool.Mutates && c.tool.Family != catalog.Stored {
		return nil
	}
	err := c.e.o.Audit.LogSync(ctx, c.event(audit.Started, nil))
	c.begun = err == nil || errors.Is(err, audit.ErrUnconfirmed)
	if err != nil {
		c.reason = auditUnavailable
		return unavailable("the call was not carried out, because the audit log cannot be written at the moment", err)
	}
	c.announced = true
	return nil
}

func (c *call) auditArgs() {
	if c.noted {
		return
	}
	c.noted = true
	mode, sent := catalog.AuditHash, c.bound
	var content []string
	if c.audited != nil {
		mode, content = c.audited.Audit, c.audited.Content
	}
	if sent == nil {
		sent = c.r.Args
	}
	c.argsDetail, c.argsSHA = auditArgs(mode, content, c.whole, sent)
}

// finish writes the end of the call into the audit log, also when the client is gone, and then counts it. When the log does
// not take it, the caller gets an error in place of the result: nothing happens here without a trace. If something may have
// changed, that error is not Unavailable: clients repeat those by themselves, and it would happen twice.
func (c *call) finish(ctx context.Context, span trace.Span, failure *core.Error) error {
	status := audit.Refused
	switch {
	case failure == nil && (c.out.result == nil || !c.out.result.IsError):
		status = audit.OK
	case c.ran || c.replay:
		status = audit.Failed
	}
	c.auditArgs()
	event := c.event(status, failure)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTime)
	defer cancel()
	err := c.e.o.Audit.Log(ctx, event)
	if err != nil {
		c.reason = auditUnavailable
		c.e.o.Log.ErrorContext(ctx, "the end of a tool call could not be recorded", "tool", c.r.toolName(), "status", status, "error", err)
	}

	c.e.metrics.done(c, status, event.Duration)
	span.SetAttributes(
		attribute.String("gatehouse.tool", c.r.toolName()), attribute.String("gatehouse.status", string(status)),
		attribute.String("gatehouse.reason", string(c.reason)),
	)
	if status == audit.Failed || err != nil {
		span.SetStatus(codes.Error, string(c.reason))
	}
	if err == nil {
		return nil
	}
	if c.changed() {
		return core.Errorf(core.Timeout, "the call was carried out, but its end could not be recorded in the audit log; look before you repeat it")
	}
	return core.Errorf(core.Unavailable, "the call could not be recorded in the audit log, try again shortly")
}

func (c *call) event(status audit.Status, failure *core.Error) audit.Event {
	d := detail{
		Via: c.r.Via, Masked: c.out.found, Truncated: c.out.result != nil && c.out.result.Truncated,
	}
	if !c.announced { // the arguments stand in the first event of a call only
		d.Args, d.ArgsSHA = c.argsDetail, c.argsSHA
	}
	if c.p != nil {
		d.Credential, d.Grant, d.Client = c.p.Credential, c.p.GrantID, c.p.ClientID
	}
	if c.parent != nil {
		d.Within = &within{Request: c.parent.call.ID.String(), Tool: c.parent.call.Tool.Name, Depth: c.depth()}
	}
	if c.through != nil {
		d.Through = catalog.InvokeTool
	}
	if c.frame != nil {
		d.Run = c.frame.call.Ran
	}
	if c.taken != core.NoProject {
		d.Approval = c.taken.String()
	}
	if c.stands != core.NoProject {
		d.Standing = c.stands.String()
	}
	if failure != nil {
		d.Error, d.Invalid = failure.Kind, c.invalid
		if failure.Decision != nil {
			d.Approval = failure.Decision.ID
		}
	}
	name := c.r.Tool
	if c.audited != nil {
		d.ToolVersion = c.audited.Version
	} else {
		name = strings.ToValidUTF8(cutText(name, 128), "\ufffd")
	}
	decision := audit.Deny
	if c.policy.Allowed {
		decision = audit.Allow
	}
	now := c.e.o.Now()
	e := audit.Event{
		OccurredAt: now, RequestID: c.r.ID, TraceID: c.r.TraceID, Project: c.project, Action: string(core.ToolCall),
		Tool: name, Resource: "tool/" + name, Decision: decision, Reason: string(cmp.Or(c.reason, reason(authz.Allowed))),
		Status: status, BytesIn: len(c.r.Args) + len(c.r.Upload), BytesOut: c.out.size, Duration: max(0, now.Sub(c.start)),
		Concludes: c.begun,
	}
	if c.snap != nil {
		e.PolicyVersion = c.snap.Version
	}
	var err error
	if e.Detail, err = jsonv2.Marshal(d, jsontext.AllowInvalidUTF8(true), jsonv2.Deterministic(true)); err != nil {
		e.Detail = json.RawMessage(`{"detail":"could not be encoded"}`)
	}
	return e.By(c.p)
}

type metrics struct {
	calls   *prometheus.CounterVec   // family, tool, result
	seconds *prometheus.HistogramVec // family, tool
	running *prometheus.GaugeVec     // family
	refused *prometheus.CounterVec   // reason
	masked  *prometheus.CounterVec   // kind
	panics  prometheus.Counter
	added   *prometheus.HistogramVec // waited
}

func newMetrics(r prometheus.Registerer) (*metrics, error) {
	m := &metrics{
		calls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_tool_calls_total", Help: "Tool calls by result: ok, failed (it ran) or refused (it did not run).",
		}, []string{"family", "tool", "result"}),
		seconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "gatehouse_tool_call_seconds", Help: "Time of tool calls that ran, with all checks.",
			Buckets: []float64{.005, .02, .05, .1, .25, 1, 5, 30, 120},
		}, []string{"family", "tool"}),
		running: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gatehouse_tool_calls_running", Help: "Tool calls that run now.",
		}, []string{"family"}),
		refused: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_tool_calls_refused_total", Help: "Tool calls that did not run, by reason.",
		}, []string{"reason"}),
		masked: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gatehouse_tool_masked_total", Help: "Credentials that were masked in results, by kind.",
		}, []string{"kind"}),
		panics: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "gatehouse_tool_panics_total", Help: "Tool calls that ended in a panic.",
		}),
		added: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gatehouse_tool_call_added_seconds",
			Help:    "What Gatehouse adds to a call that ran, from the arrival of its request to the end of the call without the time of the tool itself. waited: whether the audit log had to have the start of the call first.",
			Buckets: []float64{.0005, .001, .002, .003, .005, .0075, .01, .015, .02, .03, .05, .1, .25, 1},
		}, []string{"waited"}),
	}
	if r == nil {
		return m, nil
	}
	for _, c := range []prometheus.Collector{m.calls, m.seconds, m.running, m.refused, m.masked, m.panics, m.added} {
		if err := r.Register(c); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// done counts a call. What a caller made up, and tools that they may not know, share one label: there is no end of names.
func (m *metrics) done(c *call, status audit.Status, took time.Duration) {
	family, tool := "other", "other"
	if c.tool != nil {
		family, tool = string(c.tool.Family), c.tool.Name
	}
	m.calls.WithLabelValues(family, tool, string(status)).Inc()
	if status == audit.Refused {
		m.refused.WithLabelValues(string(cmp.Or(c.reason, internal))).Inc()
	}
	if c.ran {
		m.seconds.WithLabelValues(family, tool).Observe(took.Seconds())
		if !c.r.Received.IsZero() {
			m.added.WithLabelValues(strconv.FormatBool(c.announced)).Observe((time.Since(c.r.Received) - c.own).Seconds())
		}
	}
}
