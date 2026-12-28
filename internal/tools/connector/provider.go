package connector

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/catalog"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/connector/db"
	"example.com/gatehouse/internal/tools/connector/params"
)

// margin is what a call has besides the time of its API, so that the error about the API is the one that the caller gets.
const margin = time.Second

// SecretLabel names the place of a sealed credential.
func SecretLabel(id uuid.UUID) string { return "tools.secrets/" + id.String() }

// Tools is a snapshot.Provider: the operations that are switched on, of the connectors that are. A row that cannot be used is reported and left out.
// It would be wrong to fail here: then one bad row would stop all changes of the policy everywhere.
func (r *Runtime) Tools(ctx context.Context, tx pgx.Tx, log *slog.Logger) ([]*catalog.Tool, error) {
	q := db.New(tx)
	connectors, err := q.Connectors(ctx)
	if err != nil {
		return nil, fmt.Errorf("connectors: %w", err)
	}
	operations, err := q.Operations(ctx)
	if err != nil {
		return nil, fmt.Errorf("operations: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	hosts, compiled := map[uuid.UUID]*host{}, make(map[uuid.UUID]*operation, len(operations))
	for i := range connectors {
		c := &connectors[i]
		s, err := r.settings(ctx, c)
		if err == nil {
			err = s.Check(r.o.Opened)
		}
		var h *host
		if err == nil {
			if h = r.hosts[c.ID]; h == nil || h.print != s.fingerprint() {
				h, err = r.newHost(s)
			}
		}
		if err == nil && s.Auth.Kind == Browser {
			if p, ok := h.signer.(*person); ok {
				p.is(c.SignInEnded)
			}
		}
		if err != nil {
			log.ErrorContext(ctx, "the tools of a connector are missing, because it cannot be used", "connector", c.Slug, "error", err)
			continue
		}
		hosts[c.ID] = h
	}
	var out []*catalog.Tool
	for i := range operations {
		o := &operations[i]
		h := hosts[o.ConnectorID]
		if h == nil {
			continue
		}
		op := Operation{
			ID: o.ID, Slug: o.Slug, Title: o.Title, Description: o.Description, Method: o.Method, Path: o.Path, Input: o.InputSchema, Output: o.OutputSchema,
			Params: o.Params, Keep: o.KeepFields, Mutates: o.Mutates, Destructive: o.Destructive, AuditArgs: o.AuditArgs,
		}
		if o.RemoteName != nil {
			op.Remote = *o.RemoteName
		}
		if (op.Remote != "") != (h.s.Kind == MCP) {
			log.ErrorContext(ctx, "a tool is missing, because its operation is not of the kind of its connector", "connector", h.s.Slug, "operation", o.Slug)
			continue
		}
		print := op.fingerprint()
		ready := r.compiled[o.ID]
		if ready == nil || ready.print != print { // compiling a schema can take milliseconds, and there can be thousands
			if ready, err = op.compile(); err != nil {
				log.ErrorContext(ctx, "a tool is missing, because its operation cannot be used", "connector", h.s.Slug, "operation", o.Slug, "error", err)
				continue
			}
			ready.print = print
		}
		compiled[o.ID] = ready
		out = append(out, h.tool(&op, ready))
	}
	for id, old := range r.hosts {
		if now := hosts[id]; now != old {
			old.client.CloseIdleConnections()
			if now == nil || now.s.Slug != old.s.Slug {
				r.metrics.forget(old.s.Slug)
			}
		}
	}
	for i := range connectors { // after what is gone was forgotten: a new one can have its name
		if c := &connectors[i]; hosts[c.ID] != nil {
			r.metrics.signIn(c.Slug, hosts[c.ID].s.Auth.Kind == Browser, c.SignInOver)
		}
	}
	r.hosts, r.compiled = hosts, compiled
	return out, nil
}

func (o *Operation) fingerprint() [32]byte {
	b, err := jsonv2.Marshal(struct {
		A, B, C, D, E, F string
		G                []string
		H                bool
		I                string
	}{o.Slug, o.Method, o.Path, string(o.Input), string(o.Output), string(o.Params), o.Keep, o.Mutates, o.Remote})
	if err != nil {
		return [32]byte{} // a text that is no UTF-8; PostgreSQL has none
	}
	return sha256.Sum256(b)
}

// binding covers everything that decides which request an approved call sends, to whom and as whom, and what the caller gets to see of the answer. The
// ids are in it because a connector or an operation can be deleted and made again under the same name. Words, times and sizes are not.
func (s *Settings) binding(o *Operation) string {
	b, err := jsonv2.Marshal(struct {
		Connector, Operation, Secret uuid.UUID
		Method, Path, Input, Params  string
		Keep                         []string
		Mutates, Destructive         bool
		BaseURL, CA                  string
		Auth                         Auth
		Networks                     []netip.Prefix
		// Left out for an API, so that what was decided before there were MCP servers still counts.
		Server bool   `json:",omitzero"`
		Remote string `json:",omitzero"`
		// A person can sign in with another account the next time. What was approved counts for one sign-in, and goes on when its tokens are renewed.
		SignIn uuid.UUID `json:",omitzero"`
	}{s.ID, o.ID, s.Secret, o.Method, o.Path, string(o.Input), string(o.Params), o.Keep, o.Mutates, o.Destructive, s.BaseURL, s.CA, s.Auth, s.Networks, s.Kind == MCP, o.Remote, s.SignIn})
	if err != nil {
		return uuid.NewV7().String() // a text that is no UTF-8; PostgreSQL has none. No decision counts for it
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// settings opens the credential.
func (r *Runtime) settings(ctx context.Context, c *db.ConnectorsRow) (*Settings, error) {
	s := &Settings{
		ID: c.ID, Slug: c.Slug, Name: c.Name, Kind: c.Kind, Project: c.ProjectID, BaseURL: c.BaseUrl, Networks: c.AllowNetworks,
		Timeout: time.Duration(c.TimeoutMs) * time.Millisecond, MaxRequest: int(c.MaxRequest), MaxResponse: int(c.MaxResponse),
	}
	if c.CaPem != nil {
		s.CA = *c.CaPem
	}
	if c.SignInID != nil {
		s.SignIn = *c.SignInID
	}
	if err := jsonv2.Unmarshal(c.Auth, &s.Auth); err != nil {
		return nil, errors.New("the way to sign in cannot be read")
	}
	if c.SecretID == nil {
		return s, nil
	}
	s.Secret = *c.SecretID
	b, err := r.o.Box.Open(ctx, SecretLabel(*c.SecretID), c.Sealed)
	if err != nil {
		return nil, fmt.Errorf("the credential does not open: %w", err)
	}
	s.Credential = NewCredential(string(b))
	return s, nil
}

// tool makes the entry of the catalogue.
func (h *host) tool(o *Operation, op *operation) *catalog.Tool {
	request := o.Method + " " + strings.TrimSuffix(h.s.BaseURL, "/") + o.Path
	if o.Remote != "" {
		request = "tools/call " + o.Remote + " at " + h.s.BaseURL
	}
	return &catalog.Tool{
		Name: ToolName(h.s.Slug, o.Slug), Title: cmp.Or(o.Title, strings.ReplaceAll(o.Slug, "_", " ")), Description: o.Description, Family: catalog.API,
		Project: h.s.Project, InputSchema: o.Input, Input: op.input, Scopes: []string{core.ScopeAPICall}, Mutates: o.Mutates, Destructive: o.Destructive,
		Idempotent: !o.Mutates || o.Method == http.MethodPut || o.Method == http.MethodDelete, OpenWorld: true, Audit: catalog.AuditArgs(o.AuditArgs),
		Timeout: h.s.Timeout + margin, Binding: h.s.binding(o), Request: request,
		Run: func(ctx context.Context, call *catalog.Call) (*catalog.Result, error) {
			q, err := h.build(op, call.Args)
			if err != nil {
				return nil, err
			}
			a, err := h.call(ctx, q)
			if err != nil {
				return nil, err
			}
			defer h.release(a)
			return h.result(q, a)
		},
	}
}

// SigningClash names an argument that goes to the header of the credential. The credential would replace it, so the operation could not work.
func (s *Settings) SigningClash(raw []byte) string {
	p, err := params.Parse(raw)
	if err != nil || s.Auth.Kind != Header {
		return ""
	}
	for arg, at := range maps.All(p) {
		if at.In == params.Header && strings.EqualFold(at.Name, s.Auth.Header) {
			return arg
		}
	}
	return ""
}
