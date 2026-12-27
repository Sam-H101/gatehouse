package connectors

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/connectors/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/connector"
	"example.com/gatehouse/internal/tools/connector/params"
)

// mostAtOnce is how many operations one change is about.
const mostAtOnce = 200

var noOperation = core.Missing("operation")

// Operations lists the operations of a connector by slug. Somebody who may only use the tools gets those that they can use.
func (s *Service) Operations(ctx context.Context, p *core.Principal, slug string, l admin.Listing) (admin.Page[admin.Operation], error) {
	page := admin.Page[admin.Operation]{Items: []admin.Operation{}}
	v, err := s.find(ctx, p, slug)
	if err != nil {
		return page, err
	}
	search, limit, err := listing(l)
	if err != nil {
		return page, err
	}
	if l.After != "" && !operationSlug.MatchString(l.After) {
		return page, badPlace
	}
	rows, err := s.q.Operations(ctx, db.OperationsParams{
		ConnectorID: v.ID, Search: search, After: l.After, Restricted: !v.whole, Only: v.only, MaxRows: int32(limit + 1), //nolint:gosec // G115: listing has bounded it
	})
	if err != nil {
		return page, fmt.Errorf("read operations: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		page.Next = rows[limit-1].Slug
	}
	for i := range rows {
		page.Items = append(page.Items, operation(v, &rows[i]))
	}
	return page, nil
}

// Operation returns one operation.
func (s *Service) Operation(ctx context.Context, p *core.Principal, slug, name string) (*admin.Operation, error) {
	v, err := s.find(ctx, p, slug)
	if err != nil {
		return nil, err
	}
	if !v.whole && !slices.Contains(v.only, name) {
		return nil, noOperation
	}
	r, err := s.one(ctx, s.q, v.ID, name)
	if err != nil {
		return nil, err
	}
	o := operation(v, r)
	return &o, nil
}

func (s *Service) one(ctx context.Context, q *db.Queries, id uuid.UUID, name string) (*db.OperationsRow, error) {
	if !operationSlug.MatchString(name) {
		return nil, noOperation
	}
	rows, err := q.Operations(ctx, db.OperationsParams{ConnectorID: id, One: name, MaxRows: 1})
	if err != nil {
		return nil, fmt.Errorf("read an operation: %w", err)
	}
	if len(rows) == 0 {
		return nil, noOperation
	}
	return &rows[0], nil
}

func operation(v *view, r *db.OperationsRow) admin.Operation {
	o := admin.Operation{
		ID: r.ID, Slug: r.Slug, Tool: connector.ToolName(v.Slug, r.Slug), Title: r.Title, Description: r.Description, Input: r.InputSchema,
		Output: r.OutputSchema, KeepFields: r.KeepFields, Mutates: r.Mutates, Destructive: r.Destructive, AuditArgs: r.AuditArgs, On: r.Enabled,
		Imported: r.Imported, UpdatedAt: r.UpdatedAt, Revision: int(r.Revision),
	}
	if v.whole {
		o.Method, o.Path, o.Remote, o.Params, o.UpdatedBy = r.Method, r.Path, value(r.RemoteName), r.Params, ref(r.UpdatedBy, r.UpdatedByName)
		o.EffectClaimed = value(r.ImportedEffect)
	}
	return o
}

// aboutOperation is what the audit log keeps of an operation. Schemas stand there as hashes, which tell whether one was exchanged.
type aboutOperation struct {
	Slug        string   `json:"slug,omitempty"`
	Title       string   `json:"title,omitempty"`
	Description string   `json:"description,omitempty"`
	Method      string   `json:"method,omitempty"`
	Path        string   `json:"path,omitempty"`
	Remote      string   `json:"remote_name,omitempty"`
	Forms       string   `json:"forms_sha256,omitempty"` // of both schemas and the places
	KeepFields  []string `json:"keep_fields,omitempty"`
	Mutates     bool     `json:"mutates"`
	Destructive bool     `json:"destructive"`
	AuditArgs   string   `json:"audit_args,omitempty"`
}

// describeOperation takes besides the edit what no edit says: what an MCP server calls the tool.
func describeOperation(e *admin.OperationEdit, remote string) aboutOperation {
	h := sha256.New()
	for _, b := range []json.RawMessage{e.Input, e.Output, e.Params} {
		h.Write(fmt.Appendf(nil, "%d ", len(b)))
		h.Write(b)
	}
	return aboutOperation{
		Slug: e.Slug, Title: e.Title, Description: e.Description, Method: e.Method, Path: e.Path, Remote: remote, Forms: hex.EncodeToString(h.Sum(nil)),
		KeepFields: e.KeepFields, Mutates: e.Mutates, Destructive: e.Destructive, AuditArgs: e.AuditArgs,
	}
}

// tidyOperation brings an edit into the form in which it is stored.
func tidyOperation(e *admin.OperationEdit) (err error) {
	if !operationSlug.MatchString(e.Slug) {
		return invalid("slug", "has small letters, digits and _ only, begins with a letter and has at most 35 characters, because it is part of the name of the tool")
	}
	if e.Title, err = line("title", e.Title, false); err != nil {
		return err
	}
	if e.Description, err = lines("description", e.Description); err != nil {
		return err
	}
	if e.Description == "" {
		return invalid("description", "is missing: a model reads it to decide when it uses the tool")
	}
	e.Method, e.Path = strings.ToUpper(strings.TrimSpace(e.Method)), strings.TrimSpace(e.Path)
	if e.AuditArgs = cmp.Or(e.AuditArgs, "redacted"); !slices.Contains([]string{"none", "hash", "redacted", "full"}, e.AuditArgs) {
		return invalid("audit_args", "has to be none, hash, redacted or full")
	}
	e.Mutates = e.Mutates || e.Destructive
	if len(e.Output) == 0 || string(e.Output) == "null" {
		e.Output = nil
	}
	keep := make([]string, 0, len(e.KeepFields))
	for _, k := range e.KeepFields {
		if k = strings.TrimSpace(k); k != "" && !slices.Contains(keep, k) {
			keep = append(keep, k)
		}
	}
	e.KeepFields = keep
	return nil
}

// check asks the runtime whether it could call the operation, with the way in which the connector signs in. remote is empty for an operation of an HTTP API.
func check(e *admin.OperationEdit, remote string, auth *admin.ConnectorAuth) error {
	o := connector.Operation{
		Slug: e.Slug, Title: e.Title, Description: e.Description, Method: e.Method, Path: e.Path, Remote: remote, Input: e.Input, Output: e.Output, Params: e.Params,
		Keep: e.KeepFields, Mutates: e.Mutates, Destructive: e.Destructive, AuditArgs: e.AuditArgs,
	}
	if err := o.Check(); err != nil {
		return err
	}
	return clash(e.Params, auth)
}

func clash(places json.RawMessage, auth *admin.ConnectorAuth) error {
	s := connector.Settings{Auth: connector.Auth{Kind: string(auth.Kind), Header: auth.Header}}
	if arg := s.SigningClash(places); arg != "" {
		return invalid("params", "the argument %s goes into the header %s, in which Gatehouse signs in", arg, auth.Header)
	}
	return nil
}

func authOf(r *db.ConnectorsRow) (*admin.ConnectorAuth, error) {
	e, err := editOf(r)
	if err != nil {
		return nil, err
	}
	return &e.Auth, nil
}

// CreateOperation adds an operation that somebody wrote by hand. It is off.
func (s *Service) CreateOperation(ctx context.Context, p *core.Principal, slug string, e admin.OperationEdit) (*admin.Operation, error) {
	w := what{event: admin.EventOperationCreate}
	r, _, err := s.aim(ctx, p, slug, w) // before we say what is wrong with the rest
	if err != nil {
		return nil, err
	}
	if r.Kind == string(admin.ConnectorMCP) {
		return nil, core.Errorf(core.Conflict, "this connector leads to an MCP server, which says itself what tools it has; read its tools and choose from them")
	}
	if err := tidyOperation(&e); err != nil {
		return nil, err
	}
	w.detail = describeOperation(&e, "")
	var made admin.Operation
	err = s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		auth, err := authOf(now)
		if err != nil {
			return nil, err
		}
		if err := check(&e, "", auth); err != nil {
			return nil, err
		}
		if now.Operations+now.Drafts >= mostOperations {
			return nil, core.Errorf(core.Conflict, "this connector has %d operations, and more are not possible; delete some or make another connector", mostOperations)
		}
		if err := q.InsertOperation(ctx, db.InsertOperationParams{
			ID: uuid.NewV7(), ConnectorID: now.ID, Slug: e.Slug, Title: e.Title, Description: e.Description, Method: e.Method, Path: e.Path, InputSchema: e.Input,
			OutputSchema: e.Output, Params: e.Params, KeepFields: e.KeepFields, Mutates: e.Mutates, Destructive: e.Destructive, AuditArgs: e.AuditArgs, UpdatedBy: person(p),
		}); err != nil {
			return nil, storing(err)
		}
		made, err = s.after(ctx, q, now, e.Slug)
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	return &made, nil
}

func storing(err error) error {
	if taken(err) {
		return &core.Error{Kind: core.Conflict, Field: "slug", Message: "this connector has an operation with this short name already", Cause: err}
	}
	return fmt.Errorf("store an operation: %w", err)
}

// after reads an operation for somebody who has just changed it.
func (s *Service) after(ctx context.Context, q *db.Queries, r *db.ConnectorsRow, slug string) (admin.Operation, error) {
	o, err := s.one(ctx, q, r.ID, slug)
	if err != nil {
		return admin.Operation{}, err
	}
	return operation(&view{ConnectorsRow: r, whole: true}, o), nil
}

// UpdateOperation replaces what people decide about an operation, and for one that was written by hand all of it.
func (s *Service) UpdateOperation(ctx context.Context, p *core.Principal, slug, name string, e admin.OperationEdit) (*admin.Operation, error) {
	w := what{event: admin.EventOperationUpdate, detail: map[string]string{"slug": short(name, 50)}}
	r, _, err := s.aim(ctx, p, slug, w)
	if err != nil {
		return nil, err
	}
	old, err := s.one(ctx, s.q, r.ID, name)
	if err != nil {
		return nil, err
	}
	if e.Slug == "" {
		e.Slug = old.Slug
	}
	if err := tidyOperation(&e); err != nil {
		return nil, err
	}
	remote := value(old.RemoteName)
	if old.Imported {
		places := old.Params
		if remote == "" { // otherwise no argument has a place
			if places, err = withSlashes(old.Params, e.Params); err != nil {
				return nil, err
			}
		}
		e.Method, e.Path, e.Input, e.Output, e.Params = old.Method, old.Path, old.InputSchema, old.OutputSchema, places
	}
	w.detail = struct {
		Operation string         `json:"operation"`
		To        aboutOperation `json:"to"`
	}{old.Slug, describeOperation(&e, remote)}
	var after admin.Operation
	err = s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		was, err := s.one(ctx, q, now.ID, name)
		if err != nil {
			return nil, err
		}
		if int(was.Revision) != e.Revision || was.Revision != old.Revision || was.ID != old.ID {
			return nil, stale
		}
		if was.Enabled && e.Slug != was.Slug {
			return nil, &core.Error{Kind: core.Conflict, Field: "slug", Message: "switch the operation off before it gets another short name: apps and roles know the tool by it"}
		}
		auth, err := authOf(now)
		if err != nil {
			return nil, err
		}
		if err := check(&e, remote, auth); err != nil {
			return nil, err
		}
		if err := q.UpdateOperation(ctx, db.UpdateOperationParams{
			ID: was.ID, Slug: e.Slug, Title: e.Title, Description: e.Description, Method: e.Method, Path: e.Path, InputSchema: e.Input, OutputSchema: e.Output,
			Params: e.Params, KeepFields: e.KeepFields, Mutates: e.Mutates, Destructive: e.Destructive, AuditArgs: e.AuditArgs, UpdatedBy: person(p),
		}); err != nil {
			return nil, storing(err)
		}
		if after, err = s.after(ctx, q, now, e.Slug); err != nil {
			return nil, err
		}
		return map[string]any{"was": describeOperation(editOfOperation(was), remote)}, nil
	})
	if err != nil {
		return nil, err
	}
	return &after, nil
}

func editOfOperation(r *db.OperationsRow) *admin.OperationEdit {
	return &admin.OperationEdit{
		Slug: r.Slug, Title: r.Title, Description: r.Description, Method: r.Method, Path: r.Path, Input: r.InputSchema, Output: r.OutputSchema, Params: r.Params,
		KeepFields: r.KeepFields, Mutates: r.Mutates, Destructive: r.Destructive, AuditArgs: r.AuditArgs,
	}
}

// withSlashes takes over from an edit which arguments in the path can have slashes, and nothing else.
func withSlashes(stored, edit json.RawMessage) (json.RawMessage, error) {
	if len(edit) == 0 || string(edit) == "null" {
		return stored, nil
	}
	to, err := params.Parse(edit)
	if err != nil {
		return nil, err
	}
	out, err := params.Parse(stored)
	if err != nil {
		return nil, err
	}
	for arg, at := range out {
		if wish, ok := to[arg]; ok && at.In == params.Path {
			at.Slashes = wish.Slashes
			out[arg] = at
		}
	}
	return inJSON(out)
}

func inJSON(v any) (json.RawMessage, error) {
	b, err := jsonv2.Marshal(v, jsonv2.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("write as JSON: %w", err)
	}
	return b, nil
}

// SwitchOperations makes tools of operations, or takes the tools away. What is switched already stays as it is.
func (s *Service) SwitchOperations(ctx context.Context, p *core.Principal, slug string, operations []string, on bool) error {
	names := slices.Compact(slices.Sorted(slices.Values(operations)))
	if len(names) == 0 || len(names) > mostAtOnce {
		return invalid("operations", "choose 1 to %d operations", mostAtOnce)
	}
	for _, name := range names {
		if !operationSlug.MatchString(name) {
			return noOperation
		}
	}
	w := what{event: admin.EventOperationDisable, detail: map[string]any{"operations": names}, routine: true}
	if on {
		w.event, w.routine = admin.EventOperationEnable, false
	}
	return s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		rows, err := q.Operations(ctx, db.OperationsParams{ConnectorID: now.ID, MaxRows: mostOperations})
		if err != nil {
			return nil, fmt.Errorf("read operations: %w", err)
		}
		auth, err := authOf(now)
		if err != nil {
			return nil, err
		}
		have := make(map[string]*db.OperationsRow, len(rows))
		for i := range rows {
			have[rows[i].Slug] = &rows[i]
		}
		for _, name := range names {
			o := have[name]
			if o == nil {
				return nil, noOperation
			}
			if !on || o.Enabled {
				continue
			}
			if o.Description == "" {
				return nil, invalid("operations", "the operation %s has no description: a model reads it to decide when it uses the tool", name)
			}
			// It was checked when it was stored, perhaps by an earlier version and with another way to sign in.
			if err := check(editOfOperation(o), value(o.RemoteName), auth); err != nil {
				return nil, invalid("operations", "the operation %s cannot be a tool: %s %s", name, core.Public(err).Field, core.Public(err).Message)
			}
		}
		changed, err := q.SwitchOperations(ctx, db.SwitchOperationsParams{ConnectorID: now.ID, Slugs: names, Enabled: on, UpdatedBy: person(p)})
		if err != nil {
			return nil, fmt.Errorf("switch operations: %w", err)
		}
		slices.Sort(changed)
		return map[string]any{"changed": changed}, nil
	})
}

// DeleteOperation removes an operation and its tool.
func (s *Service) DeleteOperation(ctx context.Context, p *core.Principal, slug, name string) error {
	if !operationSlug.MatchString(name) {
		name = "-" // the log need not have what somebody made up
	}
	w := what{event: admin.EventOperationDelete, detail: map[string]string{"slug": name}}
	return s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		was, err := s.one(ctx, q, now.ID, name)
		if err != nil {
			return nil, err
		}
		if _, err := q.DeleteOperation(ctx, db.DeleteOperationParams{ConnectorID: now.ID, Slug: name}); err != nil {
			return nil, fmt.Errorf("delete an operation: %w", err)
		}
		return map[string]any{"was": describeOperation(editOfOperation(was), value(was.RemoteName)), "on": was.Enabled}, nil
	})
}
