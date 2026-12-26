package connectors

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/connectors/db"
	"example.com/gatehouse/internal/core"
	executorv1 "example.com/gatehouse/internal/rpc/gatehouse/executor/v1"

	"example.com/gatehouse/internal/tools/connector/params"
)

const (
	// mostOperations is how many a connector has, and how many are taken from one document.
	mostOperations = 2000

	keptImports = 10
	importLives = 24 * time.Hour
	readingTime = time.Minute // of a document
	maxForms    = 12 << 20    // bytes of all operations of an import; the executor stops earlier
)

// Importer reads OpenAPI documents. *executor.Client fits.
type Importer interface {
	ReadOpenAPI(ctx context.Context, document []byte) (*executorv1.ImportOpenAPIResponse, error)
}

// found is an operation of a document, in the form of tools.imports.operations.
type found struct {
	Slug        string          `json:"slug"`
	Title       string          `json:"title,omitzero"`
	Description string          `json:"description"`
	Method      string          `json:"method"`
	Path        string          `json:"path"`
	Input       json.RawMessage `json:"input_schema"`
	Output      json.RawMessage `json:"output_schema,omitzero"`
	Params      json.RawMessage `json:"params"`
	Mutates     bool            `json:"mutates"`
	Destructive bool            `json:"destructive"`
}

func (f *found) key() string { return f.Method + " " + f.Path }

// ImportDocument reads a document and keeps what can be chosen. The document itself is not kept.
func (s *Service) ImportDocument(ctx context.Context, p *core.Principal, slug string, document io.Reader) (*admin.Import, error) {
	w := what{event: admin.EventImportCreate}
	r, _, err := s.aim(ctx, p, slug, w) // before anybody works for the caller
	if err != nil {
		return nil, err
	}
	if s.o.Importer == nil {
		return nil, core.Errorf(core.Unavailable, "this installation runs no executor, which reads documents (internal.executor_addr is not set). Operations can be written by hand")
	}
	text, err := io.ReadAll(io.LimitReader(document, admin.MaxDocument+1))
	switch {
	case err != nil:
		if e, ok := errors.AsType[*core.Error](err); ok {
			return nil, e
		}
		return nil, core.Errorf(core.Invalid, "the document did not arrive completely; send it again").Because(err)
	case len(text) == 0:
		return nil, core.Errorf(core.Invalid, "the document is empty")
	case len(text) > admin.MaxDocument:
		return nil, core.Errorf(core.TooLarge, "the document is larger than %d MiB; take out the parts that are not needed", admin.MaxDocument>>20)
	}
	auth, err := authOf(r)
	if err != nil {
		return nil, err
	}
	reading, cancel := context.WithTimeout(ctx, readingTime)
	defer cancel()
	answer, err := s.o.Importer.ReadOpenAPI(reading, text)
	if err != nil {
		if reading.Err() != nil && ctx.Err() == nil {
			return nil, core.Errorf(core.Timeout, "the document was not read within %v; take out the parts that are not needed", readingTime).Because(err)
		}
		return nil, err
	}
	all, skipped := take(answer, auth)
	operations, err := inJSON(all)
	if err != nil {
		return nil, err
	}
	left, err := inJSON(skipped)
	if err != nil {
		return nil, err
	}
	if len(operations)+len(left) > maxForms {
		return nil, core.Errorf(core.TooLarge, "the operations of this document are too large together; take out the parts that are not needed")
	}
	id, sum, now := uuid.NewV7(), sha256.Sum256(text), s.now()
	servers := make([]string, 0, len(answer.GetServers()))
	for _, a := range answer.GetServers()[:min(len(answer.GetServers()), 20)] {
		servers = append(servers, clean(a, 500, false))
	}
	w.detail = map[string]any{"id": id, "bytes": len(text), "sha256": hex.EncodeToString(sum[:]), "title": clean(answer.GetTitle(), maxName, false), "operations": len(all), "skipped": len(skipped)}

	var out *admin.Import
	err = s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, row *db.ConnectorsRow) (any, error) {
		if err := q.InsertImport(ctx, db.InsertImportParams{
			ID: id, ConnectorID: row.ID, Title: clean(answer.GetTitle(), maxName, false), Servers: servers, Sha256: sum[:], Operations: operations, Skipped: left,
			CreatedAt: now, CreatedBy: person(p), ExpiresAt: now.Add(importLives),
		}); err != nil {
			return nil, fmt.Errorf("store an import: %w", err)
		}
		if err := q.TrimImports(ctx, db.TrimImportsParams{ConnectorID: row.ID, Keep: keptImports}); err != nil {
			return nil, fmt.Errorf("remove old imports: %w", err)
		}
		out, err = s.read1(ctx, q, row, id)
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// take keeps the operations that can be tools. The executor has made them from text of somebody else, so nothing is believed that can be checked.
func take(answer *executorv1.ImportOpenAPIResponse, auth *admin.ConnectorAuth) (all []found, skipped []admin.SkippedOperation) {
	all, skipped = []found{}, []admin.SkippedOperation{}
	skip := func(method, path, reason string) {
		if len(skipped) < mostOperations {
			skipped = append(skipped, admin.SkippedOperation{Method: clean(method, 20, false), Path: clean(path, 500, false), Reason: clean(reason, 500, false)})
		}
	}
	keys, slugs := map[string]bool{}, map[string]bool{}
	for _, o := range answer.GetOperations() {
		f := found{
			Slug: o.GetId(), Title: clean(o.GetSummary(), maxName, false), Description: clean(o.GetDescription(), maxDescription, true), Method: o.GetMethod(),
			Path: o.GetPath(), Input: o.GetInputSchema(), Output: o.GetOutputSchema(), Params: o.GetParams(), Mutates: o.GetMutates() || o.GetDestructive(), Destructive: o.GetDestructive(),
		}
		if len(f.Output) == 0 {
			f.Output = nil
		}
		f.Description = cmp.Or(f.Description, f.Title, f.key()+".")
		if len(all) == mostOperations {
			skip(f.Method, f.Path, fmt.Sprintf("a connector has at most %d operations", mostOperations))
			continue
		}
		if keys[f.key()] {
			skip(f.Method, f.Path, "the document has it twice")
			continue
		}
		var err error
		if f.Input, f.Params, err = withoutForbidden(f.Input, f.Params, auth); err == nil {
			e := admin.OperationEdit{Slug: f.Slug, Title: f.Title, Description: f.Description, Method: f.Method, Path: f.Path, Input: f.Input, Output: f.Output, Params: f.Params}
			if err = check(&e, auth); err != nil && len(f.Output) > 0 { // a tool can do without
				e.Output = nil
				if check(&e, auth) == nil {
					f.Output, err = nil, nil
				}
			}
		}
		if err != nil {
			reason := core.Public(err)
			skip(f.Method, f.Path, strings.TrimSpace(strings.ReplaceAll(reason.Field, "_", " ")+" "+reason.Message))
			continue
		}
		if !operationSlug.MatchString(f.Slug) {
			f.Slug = "operation"
		}
		f.Slug = unique(slugs, f.Slug)
		keys[f.key()] = true
		all = append(all, f)
	}
	for _, o := range answer.GetSkipped() {
		skip(o.GetMethod(), o.GetPath(), o.GetReason())
	}
	return all, skipped
}

// unique adds a number to a slug that is taken.
func unique(taken map[string]bool, slug string) string {
	out := slug
	for i := 2; taken[out]; i++ {
		end := "_" + strconv.Itoa(i)
		out = strings.TrimRight(slug[:min(len(slug), 35-len(end))], "_") + end
	}
	taken[out] = true
	return out
}

// withoutForbidden leaves out arguments that go into headers which a caller must not set. The header of the credential is one of them: documents often
// list it, and Gatehouse fills it. If the API needs one of the others, it says so when it is called.
func withoutForbidden(input, places json.RawMessage, auth *admin.ConnectorAuth) (json.RawMessage, json.RawMessage, error) {
	p, err := params.Parse(places)
	if err != nil {
		return nil, nil, err
	}
	var gone []string
	for arg, at := range p {
		if at.In == params.Header && (!params.ValidHeader(at.Name) || auth.Kind == admin.ConnectorHeader && strings.EqualFold(at.Name, auth.Header)) {
			gone = append(gone, arg)
			delete(p, arg)
		}
	}
	if len(gone) == 0 {
		return input, places, nil
	}
	top, err := members(input)
	if err != nil {
		return nil, nil, err
	}
	for i := range top {
		switch top[i].name {
		case "properties":
			props, err := members(json.RawMessage(top[i].value))
			if err != nil {
				return nil, nil, err
			}
			top[i].value = object(slices.DeleteFunc(props, func(m member) bool { return slices.Contains(gone, m.name) }))
		case "required":
			var names []string
			if err := jsonv2.Unmarshal(top[i].value, &names); err != nil {
				return nil, nil, invalid("input_schema", "has a list of required arguments that cannot be read")
			}
			b, err := inJSON(slices.DeleteFunc(names, func(n string) bool { return slices.Contains(gone, n) }))
			if err != nil {
				return nil, nil, err
			}
			top[i].value = jsontext.Value(b)
		}
	}
	places, err = inJSON(p)
	return json.RawMessage(object(top)), places, err
}

// member is one of an object, in the order of the text: models read arguments in this order.
type member struct {
	name  string
	value jsontext.Value
}

func members(raw json.RawMessage) ([]member, error) {
	bad := invalid("input_schema", "has to be a JSON Schema of an object")
	d := jsontext.NewDecoder(strings.NewReader(string(raw)))
	if t, err := d.ReadToken(); err != nil || t.Kind() != '{' {
		return nil, bad
	}
	var out []member
	for d.PeekKind() == '"' {
		t, err := d.ReadToken()
		if err != nil {
			return nil, bad
		}
		name := t.String()
		v, err := d.ReadValue()
		if err != nil {
			return nil, bad
		}
		out = append(out, member{name, v.Clone()})
	}
	if t, err := d.ReadToken(); err != nil || t.Kind() != '}' {
		return nil, bad
	}
	return out, nil
}

func object(ms []member) jsontext.Value {
	b := []byte{'{'}
	for i, m := range ms {
		if i > 0 {
			b = append(b, ',')
		}
		b, _ = jsontext.AppendQuote(b, m.name) // it came from a decoder, so it is valid
		b = append(append(b, ':'), m.value...)
	}
	return append(b, '}')
}

// ---- What a document would change ----

// arguments writes each argument of an operation as people read it: whether it is needed, where it goes, and its schema.
func arguments(input, places json.RawMessage) (names []string, texts map[string]string, err error) {
	p, err := params.Parse(places)
	if err != nil {
		return nil, nil, err
	}
	top, err := members(input)
	if err != nil {
		return nil, nil, err
	}
	var needed []string
	texts = map[string]string{}
	for _, m := range top {
		switch m.name {
		case "required":
			if err := jsonv2.Unmarshal(m.value, &needed); err != nil {
				return nil, nil, invalid("input_schema", "has a list of required arguments that cannot be read")
			}
		case "properties":
			props, err := members(json.RawMessage(m.value))
			if err != nil {
				return nil, nil, err
			}
			for _, prop := range props {
				names = append(names, prop.name)
				texts[prop.name] = canonical(json.RawMessage(prop.value))
			}
		}
	}
	for _, name := range names {
		at := p[name]
		at.Slashes = false // a person decided about it, and no document
		place := string(at.In)
		if at.Name != "" && at.Name != name {
			place += " " + strconv.Quote(at.Name)
		}
		for _, more := range []string{at.Style, at.Media} {
			if more != "" {
				place += ", " + more
			}
		}
		word := "optional"
		if slices.Contains(needed, name) {
			word = "required"
		}
		texts[name] = word + ", in " + place + ": " + texts[name]
	}
	return names, texts, nil
}

// canonical has the same text for the same JSON, whatever the order of its members.
func canonical(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	v := jsontext.Value(raw).Clone()
	if err := v.Canonicalize(); err != nil {
		return string(raw)
	}
	return string(v)
}

const maxDifference = 1000 // characters of one side of a change

// differences compares an operation with a new document. forms says whether the schemas or the places changed, and not only the description.
func differences(old *db.FormsRow, f *found) (out []admin.OperationChange, forms bool) {
	add := func(what, name, before, after string) {
		if before != after {
			out = append(out, admin.OperationChange{What: what, Name: name, Before: short(before, maxDifference), After: short(after, maxDifference)})
			forms = forms || what != admin.ChangedDescription
		}
	}
	if old.ImportedText != nil {
		add(admin.ChangedDescription, "", *old.ImportedText, f.Description)
	}
	was, before, err1 := arguments(old.InputSchema, old.Params)
	is, after, err2 := arguments(f.Input, f.Params)
	if err1 != nil || err2 != nil { // it has to be compared as a whole
		add(admin.ChangedArgument, "", canonical(old.InputSchema), canonical(f.Input))
	}
	for _, name := range is {
		add(admin.ChangedArgument, name, before[name], after[name])
	}
	for _, name := range was {
		if _, still := after[name]; !still {
			add(admin.ChangedArgument, name, before[name], "")
		}
	}
	add(admin.ChangedAnswer, "", canonical(old.OutputSchema), canonical(f.Output))
	return out, forms
}

// proposal is what choosing an operation of a document would do now.
type proposal struct {
	*found
	old     *db.FormsRow // nil: it would be new
	changes []admin.OperationChange
	forms   bool
}

// propose compares a document with the operations of the connector. An operation that was written by hand counts only for the names that are taken.
func propose(all []found, forms []db.FormsRow) (out []proposal, gone []string) {
	taken, have := map[string]bool{}, map[string]*db.FormsRow{}
	for i := range forms {
		taken[forms[i].Slug] = true
		if forms[i].Imported {
			have[forms[i].Method+" "+forms[i].Path] = &forms[i]
		}
	}
	for i := range all {
		p := proposal{found: &all[i], old: have[all[i].key()]}
		if p.old != nil {
			p.changes, p.forms = differences(p.old, p.found)
			delete(have, all[i].key())
		} else {
			p.Slug = unique(taken, p.Slug)
		}
		out = append(out, p)
	}
	gone = []string{}
	for _, f := range have {
		gone = append(gone, f.Slug)
	}
	slices.Sort(gone)
	return out, gone
}

func (s *Service) stored(ctx context.Context, q *db.Queries, connectorID, id uuid.UUID) (*db.ImportRow, []found, error) {
	r, err := q.Import(ctx, db.ImportParams{ConnectorID: connectorID, ID: id, Now: s.now()})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, noImport
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read an import: %w", err)
	}
	var all []found
	if err := jsonv2.Unmarshal(r.Operations, &all); err != nil {
		return nil, nil, fmt.Errorf("the operations of an import: %w", err)
	}
	return &r, all, nil
}

var noImport = core.Missing("import")

// read1 returns an import, compared with the operations of now.
func (s *Service) read1(ctx context.Context, q *db.Queries, row *db.ConnectorsRow, id uuid.UUID) (*admin.Import, error) {
	r, all, err := s.stored(ctx, q, row.ID, id)
	if err != nil {
		return nil, err
	}
	forms, err := q.Forms(ctx, row.ID)
	if err != nil {
		return nil, fmt.Errorf("read the operations of a connector: %w", err)
	}
	out := &admin.Import{
		ID: r.ID, Connector: row.Slug, Title: r.Title, Servers: r.Servers, SHA256: hex.EncodeToString(r.Sha256), CreatedAt: r.CreatedAt, CreatedBy: ref(r.CreatedBy, r.CreatedByName),
		ExpiresAt: r.ExpiresAt, Operations: make([]admin.ImportOperation, 0, len(all)),
	}
	if err := jsonv2.Unmarshal(r.Skipped, &out.Skipped); err != nil {
		return nil, fmt.Errorf("what an import left out: %w", err)
	}
	proposals, gone := propose(all, forms)
	out.Gone = gone
	for _, p := range proposals {
		o := admin.ImportOperation{
			Key: p.key(), Slug: p.Slug, Title: p.Title, Description: p.Description, Method: p.Method, Path: p.Path, Mutates: p.Mutates, Destructive: p.Destructive,
			Changes: p.changes,
		}
		if p.old != nil {
			o.Exists, o.Slug, o.Title = true, p.old.Slug, p.old.Title
		}
		out.Operations = append(out.Operations, o)
	}
	return out, nil
}

// manages lets somebody read what only those need who change the connector.
func (s *Service) manages(ctx context.Context, p *core.Principal, slug string) (*db.ConnectorsRow, error) {
	v, err := s.find(ctx, p, slug)
	if err != nil {
		return nil, err
	}
	if !v.whole {
		return nil, core.Errorf(core.Forbidden, "you do not have the right to do this")
	}
	return v.ConnectorsRow, nil
}

// Imports lists the documents from which something can still be chosen, the newest first.
func (s *Service) Imports(ctx context.Context, p *core.Principal, slug string) ([]admin.Import, error) {
	r, err := s.manages(ctx, p, slug)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.Imports(ctx, db.ImportsParams{ConnectorID: r.ID, Now: s.now()})
	if err != nil {
		return nil, fmt.Errorf("read imports: %w", err)
	}
	out := make([]admin.Import, len(rows))
	for i, m := range rows {
		out[i] = admin.Import{
			ID: m.ID, Connector: r.Slug, Title: m.Title, Servers: m.Servers, SHA256: hex.EncodeToString(m.Sha256), CreatedAt: m.CreatedAt, CreatedBy: ref(m.CreatedBy, m.CreatedByName),
			ExpiresAt: m.ExpiresAt, Operations: []admin.ImportOperation{}, Skipped: []admin.SkippedOperation{}, Gone: []string{},
		}
	}
	return out, nil
}

// Import returns a document with everything that can be chosen, and what that would change.
func (s *Service) Import(ctx context.Context, p *core.Principal, slug string, id uuid.UUID) (*admin.Import, error) {
	r, err := s.manages(ctx, p, slug)
	if err != nil {
		return nil, err
	}
	return s.read1(ctx, s.q, r, id)
}

// ChooseOperations makes operations of what a person has chosen. The import stays, so that more can be chosen from it.
func (s *Service) ChooseOperations(ctx context.Context, p *core.Principal, slug string, id uuid.UUID, keys []string) ([]admin.Operation, error) {
	chosen := slices.Compact(slices.Sorted(slices.Values(keys)))
	w := what{event: admin.EventImportChoose, detail: map[string]any{"import": id, "operations": len(chosen)}}
	if _, _, err := s.aim(ctx, p, slug, w); err != nil {
		return nil, err
	}
	if len(chosen) == 0 || len(chosen) > mostAtOnce {
		return nil, invalid("keys", "choose 1 to %d operations at once", mostAtOnce)
	}
	var out []admin.Operation
	err := s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		_, all, err := s.stored(ctx, q, now.ID, id)
		if err != nil {
			return nil, err
		}
		forms, err := q.Forms(ctx, now.ID)
		if err != nil {
			return nil, fmt.Errorf("read the operations of a connector: %w", err)
		}
		auth, err := authOf(now)
		if err != nil {
			return nil, err
		}
		proposals, _ := propose(all, forms)
		var made, renewed, off, slugs []string
		of := make(map[string]proposal, len(proposals))
		for _, p := range proposals {
			of[p.key()] = p
		}
		for _, key := range chosen {
			f, ok := of[key]
			if !ok {
				return nil, invalid("keys", "the document has no operation %s that can be chosen", strconv.Quote(short(clean(key, 200, false), 200)))
			}
			if err := clash(f.Params, auth); err != nil { // the connector signs in differently since the import
				return nil, core.Errorf(core.Conflict, "the operation %s does not fit the way in which the connector signs in now; import the document again", f.key()).Because(err)
			}
			if f.old == nil {
				made = append(made, f.Slug)
				err = q.InsertOperation(ctx, db.InsertOperationParams{
					ID: uuid.NewV7(), ConnectorID: now.ID, Slug: f.Slug, Title: f.Title, Description: f.Description, Method: f.Method, Path: f.Path, InputSchema: f.Input,
					OutputSchema: f.Output, Params: f.Params, KeepFields: []string{}, Mutates: f.Mutates, Destructive: f.Destructive, AuditArgs: "redacted", Imported: true,
					ImportedText: &f.Description, UpdatedBy: person(p),
				})
				slugs = append(slugs, f.Slug)
			} else {
				renewed = append(renewed, f.old.Slug)
				if f.forms && f.old.Enabled {
					off = append(off, f.old.Slug)
				}
				places, bad := withSlashes(f.Params, f.old.Params)
				if bad != nil {
					return nil, bad
				}
				err = q.RenewOperation(ctx, db.RenewOperationParams{
					ID: f.old.ID, InputSchema: f.Input, OutputSchema: f.Output, Params: places, ImportedText: &f.Description, Changed: f.forms, UpdatedBy: person(p),
				})
				slugs = append(slugs, f.old.Slug)
			}
			if err != nil {
				return nil, fmt.Errorf("store an operation: %w", err)
			}
		}
		if len(forms)+len(made) > mostOperations {
			return nil, core.Errorf(core.Conflict, "this connector would have more than %d operations; delete some or make another connector", mostOperations)
		}
		slices.Sort(slugs)
		rows, err := q.Operations(ctx, db.OperationsParams{ConnectorID: now.ID, Restricted: false, MaxRows: mostOperations})
		if err != nil {
			return nil, fmt.Errorf("read operations: %w", err)
		}
		for i := range rows {
			if _, ok := slices.BinarySearch(slugs, rows[i].Slug); ok {
				out = append(out, operation(&view{ConnectorsRow: now, whole: true}, &rows[i]))
			}
		}
		return map[string]any{"made": made, "renewed": renewed, "switched_off": off}, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DropImport forgets a document. The operations that were chosen from it stay.
func (s *Service) DropImport(ctx context.Context, p *core.Principal, slug string, id uuid.UUID) error {
	w := what{event: admin.EventImportDelete, detail: map[string]any{"id": id}, routine: true}
	return s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		n, err := q.DeleteImport(ctx, db.DeleteImportParams{ConnectorID: now.ID, ID: id})
		if err != nil {
			return nil, fmt.Errorf("delete an import: %w", err)
		}
		if n == 0 {
			return nil, noImport
		}
		return nil, nil
	})
}

// Clean removes imports whose day is over, a part at a time, and returns how many. It is a job, not a part of the Service: nobody asked for it, so
// it has no rights to check and nothing to write into the audit log.
func Clean(ctx context.Context, pool *pgxpool.Pool, now time.Time) (removed int64, err error) {
	q := db.New(pool)
	for {
		n, err := q.DeleteExpired(ctx, now)
		if removed += n; err != nil {
			return removed, fmt.Errorf("remove expired imports: %w", err)
		}
		if n == 0 {
			return removed, nil
		}
	}
}
