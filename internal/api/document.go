package api

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/authn"
	"example.com/gatehouse/internal/authz"
	"example.com/gatehouse/internal/httpx"
)

// The document is made from the table and from the Go types that are really decoded and encoded, so it cannot promise something else. What a
// member means stands beside it in a tag, or in memberTexts for the types of the contract.

const (
	openAPIVersion = "3.1.0"
	apiVersion     = "1.0.0" // of the API and not of the program
)

const overview = `Administration of Gatehouse: people, agents, roles, tokens, OAuth clients and the audit log. The web interface calls the same service
layer, so both allow and refuse the same.

**Who you are.** Send an API token as ` + "`Authorization: Bearer <token>`" + `. It needs the scope ` + "`admin`" + `, and its agent and person need roles that
allow the operation. The pages of Gatehouse use the browser session, and send the token of the page in ` + "`" + httpx.FormTokenHeader + "`" + ` with every change.

**Requests.** Bodies are JSON objects. Unknown members and parameters, names that are there twice, null and empty values are errors, not ignored.
PATCH changes the members that are there and leaves the others. Where a member can be taken away, null does it.

**Answers.** Every answer has ` + "`Cache-Control: no-store`" + ` and ` + "`X-Request-Id`" + `, which names the request in the audit log. Members can be added in later
versions. A member without a value is left out. Times are RFC 3339, durations are seconds.

**Lists.** ` + "`next`" + ` in an answer is the ` + "`cursor`" + ` for the next page. Without it, there are no more.

**Errors** are problem documents (RFC 9457). Decide by ` + "`kind`" + `; ` + "`detail`" + ` is for people and changes. ` + "`field`" + ` names what is wrong in the request.`

type object = map[string]any

// answers describes each status that is an error.
var errorAnswers = map[int]struct{ name, text string }{
	http.StatusBadRequest:            {"Invalid", "`invalid`: the request is wrong. `field` names the place."},
	http.StatusUnauthorized:          {"Unauthenticated", "`unauthenticated`: the token or session is missing, expired or not valid."},
	http.StatusForbidden:             {"Refused", "`forbidden`: the roles of the caller do not allow it. `missing_scope`: the token does not have the scopes in `scopes`. `needs_sign_in`: a person at a browser has to sign in again for this change."},
	http.StatusNotFound:              {"NotFound", "`not_found`: it is not there, or the caller may not see it. The two are never told apart."},
	http.StatusConflict:              {"Conflict", "`conflict`: a name is taken, something changed in between, or what is stored does not allow the change."},
	http.StatusRequestEntityTooLarge: {"TooLarge", "`too_large`: the body is too large."},
	http.StatusUnsupportedMediaType:  {"WrongType", "`invalid`: the body has the wrong `Content-Type`."},
	http.StatusTooManyRequests:       {"Limited", "`limited`: too many requests. `Retry-After` says how many seconds to wait."},
	http.StatusInternalServerError:   {"Internal", "`internal`: a fault of Gatehouse. The log has more under the id of the request."},
	http.StatusServiceUnavailable:    {"Unavailable", "`unavailable`: a part of Gatehouse is down. `Retry-After` says how many seconds to wait."},
	http.StatusGatewayTimeout:        {"Timeout", "`timeout`: it took too long. After a change, look whether it was done before you repeat it."},
}

// describe writes the OpenAPI document. The same table gives the same bytes.
func describe(ops []operation) ([]byte, error) {
	s := &schemas{done: object{}, types: map[string]reflect.Type{}, used: map[string]bool{}}
	paths := object{}
	for i := range ops {
		op := &ops[i]
		at, _ := paths[op.path].(object)
		if at == nil {
			at = object{}
			paths[op.path] = at
		}
		at[strings.ToLower(op.method)] = s.operation(op)
	}
	responses := object{}
	for status, a := range errorAnswers {
		r := object{"description": a.text, "content": object{problemType: object{"schema": s.of(reflect.TypeFor[httpx.Problem]())}}}
		switch status {
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			r["headers"] = object{"Retry-After": object{"description": "Seconds to wait.", "schema": object{"type": "integer"}}}
		case http.StatusUnauthorized:
			r["headers"] = object{"WWW-Authenticate": object{"description": "How to authenticate.", "schema": object{"type": "string"}}}
		}
		responses[a.name] = r
	}
	groups := make([]object, len(tags))
	for i, t := range tags {
		groups[i] = object{"name": t.name, "description": t.text}
	}
	for key := range memberTexts {
		if !s.used[key] {
			s.errs = append(s.errs, "memberTexts has "+key+", which is no member")
		}
	}
	if len(s.errs) > 0 {
		slices.Sort(s.errs)
		return nil, fmt.Errorf("%s", strings.Join(slices.Compact(s.errs), "; "))
	}
	b, err := jsonv2.Marshal(object{
		"openapi":  openAPIVersion,
		"info":     object{"title": "Gatehouse API", "version": apiVersion, "description": overview},
		"servers":  []object{{"url": Prefix, "description": "The installation that serves this document"}},
		"security": []object{{"token": []string{}}, {"session": []string{}}},
		"tags":     groups,
		"paths":    paths,
		"components": object{
			"schemas": s.done, "responses": responses,
			"securitySchemes": object{
				"token":   object{"type": "http", "scheme": "bearer", "description": "An API token with the scope `admin`."},
				"session": object{"type": "apiKey", "in": "cookie", "name": authn.SessionCookie, "description": "The browser session, for the pages of Gatehouse. Changes need the header `" + httpx.FormTokenHeader + "`."},
			},
		},
	}, jsonv2.Deterministic(true), jsontext.WithIndent("  "))
	return append(b, '\n'), err
}

func (s *schemas) operation(op *operation) object {
	out := object{"operationId": op.id, "tags": []string{op.tag}, "summary": op.summary}
	if op.text != "" {
		out["description"] = op.text
	}
	var params []object
	for _, p := range op.params {
		schema := s.of(p.typ)
		if p.def != "" {
			schema["default"] = literal(p.def)
		}
		if p.max > 0 {
			schema["minimum"], schema["maximum"] = p.min, p.max
		}
		one := object{"name": p.name, "in": p.in, "description": p.text, "schema": schema}
		if p.required {
			one["required"] = true
		}
		params = append(params, one)
	}
	if params != nil {
		out["parameters"] = params
	}
	if op.body != nil {
		content := object{"schema": s.of(op.body), "example": jsontext.Value(op.example)}
		types := object{}
		for _, name := range op.types() {
			types[name] = content
		}
		out["requestBody"] = object{"required": true, "content": types}
	}
	if op.content != nil {
		types := object{}
		for _, name := range op.types() {
			types[name] = object{} // OpenAPI 3.1 wants no schema for a file
		}
		out["requestBody"] = object{"required": true, "content": types}
	}
	answers := object{}
	switch {
	case op.stream != nil:
		answers["200"] = object{"description": op.answer, "content": object{streamType: object{"schema": object{"type": "string"}}}}
	case op.download != nil:
		answers["200"] = object{"description": op.answer, "content": object{"application/octet-stream": object{}}}
	case op.out == nil:
		answers["204"] = object{"description": "Done."}
	default:
		r := object{"description": op.answer, "content": object{jsonType: object{"schema": s.of(op.out)}}}
		if op.location != nil {
			r["headers"] = object{"Location": object{"description": "The address of what is new.", "schema": object{"type": "string"}}}
		}
		answers[strconv.Itoa(op.status)] = r
	}
	statuses := []int{}
	for _, k := range op.kinds() {
		statuses = append(statuses, httpx.Status(k))
	}
	if op.body != nil || op.content != nil {
		statuses = append(statuses, http.StatusUnsupportedMediaType)
	}
	for _, status := range statuses {
		answers[strconv.Itoa(status)] = object{"$ref": "#/components/responses/" + errorAnswers[status].name}
	}
	out["responses"] = answers
	return out
}

// schemas turns Go types into JSON Schema. Structs get a name and are written once.
type schemas struct {
	done  object
	types map[string]reflect.Type // which type has a name
	used  map[string]bool         // memberTexts that found their member
	errs  []string
}

var plain = map[reflect.Type]object{
	reflect.TypeFor[uuid.UUID]():       {"type": "string", "format": "uuid"},
	reflect.TypeFor[time.Time]():       {"type": "string", "format": "date-time"},
	reflect.TypeFor[day]():             {"type": "string", "format": "date"},
	reflect.TypeFor[netip.Addr]():      {"type": "string", "examples": []string{"192.0.2.10", "2001:db8::10"}},
	reflect.TypeFor[netip.Prefix]():    {"type": "string", "examples": []string{"192.0.2.0/24", "2001:db8::/32"}},
	reflect.TypeFor[revision]():        {"type": "string", "pattern": `^"[1-9][0-9]*"$`},
	reflect.TypeFor[admin.Secret]():    {"type": "string", "writeOnly": true},
	reflect.TypeFor[json.RawMessage](): {},
	reflect.TypeFor[any]():             {},
	reflect.TypeFor[authz.OneOrMany](): {"anyOf": []object{{"type": "string"}, {"type": "array", "items": object{"type": "string"}}}},
}

// of returns a schema that the caller may add to.
func (s *schemas) of(t reflect.Type) object {
	if p := plain[t]; p != nil {
		out := object{}
		for k, v := range p {
			out[k] = v
		}
		return out
	}
	if all := words[t]; all != nil {
		return object{"type": "string", "enum": all}
	}
	if n, ok := reflect.New(t).Interface().(interface{ mayBeNull() reflect.Type }); ok {
		out := s.of(n.mayBeNull())
		if kind, ok := out["type"].(string); ok {
			out["type"] = []string{kind, "null"}
		}
		return out // one without a type allows null already
	}
	switch t.Kind() {
	case reflect.Pointer:
		return s.of(t.Elem())
	case reflect.Bool:
		return object{"type": "boolean"}
	case reflect.String:
		return object{"type": "string"}
	case reflect.Int, reflect.Int64, reflect.Uint64:
		if t == reflect.TypeFor[time.Duration]() {
			break // encoding/json/v2 refuses to guess its unit, and so should a reader
		}
		return object{"type": "integer"}
	case reflect.Float64:
		return object{"type": "number"}
	case reflect.Slice:
		return object{"type": "array", "items": s.of(t.Elem())}
	case reflect.Map:
		return object{"type": "object", "additionalProperties": s.of(t.Elem())}
	case reflect.Struct:
		name := schemaName(t)
		if other, ok := s.types[name]; ok && other != t {
			s.errs = append(s.errs, fmt.Sprintf("%v and %v are both called %s", other, t, name))
		} else if !ok {
			s.types[name] = t
			s.done[name] = s.object(t)
		}
		return object{"$ref": "#/components/schemas/" + name}
	}
	s.errs = append(s.errs, fmt.Sprintf("%v cannot be described", t))
	return object{}
}

func (s *schemas) object(t reflect.Type) object {
	properties, required := object{}, []string{}
	for _, m := range members(t) {
		p := s.of(m.typ)
		key := schemaName(m.owner) + "." + m.name
		text := m.tag.Get("doc")
		if shared, ok := memberTexts[key]; ok {
			text, s.used[key] = shared, true
		}
		if text != "" {
			p["description"] = text
		}
		for tag, keyword := range map[string]string{"default": "default", "min": "minimum", "max": "maximum"} {
			if v, ok := m.tag.Lookup(tag); ok {
				p[keyword] = literal(v)
			}
		}
		properties[m.name] = p
		if m.required {
			required = append(required, m.name)
		}
	}
	out := object{"type": "object", "properties": properties}
	if len(required) > 0 {
		out["required"] = required
	}
	if closed(t) {
		out["additionalProperties"] = false
	}
	return out
}

// closed: nothing unknown is accepted. Answers stay open, so that they can get more members.
func closed(t reflect.Type) bool {
	switch t {
	case reflect.TypeFor[authz.Grant](), reflect.TypeFor[authz.Hours](), reflect.TypeFor[authz.Limits](), reflect.TypeFor[question]():
		return true
	}
	return t.PkgPath() == reflect.TypeFor[API]().PkgPath() && (strings.HasPrefix(t.Name(), "new") || strings.HasSuffix(t.Name(), "Change"))
}

// schemaName: User, UserPage for admin.Page[admin.User], and AuditEvent for our own auditEvent.
func schemaName(t reflect.Type) string {
	if name := codeNames[t]; name != "" {
		return name
	}
	name, of, generic := strings.Cut(t.Name(), "[")
	if generic {
		of = strings.TrimSuffix(of, "]")
		of = of[strings.LastIndexByte(of, '.')+1:]
		name = upperFirst(of) + upperFirst(name)
	}
	return upperFirst(name)
}

func upperFirst(s string) string {
	if s == "" {
		return ""
	}
	return string(unicode.ToUpper(rune(s[0]))) + s[1:]
}

// literal reads a value from a tag.
func literal(s string) any {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	if b, err := strconv.ParseBool(s); err == nil {
		return b
	}
	return s
}

// memberTexts says what members of the contract's types mean, where the name does not.
var memberTexts = merged(resourceTexts, connectorTexts, codeTexts, map[string]string{ //nolint:gosec // G101: texts about tokens, and no tokens
	"User.last_sign_in":           "Also when that session has ended. Without it, nobody knows: it was before Gatehouse began to keep this time.",
	"UserDetail.bindings":         "The roles of the person and those that come through a group.",
	"UserDetail.sessions":         "How many browser sessions are open.",
	"UserDetail.tokens":           "How many API tokens act for the person.",
	"Identity.issuer":             "Address of the sign-in provider.",
	"Identity.subject":            "The provider's own name for the person.",
	"Group.issuer":                "The sign-in provider that decides who is in the group. Its members cannot be changed here.",
	"Group.claim_value":           "The provider's name for the group.",
	"Group.members":               "How many people are in the group.",
	"GroupDetail.users":           "The members, at most 500. `members` has the number.",
	"Agent.slug":                  "Short name for addresses and policies. It never changes.",
	"Agent.headless":              "The agent may act without a person, with its own roles only.",
	"Agent.discovery":             "The agent searches for tools and does not get the whole list.",
	"AgentDetail.clients":         "OAuth clients that act as this agent.",
	"AgentDetail.tokens":          "How many API tokens the agent has.",
	"AgentDetail.warnings":        "What is risky about its rights.",
	"Project.slug":                "Short name for addresses and policies. It never changes.",
	"Role.project":                "The project that the role belongs to. Without it, the role can be used in every project.",
	"Role.built_in":               "The role cannot be changed or deleted.",
	"Role.revision":               "Goes up with every change. Send it in `If-Match` to change the role.",
	"Role.broken":                 "Why the stored grants cannot be read. Everybody with this role is refused everything until they are replaced.",
	"Role.bindings":               "How many bindings give the role to somebody.",
	"Binding.project":             "The project in which the role counts. Without it, everywhere.",
	"Binding.kind":                "Whether `subject` is a person, a group or an agent.",
	"Binding.expires_at":          "Without it, the binding stays until somebody removes it.",
	"Binding.configured":          "It comes from `auth.administrators` in the configuration and can only be removed there.",
	"Grant.effect":                "`allow`, also when it is not there, or `deny`. A deny wins against every allow.",
	"Grant.action":                "An action such as `tool:call`, a family such as `code:*`, or `*`.",
	"Grant.resource":              "A pattern such as `tool/repo_*`. `*` stays between two slashes, `**` stands for any number of segments.",
	"Grant.where":                 "Patterns for arguments by name. Every argument that is named has to match one of its patterns.",
	"Grant.networks":              "Networks from which the grant counts.",
	"Grant.hours":                 "Time of the day at which the grant counts.",
	"Grant.confirm":               "Who has to decide about each call: `user` is the person for whom it is made, `approval` somebody else.",
	"Grant.remember_days":         "For how many days at most the person may let an agent use a tool without being asked. Only with `confirm` `user`. Without it, they are asked about each call.",
	"Grant.limits":                "Limits for each pair of person and agent.",
	"Hours.from":                  "Such as 08:00.",
	"Hours.to":                    "Such as 18:00. Earlier than `from`: the next day.",
	"Hours.days":                  "mon, tue, wed, thu, fri, sat, sun. Without it, every day.",
	"Hours.zone":                  "Such as Europe/Berlin. Without it, UTC.",
	"Answer.reason":               "Why, as one word. More words can follow in later versions.",
	"Answer.text":                 "The reason as a sentence.",
	"Answer.missing_scopes":       "Scopes that the credential does not have.",
	"Answer.confirm":              "Who has to decide about the call before it runs.",
	"Answer.remember_days":        "For how many days the person can switch that question off. Without it, they are asked about each call.",
	"Standing.agent":              "Every program that acts as this agent can use the tool for you.",
	"Standing.project":            "Without it, the tool belongs to no project.",
	"Standing.object":             "What it is limited to besides the tool, such as workspace/drafts.",
	"Standing.expires_at":         "When it ends, as you chose it.",
	"Standing.uses":               "How many calls nobody asked you about.",
	"Standing.last_used_at":       "Without it, it was never used.",
	"Standing.state":              "`active` counts for the next call. `roles`: the roles do not allow it any more. `unasked`: the roles do not ask about the tool any more, so it makes no difference. `tool`: the tool is not what it was. `ended` and `expired` are over, and no list has them.",
	"Standing.until":              "When it stops counting, if nothing else changes: sooner than `expires_at` when the roles have become stricter. Only while it is `active`.",
	"Answer.steps":                "Every grant that names the action and the resource.",
	"Answer.agent_hidden":         "The steps leave out the roles of the agent, because the caller may not read them.",
	"Step.side":                   "Whose grant it is: `user` for the person, also through a group, or `agent`.",
	"Step.via":                    "Where the role comes from, such as group engineering.",
	"Step.matched":                "The conditions of the grant hold.",
	"Step.why":                    "Which condition does not hold.",
	"Matrix.tools":                "The columns.",
	"MatrixRow.cells":             "One for each of `tools`, in their order: `conditional` is yes with some arguments, networks, hours or projects only, `confirm` is yes when a person decides.",
	"Warning.code":                "Such as exfiltration.",
	"Token.hint":                  "The last characters of the token, to recognise it.",
	"Token.user":                  "The person that the token acts for. Without it, the agent acts on its own.",
	"Token.networks":              "Networks from which the token works. Empty: from anywhere.",
	"Token.used_at":               "Without it, the token was never used.",
	"Token.tools":                 "How many tools the token can use at the moment. Without it, the token has ended.",
	"MyAgent.tools":               "How many tools you and the agent may both use at the moment. With 0, a token for it is of no use yet.",
	"CreatedToken.text":           "The token itself. This is the only time that it is shown.",
	"Session.current":             "The session that asks.",
	"Consent.client":              "Name of the client.",
	"Consent.resource":            "What the client can reach with it.",
	"Consent.live":                "How many sign-ins of the client still work.",
	"Me.tools":                    "What your roles allow. An assistant that acts for you can use no more.",
	"Me.may":                      "Other actions for which you have some grant.",
	"Hour.denied":                 "Calls that the policy refused.",
	"Hour.failed":                 "Calls that ran and failed.",
	"Key.public":                  "Its public part, as `id:base64`, for a key that signs with Ed25519. That of `manifest_signing` is what the setting `executor.manifest_keys` needs.",
	"Notice.level":                "warning or error.",
	"Tool.family":                 "What the tool belongs to.",
	"Tool.project":                "Without it, the project depends on the arguments, or there is none.",
	"Tool.scopes":                 "Scopes that a token needs for the tool.",
	"Tool.read_only":              "The tool changes nothing.",
	"Tool.destructive":            "The tool can overwrite or delete something.",
	"Tool.open_world":             "The tool reaches something outside of Gatehouse.",
	"Tool.input_schema":           "JSON Schema of the arguments.",
	"Tool.output_schema":          "JSON Schema of the result.",
	"Client.issuer":               "The external authorization server that knows the client. Without it, the built-in one.",
	"Client.kind":                 "metadata: `client_id` is the address of the client's own document. registered: the client was described here.",
	"Client.agent":                "The agent as which the client acts.",
	"Client.approved":             "Whether the client can be used.",
	"Client.scopes":               "The most that the client can ask for.",
	"Client.redirect_uris":        "Where people are sent back to.",
	"Client.jwks":                 "The public keys of the client, a JSON Web Key Set.",
	"Client.live":                 "How many sign-ins still work.",
	"CreatedClient.client_secret": "The secret itself, if the client has one. This is the only time that it is shown.",
	"ClientRequest.attempts":      "How often somebody tried.",
	"ClientRequest.requested_by":  "Who tried it.",
	"Problem.type":                "Always about:blank.",
	"Problem.kind":                "What went wrong, as one word. Decide by this.",
	"Problem.detail":              "What went wrong, for a person.",
	"Problem.field":               "The part of the request that is wrong: a parameter, a header, or a place in the body such as grants/0/resource.",
	"Problem.scopes":              "All scopes that the operation needs, for `missing_scope`.",
	"Problem.sign_in":             "For `needs_sign_in`: open this address in the browser. It leads back.",
	"Problem.request_id":          "Names the request in the log and in the audit log.",
})
