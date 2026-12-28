package api

import (
	"context"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"time"
	"uuid"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
)

// This file has the operations of connectors, and everything else in the tables that belongs to them.
//
// The paths: /connectors and /connectors/{slug}; .../sign-in, which can only be deleted; .../operations and .../operations/{operation}; .../imports, .../imports/{id} and
// .../imports/{id}/choices; .../tests; .../readings. A document is uploaded as the content of POST .../imports, as JSON or YAML, and POST .../readings makes
// an import of what an MCP server offers. What switches something on or off has a path of its own, .../status and .../switches, because it is a change of
// its own in the audit log.

// ConnectorServices are the services behind this file. All are required.
type ConnectorServices struct {
	Connectors admin.Connectors
	// SignIns ends the sign-in of a person. Nothing here begins one: that needs a person who reads a page.
	SignIns interface {
		SignOut(ctx context.Context, p *core.Principal, slug string) (*admin.SignedOut, error)
	}
}

var connectorTags = []tag{
	{"Connectors", "Internal APIs and MCP servers whose chosen operations are tools, `api_<connector>_<operation>`. Changing needs the action `admin:tools` for `connector/<slug>` in the project of " +
		"the connector, and `admin:read` is enough to read. Whoever may use one of the tools sees the connector without its settings. What somebody may not see is 404, like what is " +
		"not there. No answer holds a credential."},
}

const (
	connectorBody = 256 << 10 // certificates and schemas
	importWait    = 2 * time.Minute
)

type (
	ofOperation struct {
		bySlug
		Operation string `path:"operation" doc:"The slug of the operation, as the list shows it."`
	}
	ofImport struct {
		bySlug
		ID uuid.UUID `path:"id" doc:"The id of the import, as the list shows it."`
	}
	newConnector struct {
		Slug        string              `json:"slug" doc:"Short name, part of the names of the tools: small letters and digits, at most 24. It never changes."`
		Name        string              `json:"name" doc:"Name for people. Models read it in answers and errors."`
		Description string              `json:"description,omitzero" doc:"What the API or the MCP server is for."`
		Kind        admin.ConnectorKind `json:"kind,omitzero" default:"api" doc:"What is at the address: api is an HTTP API, mcp an MCP server with Streamable HTTP. It never changes."`
		Project     uuid.UUID           `json:"project" doc:"Id of the project that the connector and its tools belong to. It never changes."`
		BaseURL     string              `json:"base_url" doc:"Where the API is: https://api.example.com/v1. The paths of the operations are added to it. For an MCP server it is the whole address: https://mcp.example.com/mcp. http:// works only inside the networks named here."`
		Auth        admin.ConnectorAuth `json:"auth" doc:"How Gatehouse signs in there."`
		Credential  *admin.Secret       `json:"credential,omitzero" doc:"The token, password, client secret, or certificate with its key. It is stored sealed and never shown."`
		CA          string              `json:"ca,omitzero" doc:"Certificates of the authorities that vouch for the address, as PEM text, when they are not the public ones."`
		Networks    []netip.Prefix      `json:"networks,omitzero" doc:"Private networks that the connector may connect to. Without them it reaches public addresses only."`
		TimeoutMS   *int                `json:"timeout_ms,omitzero" default:"15000" min:"100" max:"120000" doc:"How long a call may take, in milliseconds."`
		MaxRequest  *int                `json:"max_request,omitzero" default:"1048576" min:"1024" max:"16777216" doc:"The largest body of a request, in bytes."`
		MaxResponse *int                `json:"max_response,omitzero" default:"1048576" min:"1024" max:"16777216" doc:"The largest answer, in bytes, after it was unpacked."`
	}
	connectorChange struct {
		Name        *string              `json:"name,omitzero" doc:"Name for people. Models read it in answers and errors."`
		Description clearable[string]    `json:"description,omitzero" doc:"What the API or the MCP server is for."`
		BaseURL     *string              `json:"base_url,omitzero" doc:"Where the API or the MCP server is. A change needs the credential again."`
		Auth        *admin.ConnectorAuth `json:"auth,omitzero" doc:"How Gatehouse signs in there, as a whole. A change needs the credential again. The kinds none and browser forget the stored one."`
		Credential  *admin.Secret        `json:"credential,omitzero" doc:"A new credential. Without it, the stored one stays."`
		CA          clearable[string]    `json:"ca,omitzero" doc:"Certificates of the authorities that vouch for the address, as PEM text. A change needs the credential again."`
		Networks    *[]netip.Prefix      `json:"networks,omitzero" doc:"Private networks that the connector may connect to. The new list replaces the old one. A change needs the credential again."`
		TimeoutMS   *int                 `json:"timeout_ms,omitzero" min:"100" max:"120000" doc:"How long a call may take, in milliseconds."`
		MaxRequest  *int                 `json:"max_request,omitzero" min:"1024" max:"16777216" doc:"The largest body of a request, in bytes."`
		MaxResponse *int                 `json:"max_response,omitzero" min:"1024" max:"16777216" doc:"The largest answer, in bytes, after it was unpacked."`
	}
	connectorStatusChange struct {
		Active *bool `json:"active,omitzero" doc:"False takes all tools of the connector away at once, and keeps its settings and operations."`
	}
	newConnectorOperation struct {
		Slug        string          `json:"slug" doc:"Last part of the name of the tool: small letters, digits and underscores, at most 35."`
		Title       string          `json:"title,omitzero" doc:"Name for people. Without it, the slug."`
		Description string          `json:"description" doc:"What the operation does and when to use it. A model decides with it."`
		Method      string          `json:"method" doc:"GET, HEAD, POST, PUT, PATCH or DELETE."`
		Path        string          `json:"path" doc:"Below the address of the connector, with the names of arguments in braces: /customers/{id}."`
		Input       json.RawMessage `json:"input_schema" doc:"JSON Schema of the arguments: an object with properties, with additionalProperties false, and without oneOf, anyOf, allOf or $ref at the top."`
		Output      json.RawMessage `json:"output_schema,omitzero" doc:"JSON Schema of the answer. An answer that does not fit is passed on all the same, and counted in a metric."`
		Params      json.RawMessage `json:"params" doc:"Where each argument goes: an object with a place such as {\"in\": \"path\", \"name\": \"id\"} for every property of input_schema. in is path, query, header or body."`
		KeepFields  []string        `json:"keep_fields,omitzero" doc:"JSON pointers of what a model gets of the answer, such as /name. In lists they count for each entry. Without them, all of it."`
		Mutates     bool            `json:"mutates,omitzero" default:"false" doc:"The operation changes something at the API. Say it also when only the name of a POST lets you guess it: a call of an operation without this mark can be repeated."`
		Destructive bool            `json:"destructive,omitzero" default:"false" doc:"The operation deletes or overwrites something. This includes mutates."`
		AuditArgs   string          `json:"audit_args,omitzero" default:"redacted" doc:"What the audit log keeps of the arguments: none, hash, redacted or full."`
	}
	connectorOperationChange struct {
		Slug        *string           `json:"slug,omitzero" doc:"Last part of the name of the tool. It can change only while the operation is off."`
		Title       clearable[string] `json:"title,omitzero" doc:"Name for people."`
		Description *string           `json:"description,omitzero" doc:"What the operation does and when to use it. A model decides with it."`
		Method      *string           `json:"method,omitzero" doc:"Only of an operation that was written by hand."`
		Path        *string           `json:"path,omitzero" doc:"Only of an operation that was written by hand."`
		Input       *json.RawMessage  `json:"input_schema,omitzero" doc:"JSON Schema of the arguments. Only of an operation that was written by hand."`
		Output      *json.RawMessage  `json:"output_schema,omitzero" doc:"JSON Schema of the answer. Only of an operation that was written by hand."`
		Params      *json.RawMessage  `json:"params,omitzero" doc:"Where each argument goes. Of an imported operation only the member slashes of arguments in the path counts, which allows values with a slash."`
		KeepFields  *[]string         `json:"keep_fields,omitzero" doc:"JSON pointers of what a model gets of the answer. The new list replaces the old one, and an empty one keeps all."`
		Mutates     *bool             `json:"mutates,omitzero" doc:"The operation changes something at the API."`
		Destructive *bool             `json:"destructive,omitzero" doc:"The operation deletes or overwrites something. This includes mutates."`
		AuditArgs   *string           `json:"audit_args,omitzero" doc:"What the audit log keeps of the arguments: none, hash, redacted or full."`
	}
	newConnectorSwitch struct {
		Operations []string `json:"operations" doc:"Slugs of 1 to 200 operations. If one is not there, nothing changes."`
		On         *bool    `json:"on" doc:"True makes tools of them, false makes drafts of them again."`
	}
	newConnectorChoice struct {
		Keys []string `json:"keys" doc:"The keys of 1 to 200 operations of the import, such as GET /customers/{id} of a document or search-issues of an MCP server."`
	}
)

// checkConnector refuses what the document forbids and the decoder lets through.
func checkConnector(auth *admin.ConnectorAuth, timeout, request, response *int) error {
	if auth != nil && auth.Kind == "" {
		return invalid("auth/kind", "\"kind\" is missing: it has to be %s", form(reflect.TypeOf(auth.Kind)))
	}
	for _, n := range []struct {
		name     string
		value    *int
		min, max int
	}{{"timeout_ms", timeout, 100, 120_000}, {"max_request", request, 1 << 10, 16 << 20}, {"max_response", response, 1 << 10, 16 << 20}} {
		if n.value != nil && (*n.value < n.min || *n.value > n.max) {
			return invalid(n.name, "%s has to be between %d and %d", n.name, n.min, n.max)
		}
	}
	return nil
}

func (b *connectorChange) apply(now *admin.Connector) admin.ConnectorEdit {
	e := admin.ConnectorEdit{
		Slug: now.Slug, Name: now.Name, Description: now.Description, Kind: now.Kind, Project: now.Project.ID, BaseURL: now.BaseURL, Auth: now.Auth,
		Credential: b.Credential, CA: now.CA, Networks: now.Networks, TimeoutMS: now.TimeoutMS, MaxRequest: now.MaxRequest, MaxResponse: now.MaxResponse, Revision: now.Revision,
	}
	replace(&e.Name, b.Name)
	b.Description.to(&e.Description)
	replace(&e.BaseURL, b.BaseURL)
	replace(&e.Auth, b.Auth)
	b.CA.to(&e.CA)
	replace(&e.Networks, b.Networks)
	replace(&e.TimeoutMS, b.TimeoutMS)
	replace(&e.MaxRequest, b.MaxRequest)
	replace(&e.MaxResponse, b.MaxResponse)
	return e
}

func (b *connectorOperationChange) apply(now *admin.Operation) admin.OperationEdit {
	e := admin.OperationEdit{
		Slug: now.Slug, Title: now.Title, Description: now.Description, Method: now.Method, Path: now.Path, Input: now.Input, Output: now.Output, Params: now.Params,
		KeepFields: now.KeepFields, Mutates: now.Mutates, Destructive: now.Destructive, AuditArgs: now.AuditArgs, Revision: now.Revision,
	}
	replace(&e.Slug, b.Slug)
	b.Title.to(&e.Title)
	replace(&e.Description, b.Description)
	replace(&e.Method, b.Method)
	replace(&e.Path, b.Path)
	replace(&e.Input, b.Input)
	replace(&e.Output, b.Output)
	replace(&e.Params, b.Params)
	replace(&e.KeepFields, b.KeepFields)
	replace(&e.Mutates, b.Mutates)
	replace(&e.Destructive, b.Destructive)
	replace(&e.AuditArgs, b.AuditArgs)
	return e
}

func connectors() []operation {
	return []operation{
		read(about{
			at: "GET /connectors", tag: "Connectors", calls: "Connectors.Connectors",
			summary: "List connectors", answer: "A page of the connectors that you may see.",
		}, func(ctx context.Context, c caller, in *struct {
			page
			Project uuid.UUID `query:"project" doc:"Only connectors of the project with this id."`
		},
		) (admin.Page[admin.Connector], error) {
			return c.Connectors.Connectors(ctx, c.p, admin.ResourceFilter{Listing: in.listing(), Project: in.Project})
		}),
		create(about{
			at: "POST /connectors", tag: "Connectors", calls: "Connectors.CreateConnector", fails: conflict, maxBody: connectorBody,
			summary: "Create a connector", answer: "The new connector.",
			text: "It has no operations yet. Import the document of an API or write them by hand, or read the tools of an MCP server, and then switch them on. With `auth.kind` browser, a person has to sign in on the page of the connector first.",
			example: `{"slug": "crm", "name": "Customers", "project": "019b0a4e-5c1d-7e52-a3a4-0c52d3a1f0b7", "base_url": "https://crm.example.com/v1", ` +
				`"auth": {"kind": "header", "header": "Authorization", "prefix": "Bearer "}, "credential": "the-token-of-the-api"}`,
		}, func(n *admin.Connector) string { return "/connectors/" + n.Slug },
			func(ctx context.Context, c caller, in *struct{ Body newConnector }) (*admin.Connector, error) {
				b := &in.Body
				if err := checkConnector(&b.Auth, b.TimeoutMS, b.MaxRequest, b.MaxResponse); err != nil {
					return nil, err
				}
				e := admin.ConnectorEdit{
					Slug: b.Slug, Name: b.Name, Description: b.Description, Kind: b.Kind, Project: b.Project, BaseURL: b.BaseURL, Auth: b.Auth, Credential: b.Credential,
					CA: b.CA, Networks: b.Networks,
				}
				replace(&e.TimeoutMS, b.TimeoutMS)
				replace(&e.MaxRequest, b.MaxRequest)
				replace(&e.MaxResponse, b.MaxResponse)
				return c.Connectors.CreateConnector(ctx, c.p, e)
			}),
		read(about{
			at: "GET /connectors/{slug}", tag: "Connectors", calls: "Connectors.Connector", fails: missing,
			summary: "Read a connector", answer: "The connector.",
		}, func(ctx context.Context, c caller, in *bySlug) (*admin.Connector, error) {
			return c.Connectors.Connector(ctx, c.p, in.Slug)
		}),
		read(about{
			at: "PATCH /connectors/{slug}", tag: "Connectors", calls: "Connectors.UpdateConnector", reads: "Connectors.Connector", fails: missingConflict, maxBody: connectorBody,
			summary: "Change a connector", answer: "The connector as it is now.",
			text: "When a credential is stored, a change of base_url, auth, ca or networks needs `credential` again. Otherwise somebody who does not know it could have it sent to another " +
				"address. For the same reason such a change ends the sign-in of a person, and somebody has to sign in again on the page of the connector.",
			example: `{"timeout_ms": 30000}`,
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body connectorChange
		},
		) (*admin.Connector, error) {
			if err := checkConnector(in.Body.Auth, in.Body.TimeoutMS, in.Body.MaxRequest, in.Body.MaxResponse); err != nil {
				return nil, err
			}
			now, err := c.Connectors.Connector(ctx, c.p, in.Slug)
			if err != nil {
				return nil, err
			}
			return c.Connectors.UpdateConnector(ctx, c.p, in.Slug, in.Body.apply(now))
		}),
		act(about{
			at: "PATCH /connectors/{slug}/status", tag: "Connectors", calls: "Connectors.SwitchConnector", fails: missingConflict,
			summary: "Switch a connector on or off", example: `{"active": false}`,
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body connectorStatusChange
		},
		) error {
			return c.Connectors.SwitchConnector(ctx, c.p, in.Slug, *in.Body.Active) // a change that changes nothing is refused, and this is the only member
		}),
		act(about{
			at: "DELETE /connectors/{slug}", tag: "Connectors", calls: "Connectors.DeleteConnector", fails: missingConflict,
			summary: "Delete a connector", text: "Its operations, imports, credential and sign-in go with it. Roles that name its tools stay, and count again for a connector that gets the same slug.",
		}, func(ctx context.Context, c caller, in *bySlug) error {
			return c.Connectors.DeleteConnector(ctx, c.p, in.Slug)
		}),
		read(about{
			at: "POST /connectors/{slug}/tests", id: "testConnector", tag: "Connectors", calls: "Connectors.TestConnector", fails: missingConflict,
			summary: "Test the connection of a connector",
			text: "Gatehouse sends one GET to the address of the connector and signs in with the stored credential, or with the account of the person who signed in. The answer of the API is not shown. It greets an MCP server, and " +
				"shows who the server says it is. One test of a connector runs at a time, and you have a few in a minute.",
			answer: "Whether the address was reached, and otherwise what a person can do about it.",
		}, func(ctx context.Context, c caller, in *bySlug) (*admin.Probe, error) {
			return c.Connectors.TestConnector(ctx, c.p, in.Slug)
		}),
		read(about{
			at: "DELETE /connectors/{slug}/sign-in", id: "signOutConnector", tag: "Connectors", calls: "SignIns.SignOut", fails: missingConflict,
			summary: "Sign out at the MCP server of a connector",
			text: "For a connector whose `auth.kind` is browser. Gatehouse forgets the access to the account, and asks the server to end it. Calls of its tools fail until a person signs in again " +
				"on the page of the connector: a program cannot do that. When nobody is signed in, it is 404.",
			answer: "What has become of the access at the server.",
		}, func(ctx context.Context, c caller, in *bySlug) (*admin.SignedOut, error) {
			return c.SignIns.SignOut(ctx, c.p, in.Slug)
		}),

		read(about{
			at: "GET /connectors/{slug}/operations", id: "connectorOperations", tag: "Connectors", calls: "Connectors.Operations", fails: missing,
			summary: "List the operations of a connector", answer: "A page of operations, on and off.",
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			page
		},
		) (admin.Page[admin.Operation], error) {
			return c.Connectors.Operations(ctx, c.p, in.Slug, in.listing())
		}),
		create(about{
			at: "POST /connectors/{slug}/operations", id: "createConnectorOperation", tag: "Connectors", calls: "Connectors.CreateOperation", fails: missingConflict,
			maxBody: connectorBody,
			summary: "Write an operation by hand", text: "It is off until you switch it on. A connector of the kind mcp has only the tools that its server offers.", answer: "The new operation.",
			example: `{"slug": "get_customer", "description": "Read a customer by number.", "method": "GET", "path": "/customers/{id}", "input_schema": {"type": "object", ` +
				`"properties": {"id": {"type": "string"}}, "required": ["id"], "additionalProperties": false}, "params": {"id": {"in": "path", "name": "id"}}}`,
		}, func(o *admin.Operation) string {
			connector, _, _ := strings.Cut(strings.TrimPrefix(o.Tool, "api_"), "_") // a slug of a connector has no underscore
			return "/connectors/" + connector + "/operations/" + o.Slug
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body newConnectorOperation
		},
		) (*admin.Operation, error) {
			b := &in.Body
			return c.Connectors.CreateOperation(ctx, c.p, in.Slug, admin.OperationEdit{
				Slug: b.Slug, Title: b.Title, Description: b.Description, Method: b.Method, Path: b.Path, Input: b.Input, Output: b.Output, Params: b.Params,
				KeepFields: b.KeepFields, Mutates: b.Mutates, Destructive: b.Destructive, AuditArgs: b.AuditArgs,
			})
		}),
		act(about{
			at: "POST /connectors/{slug}/switches", id: "switchConnectorOperations", tag: "Connectors", calls: "Connectors.SwitchOperations", fails: missingConflict,
			summary: "Switch operations on or off", text: "An operation that is on is the tool `api_<connector>_<operation>`. Who may use it is up to the roles.",
			example: `{"operations": ["get_customer", "list_customers"], "on": true}`,
		}, func(ctx context.Context, c caller, in *struct {
			bySlug
			Body newConnectorSwitch
		},
		) error {
			return c.Connectors.SwitchOperations(ctx, c.p, in.Slug, in.Body.Operations, *in.Body.On) // it is required
		}),
		read(about{
			at: "GET /connectors/{slug}/operations/{operation}", id: "connectorOperation", tag: "Connectors", calls: "Connectors.Operation", fails: missing,
			summary: "Read an operation", answer: "The operation.",
		}, func(ctx context.Context, c caller, in *ofOperation) (*admin.Operation, error) {
			return c.Connectors.Operation(ctx, c.p, in.Slug, in.Operation)
		}),
		read(about{
			at: "PATCH /connectors/{slug}/operations/{operation}", id: "updateConnectorOperation", tag: "Connectors", calls: "Connectors.UpdateOperation", reads: "Connectors.Operation",
			fails: missingConflict, maxBody: connectorBody,
			summary: "Change an operation", answer: "The operation as it is now.",
			text:    "The method, the path and the schemas of an imported operation come from its document or its MCP server: import or read them again to change them.",
			example: `{"description": "Read a customer by number. Use list_customers to find the number."}`,
		}, func(ctx context.Context, c caller, in *struct {
			ofOperation
			Body connectorOperationChange
		},
		) (*admin.Operation, error) {
			now, err := c.Connectors.Operation(ctx, c.p, in.Slug, in.Operation)
			if err != nil {
				return nil, err
			}
			return c.Connectors.UpdateOperation(ctx, c.p, in.Slug, in.Operation, in.Body.apply(now))
		}),
		act(about{
			at: "DELETE /connectors/{slug}/operations/{operation}", id: "deleteConnectorOperation", tag: "Connectors", calls: "Connectors.DeleteOperation", fails: missingConflict,
			summary: "Delete an operation", text: "The tool is gone at once.",
		}, func(ctx context.Context, c caller, in *ofOperation) error {
			return c.Connectors.DeleteOperation(ctx, c.p, in.Slug, in.Operation)
		}),

		read(about{
			at: "GET /connectors/{slug}/imports", id: "connectorImports", tag: "Connectors", calls: "Connectors.Imports", fails: missing,
			summary: "List the imports of a connector", answer: "The documents and lists of tools from which operations can still be chosen, the newest first and without their operations. " +
				"At most ten are kept, each for a day.",
		}, func(ctx context.Context, c caller, in *bySlug) (list[admin.Import], error) {
			return listOf(c.Connectors.Imports(ctx, c.p, in.Slug))
		}),
		create(about{
			at: "POST /connectors/{slug}/imports", id: "importConnectorDocument", tag: "Connectors", calls: "Connectors.ImportDocument", fails: missingConflict,
			maxBody: admin.MaxDocument, within: importWait, bodyWithin: time.Minute,
			summary: "Import an OpenAPI document",
			text: "Send the document itself, version 3.0, 3.1 or 3.2, as JSON or YAML. Nothing becomes a tool by this: choose operations from the answer, and switch them on. Everything that " +
				"the document points to has to be in it, because Gatehouse fetches nothing.",
			answer: "The operations that can be chosen, and those that cannot, with the reason.",
		}, func(m *admin.Import) string { return "/connectors/" + m.Connector + "/imports/" + m.ID.String() },
			func(ctx context.Context, c caller, in *struct {
				bySlug
				Content content `types:"application/json application/yaml"`
			},
			) (*admin.Import, error) {
				return c.Connectors.ImportDocument(ctx, c.p, in.Slug, in.Content)
			}),
		create(about{
			at: "POST /connectors/{slug}/readings", id: "readConnectorTools", tag: "Connectors", calls: "Connectors.ReadTools", fails: missingConflict, within: importWait,
			summary: "Read the tools of an MCP server",
			text: "Gatehouse asks the MCP server of the connector for its tools and makes an import of the answer. Nothing becomes a tool by this: choose from the answer, and switch on what " +
				"you have read. What the server says about its tools is text of somebody else. Do it again to see what has changed there. It counts as a test of the connection.",
			answer: "The tools that can be chosen, and those that cannot, with the reason.",
		}, func(m *admin.Import) string { return "/connectors/" + m.Connector + "/imports/" + m.ID.String() },
			func(ctx context.Context, c caller, in *bySlug) (*admin.Import, error) {
				return c.Connectors.ReadTools(ctx, c.p, in.Slug)
			}),
		read(about{
			at: "GET /connectors/{slug}/imports/{id}", id: "connectorImport", tag: "Connectors", calls: "Connectors.Import", fails: missing,
			summary: "Read an import", answer: "What can be chosen from it, and for operations that the connector has already, what would change.",
		}, func(ctx context.Context, c caller, in *ofImport) (*admin.Import, error) {
			return c.Connectors.Import(ctx, c.p, in.Slug, in.ID)
		}),
		read(about{
			at: "POST /connectors/{slug}/imports/{id}/choices", id: "chooseConnectorOperations", tag: "Connectors", calls: "Connectors.ChooseOperations", fails: missingConflict,
			maxBody: connectorBody,
			summary: "Choose operations from an import",
			text: "New ones are off until you switch them on. One that exists gets its new schemas and keeps its name, its description and what is stored about its effect. When its schemas " +
				"changed, or when it is now said to do more than before and more than what is stored, it is switched off until somebody has looked at it.",
			answer: "The operations that were made or renewed.", example: `{"keys": ["GET /customers", "GET /customers/{id}"]}`,
		}, func(ctx context.Context, c caller, in *struct {
			ofImport
			Body newConnectorChoice
		},
		) (list[admin.Operation], error) {
			return listOf(c.Connectors.ChooseOperations(ctx, c.p, in.Slug, in.ID, in.Body.Keys))
		}),
		act(about{
			at: "DELETE /connectors/{slug}/imports/{id}", id: "deleteConnectorImport", tag: "Connectors", calls: "Connectors.DropImport", fails: missingConflict,
			summary: "Forget an import", text: "The operations that were chosen from it stay.",
		}, func(ctx context.Context, c caller, in *ofImport) error {
			return c.Connectors.DropImport(ctx, c.p, in.Slug, in.ID)
		}),
	}
}

// connectorTexts belongs to memberTexts, connectorWords to words.
var (
	connectorTexts = map[string]string{ //nolint:gosec // G101: texts about credentials, and no credentials
		"Connector.slug":                  "Short name, part of the names of the tools. It never changes.",
		"Connector.kind":                  "api: an HTTP API. mcp: an MCP server, whose tools are the operations.",
		"Connector.base_url":              "Where the API or the MCP server is. It is missing for somebody who may only use the tools, like the other settings.",
		"Connector.has_credential":        "Whether a credential is stored. It is never shown.",
		"Connector.ca":                    "Certificates of the authorities that vouch for the address, as PEM text.",
		"Connector.networks":              "Private networks that the connector may connect to.",
		"Connector.timeout_ms":            "How long a call may take, in milliseconds.",
		"Connector.max_request":           "The largest body of a request, in bytes.",
		"Connector.max_response":          "The largest answer, in bytes.",
		"Connector.active":                "Switched off, the connector has no tools.",
		"Connector.operations":            "How many operations are tools. For somebody who may only use the tools, how many they can use.",
		"Connector.drafts":                "How many operations are switched off.",
		"Connector.health":                "How the API or the MCP server answers the calls of the Gatehouse process that gave this answer. It is missing before the first call.",
		"Connector.sign_in":               "Who has signed in at the MCP server, when auth.kind is browser. Every call uses that account. It is missing when nobody has signed in, and no call works then.",
		"ConnectorSignIn.state":           "active, or ended: calls fail until a person signs in again on the page of the connector.",
		"ConnectorSignIn.issuer":          "The authorization server that signed the person in.",
		"ConnectorSignIn.scopes":          "The rights that it gave. When it did not say, those that were asked for.",
		"ConnectorSignIn.asked":           "The rights that were asked for.",
		"ConnectorSignIn.signed_in_by":    "The person at Gatehouse. It is missing when their account here was deleted.",
		"ConnectorSignIn.refreshed_at":    "When Gatehouse got its newest access token.",
		"ConnectorSignIn.renewable":       "Whether Gatehouse can renew the access. If not, somebody has to sign in again when it ends, and only a call or a test shows an end that is not known before.",
		"ConnectorSignIn.ends_at":         "When the access ends and nothing can renew it. It is missing when no end is known: Gatehouse renews the access, or the server did not say how long it lasts.",
		"ConnectorSignIn.ended_reason":    "refused: the server does not renew it any more; client_refused: the server does not know this Gatehouse any more; restored: Gatehouse came back from a backup; expired: ends_at has passed.",
		"SignedOut.access":                "ended: the server says so; unconfirmed: the server did not confirm it, or not yet; stays: the server cannot end it from here, so somebody has to take it back in the account there.",
		"SignedOut.host":                  "Where the account is.",
		"ConnectorHealth.state":           "working; failing: the last calls failed; paused: calls end at once until retry_at; trying: one call finds out whether it works again.",
		"ConnectorHealth.failures":        "How many calls failed in a row.",
		"ConnectorAuth.kind":              "none, a header, a user name with a password (basic), OAuth client credentials, a client certificate, or browser: a person signs in at the MCP server on the page of the connector.",
		"ConnectorAuth.header":            "For header: its name, such as Authorization.",
		"ConnectorAuth.prefix":            "For header: what stands before the credential, such as `Bearer ` with a space at the end.",
		"ConnectorAuth.username":          "For basic.",
		"ConnectorAuth.token_url":         "For oauth: where Gatehouse gets its tokens.",
		"ConnectorAuth.client_id":         "For oauth. The credential is the client secret.",
		"ConnectorAuth.scopes":            "For oauth.",
		"Operation.tool":                  "The name of the tool, when the operation is on.",
		"Operation.description":           "What a model reads.",
		"Operation.input_schema":          "JSON Schema of the arguments.",
		"Operation.output_schema":         "JSON Schema of the answer.",
		"Operation.method":                "It is missing for somebody who may only use the tools, like the path, the name at the server and the places of the arguments.",
		"Operation.remote_name":           "What the MCP server calls the tool. Then there is no method and no path.",
		"Operation.params":                "Where each argument goes in the request. Empty for a tool of an MCP server, which gets the arguments as they are.",
		"Operation.keep_fields":           "JSON pointers of what a model gets of the answer. Empty: all of it.",
		"Operation.mutates":               "The operation changes something there.",
		"Operation.destructive":           "The operation deletes or overwrites something.",
		"Operation.effect_claimed":        "What the document or the MCP server said about the effect when the operation was chosen the last time: reads, changes or destroys. What counts is mutates and destructive.",
		"Operation.audit_args":            "What the audit log keeps of the arguments: none, hash, redacted or full.",
		"Operation.on":                    "Whether it is a tool.",
		"Operation.imported":              "It comes from a document or an MCP server. Otherwise somebody wrote it by hand.",
		"Import.connector":                "The slug of the connector.",
		"Import.title":                    "Of the document, or the name and version of the MCP server.",
		"Import.servers":                  "What the document says. Nothing uses it: the address of a connector is what a person wrote. Empty for an MCP server.",
		"Import.sha256":                   "The hash of the document or of the list of tools, in hexadecimal digits.",
		"Import.skipped":                  "What was there and cannot be a tool.",
		"Import.gone":                     "Slugs of imported operations that are not there any more. Nothing happens to them.",
		"ImportOperation.key":             "The name of the operation when you choose it.",
		"ImportOperation.slug":            "The slug that it gets, or has already.",
		"ImportOperation.description":     "Text from the document or the MCP server. Read it before a model does.",
		"ImportOperation.description_cut": "The description was longer than 4000 characters. Its end is missing, and [cut] stands there.",
		"ImportOperation.remote_name":     "What the MCP server calls the tool. Then there is no method and no path.",
		"ImportOperation.mutates":         "The operation changes something there. For a tool of an MCP server this is what the server says.",
		"ImportOperation.destructive":     "The operation deletes or overwrites something. For a tool of an MCP server this is what the server says.",
		"ImportOperation.exists":          "The connector has this operation already.",
		"ImportOperation.effect_here":     "What is stored about the effect of an operation that exists: reads, changes or destroys. Choosing it again leaves this as it is.",
		"ImportOperation.switches_off":    "The operation is on, and choosing it switches it off.",
		"ImportOperation.changes":         "What is different now, for an operation that exists.",
		"OperationChange.what":            "description, argument, definition (a part of the schema that arguments refer to), answer or effect (what the document or the server says about it: reads, changes or destroys).",
		"OperationChange.name":            "The name of the argument, or where the definition is in the schema. An argument without a name is what the schema says about all of them.",
		"OperationChange.before":          "Empty for what was not there. Of a long text only the part around the first difference.",
		"OperationChange.after":           "Empty for what is gone.",
		"SkippedOperation.remote_name":    "What the MCP server calls the tool.",
		"SkippedOperation.reason":         "Why it cannot be a tool.",
		"Probe.reached":                   "Whether anything answered at the address.",
		"Probe.status":                    "The status of the answer.",
		"Probe.problem":                   "What a person can do about it.",
		"Probe.server":                    "Of an MCP server that answered as one: its name and version, as it says.",
		"Probe.protocol":                  "Of an MCP server that answered as one: the revision of MCP that Gatehouse speaks with it.",
	}
	connectorWords = map[reflect.Type][]string{
		reflect.TypeFor[admin.ConnectorKind]():     texts(admin.ConnectorAPI, admin.ConnectorMCP),
		reflect.TypeFor[admin.ConnectorAuthKind](): texts(admin.ConnectorPublic, admin.ConnectorHeader, admin.ConnectorBasic, admin.ConnectorOAuth, admin.ConnectorCertificate, admin.ConnectorBrowser),
	}
)
