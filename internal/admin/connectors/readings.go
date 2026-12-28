package connectors

import (
	"context"
	"encoding/json"
	"strings"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/tools/connector"
)

// ReadTools asks the MCP server of a connector for its tools and keeps what can be chosen.
//
// The log hears of it before the server does, and no transaction waits for the answer. So the connector can change meanwhile. Then nothing is kept: the
// answer comes from an address, or was given for a credential, that the page of the connector does not show any more.
func (s *Service) ReadTools(ctx context.Context, p *core.Principal, slug string) (*admin.Import, error) {
	r, _, err := s.aim(ctx, p, slug, what{event: admin.EventImportCreate})
	if err != nil {
		return nil, err
	}
	if r.Kind != string(admin.ConnectorMCP) {
		return nil, core.Errorf(core.Conflict, "this connector leads to an HTTP API, which has no list of tools; import its OpenAPI document or write its operations by hand")
	}
	auth, err := authOf(r)
	if err != nil {
		return nil, err
	}
	leave, err := s.enterTest(p, r.ID)
	if err != nil {
		return nil, err
	}
	defer leave()
	try, revision, err := s.announce(ctx, p, slug, map[string]string{"for": admin.EventImportCreate}, s.asStored)
	if err != nil {
		return nil, err
	}
	offer, err := s.o.Runtime.ReadTools(ctx, try)
	if gone := ctx.Err(); gone != nil {
		return nil, gone
	}
	if err != nil {
		return nil, err
	}
	offered, skipped := ofServer(offer)
	return s.keep(ctx, p, slug, auth, &reading{
		title: offer.Server, sum: offer.Sum, bytes: offer.Bytes, offered: offered, skipped: skipped, from: try.ID, since: revision,
		detail: map[string]any{"protocol": clean(offer.Protocol, maxProtocol, false)}, tooLarge: "the tools of this server are too large together to be kept",
	})
}

func ofServer(offer *connector.Offer) (offered []found, skipped []admin.SkippedOperation) {
	for _, t := range offer.Tools {
		offered = append(offered, found{
			Slug: slugOf(t.Name), Title: t.Title, Description: t.Description, Remote: t.Name, Input: t.Input, Output: t.Output, Params: json.RawMessage(`{}`),
			Mutates: t.Mutates, Destructive: t.Destructive,
		})
	}
	for _, t := range offer.Skipped {
		skipped = append(skipped, admin.SkippedOperation{Remote: t.Name, Reason: t.Reason})
	}
	return offered, skipped
}

// slugOf makes the last part of the name of our tool from what the server calls it: "Search-Issues" becomes search_issues.
func slugOf(remote string) string {
	var b strings.Builder
	for _, word := range strings.FieldsFunc(strings.ToLower(remote), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
		if b.Len() > 0 {
			b.WriteByte('_')
		}
		b.WriteString(word)
	}
	s := b.String()
	if s == "" || s[0] <= '9' {
		s = strings.TrimSuffix("tool_"+s, "_")
	}
	return strings.TrimRight(s[:min(len(s), 35)], "_")
}
