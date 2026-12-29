package mcpserver

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"strings"
	"time"
	"uuid"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"example.com/gatehouse/internal/approvals"
	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
)

// confirmKey names our question in inputRequests and its answer in inputResponses.
const confirmKey = "confirm"

const (
	repeatCall   = " Repeat the same call with the same arguments after that."
	usedDecision = "The person's decision was already used for one call. Call the tool again to ask for a new one."
)

// ask answers a call that needs a decision. The record exists already: the invoker made it or found the open one, so asking
// again shows the same page.
//
// A client that can open links for the person gets the question as URL-mode elicitation and calls again by itself. Every other
// client gets a result with the link for the model to pass on. That is also the answer when somebody else has to approve, since
// that can take hours and the person at the client cannot do it.
func (s *Server) ask(ctx context.Context, p *core.Principal, req *mcp.CallToolRequest, args json.RawMessage, confirmed uuid.UUID, e *core.Error) (*mcp.CallToolResult, error) {
	if e.Decision == nil {
		s.log.ErrorContext(ctx, "a decision is needed, but there is no record", "tool", req.Params.Name)
		return nil, internalError()
	}
	id, err := uuid.Parse(e.Decision.ID)
	if err != nil {
		s.log.ErrorContext(ctx, "a decision has no valid id", "tool", req.Params.Name)
		return nil, internalError()
	}
	if confirmed != (uuid.UUID{}) {
		// The decision was there a moment ago: a retry on another replica took it. Asking the person again could make them confirm
		// the same thing twice, so the new record goes away and the model hears what happened.
		if id != confirmed {
			s.withdraw(ctx, p, named(req), id)
		}
		return failure(usedDecision), nil
	}
	if e.Decision.Mode != core.ConfirmUser {
		return failure("Somebody who may approve calls has to approve this one first: " + e.Decision.URL + "\n" + repeatCall[1:]), nil
	}
	link := failure("The person you work for has to confirm this call first. Ask them to open " + e.Decision.URL + "\n" + repeatCall[1:])
	if !opensLinks(req) {
		return link, nil
	}
	state, err := s.sealState(p, req.Params.Name, args, id)
	if err != nil {
		s.log.ErrorContext(ctx, "a requestState could not be sealed", "err", err)
		return link, nil
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{},
		InputRequests: mcp.InputRequestMap{confirmKey: &mcp.ElicitParams{
			Mode: "url", URL: e.Decision.URL,
			Message: "Please confirm the call of " + named(req) + ". The page shows exactly what will run.",
		}},
		RequestState: state,
	}, nil
}

// opensLinks reports whether the client declared URL-mode elicitation with this request. "elicitation": {} means forms only.
func opensLinks(req *mcp.CallToolRequest) bool {
	if !modern(req.ProtocolVersion()) {
		return false
	}
	c := req.ClientCapabilities()
	return c != nil && c.Elicitation != nil && c.Elicitation.URL != nil
}

// resume continues a call that asked for a confirmation. It returns the id of the approved record, which the caller must
// remove from s.claims, or an answer, or an error. With none of them the call goes on without a decision about it.
//
// The client's "accept" only says that it showed the link. The decision comes from the record, which the page wrote.
func (s *Server) resume(ctx context.Context, p *core.Principal, req *mcp.CallToolRequest, args json.RawMessage) (uuid.UUID, *mcp.CallToolResult, error) {
	var none uuid.UUID
	id, err := s.openState(p, req.Params.Name, args, req.Params.RequestState)
	if err != nil {
		return none, nil, err
	}
	if answer := req.Params.InputResponses[confirmKey]; answer != nil {
		r, ok := answer.(*mcp.ElicitResult)
		switch {
		case ok && r.Action == "accept":
		case ok && (r.Action == "decline" || r.Action == "cancel"):
			s.withdraw(ctx, p, named(req), id)
			return none, failure("The person did not confirm the call."), nil
		default: // not something that a person said, so the question stays open
			return none, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "the answer to " + confirmKey + " must have the action accept, decline or cancel"}
		}
	}

	// The client calls again right after it opened the page, so this waits for the person. The invoker has not seen the call yet,
	// and it takes none of the caller's running calls.
	if !s.waits.take(p.Key()) {
		return none, failure("This call still waits for the person's decision, like several others of yours." + repeatCall), nil
	}
	status, err := s.d.Approvals.Wait(ctx, p, id, s.d.Config.ConfirmWait)
	s.waits.free(p.Key())
	if ctx.Err() != nil {
		return none, nil, ctx.Err() // nobody is there any more: leave the decision for the next request
	}
	if core.Is(err, core.NotFound) {
		status, err = approvals.Expired, nil // cleaned up in the meantime
	}
	if err != nil {
		return none, nil, err
	}
	switch status {
	case approvals.Approved:
		if _, busy := s.claims.LoadOrStore(id, true); busy {
			return none, failure(usedDecision), nil
		}
		return id, nil, nil
	case approvals.Pending:
		if s.d.Config.ConfirmWait == 0 {
			return none, failure("This call still waits for the person's decision." + repeatCall), nil // the client would come back at once
		}
		// Only the state: the client comes back without asking the person a second time.
		return none, &mcp.CallToolResult{Content: []mcp.Content{}, RequestState: req.Params.RequestState}, nil
	case approvals.Denied:
		if err := s.d.Approvals.Refusal(ctx, p, id); errors.Is(err, approvals.ErrDenied) {
			return none, failure(explain(core.Public(err))), nil // with what the person wrote
		}
		return none, failure("A person denied this call."), nil
	case approvals.Used:
		return none, failure(usedDecision), nil
	case approvals.Covered: // the person has allowed the tool for a while in the meantime. The invoker decides, as if the call came for the first time
		return none, nil, nil
	case approvals.Withdrawn, approvals.Expired:
	}
	return none, failure("The question to the person was withdrawn or is too old. Call the tool again to ask once more."), nil
}

// withdraw ends a record that nobody waits for any more. If it fails the record expires by itself.
func (s *Server) withdraw(ctx context.Context, p *core.Principal, tool string, id uuid.UUID) {
	if err := s.d.Approvals.Withdraw(ctx, p, id); err != nil {
		s.log.WarnContext(ctx, "a pending decision could not be withdrawn", "id", id.String(), "err", err)
		return
	}
	err := s.d.Audit.Log(ctx, audit.Event{
		OccurredAt: s.d.Now(), Action: "approval.withdraw", Tool: tool, Resource: "approvals/" + id.String(),
		Decision: audit.Allow, Status: audit.OK,
	}.By(p))
	if err != nil {
		s.log.ErrorContext(ctx, "an event could not be recorded", "action", "approval.withdraw", "err", err)
	}
}

// The requestState goes through the client, which may do anything to it. It is sealed with AES-256-GCM, and everything it
// belongs to is additional data, so no comparison can be forgotten: another person, agent, tool or argument does not open it.
//
//	version (1) | length of the key id (1) | key id | nonce (12) | sealed: record id (16), expiry in Unix seconds (8)
const (
	stateVersion = 1
	maxState     = 1024
)

func errState() error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "the requestState does not belong to this call or has expired"}
}

func (s *Server) sealState(p *core.Principal, tool string, args json.RawMessage, id uuid.UUID) (string, error) {
	secrets, err := s.d.Keys.Secrets(keys.StateSeal)
	if err != nil {
		return "", err
	}
	if len(secrets) == 0 || len(secrets[0].ID) > 255 {
		return "", errors.New("no usable key")
	}
	digest, err := argumentDigest(args)
	if err != nil {
		return "", err
	}
	aead, err := newAEAD(secrets[0].Key)
	if err != nil {
		return "", err
	}
	header := append([]byte{stateVersion, byte(len(secrets[0].ID))}, secrets[0].ID...) //nolint:gosec // checked above
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)                                                                // never fails
	plain := binary.BigEndian.AppendUint64(id[:], uint64(s.d.Now().Add(StateLife).Unix())) //nolint:gosec // after 1970
	out := append(append([]byte{}, header...), nonce...)
	out = aead.Seal(out, nonce, plain, binding(header, p, tool, digest))
	return base64.RawURLEncoding.EncodeToString(out), nil
}

func (s *Server) openState(p *core.Principal, tool string, args json.RawMessage, sealed string) (uuid.UUID, error) {
	var none uuid.UUID
	if len(sealed) > maxState || strings.ContainsAny(sealed, "\r\n") { // the decoder would skip line breaks
		return none, errState()
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(sealed)
	if err != nil || len(b) < 2 || b[0] != stateVersion || len(b) < 2+int(b[1]) {
		return none, errState()
	}
	header, rest := b[:2+int(b[1])], b[2+int(b[1]):]
	secrets, err := s.d.Keys.Secrets(keys.StateSeal)
	if err != nil {
		return none, err
	}
	digest, err := argumentDigest(args)
	if err != nil {
		return none, errState()
	}
	for _, k := range secrets {
		if k.ID != string(header[2:]) {
			continue
		}
		aead, err := newAEAD(k.Key)
		if err != nil {
			return none, err
		}
		if len(rest) < aead.NonceSize() {
			return none, errState()
		}
		n := aead.NonceSize()
		plain, err := aead.Open(nil, rest[:n], rest[n:], binding(header, p, tool, digest))
		if err != nil || len(plain) != 24 {
			return none, errState()
		}
		if expires := int64(binary.BigEndian.Uint64(plain[16:])); s.d.Now().After(time.Unix(expires, 0)) { //nolint:gosec // we sealed it
			return none, errState()
		}
		return uuid.UUID(plain[:16]), nil
	}
	return none, errState()
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("a state_seal key must have 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// binding uses a separator that no part can contain: ids are UUIDs, and tool names that exist have no NUL.
func binding(header []byte, p *core.Principal, tool string, digest [sha256.Size]byte) []byte {
	b := append([]byte("gatehouse requestState\x00"), header...)
	b = append(b, "\x00"+p.Key()+"\x00"+tool+"\x00"...)
	return append(b, digest[:]...)
}

// argumentDigest does not depend on white space or the order of names, and it keeps numbers exactly as they were written: as
// float64, 9007199254740993 and 9007199254740992 would be the same.
func argumentDigest(args json.RawMessage) ([sha256.Size]byte, error) {
	v := jsontext.Value("{}")
	if len(args) > 0 {
		v = jsontext.Value(args).Clone()
	}
	if err := v.Canonicalize(jsontext.CanonicalizeRawInts(false), jsontext.CanonicalizeRawFloats(false)); err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(v), nil
}
