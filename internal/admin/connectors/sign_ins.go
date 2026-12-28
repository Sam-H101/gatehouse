package connectors

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"golang.org/x/net/publicsuffix"

	"example.com/gatehouse/internal/admin"
	"example.com/gatehouse/internal/admin/connectors/db"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/store"
	"example.com/gatehouse/internal/tools/connector"
)

// A person signs in at the MCP server of a connector in three steps. What one of them leaves for the next is an attempt: sealed, for the browser session in which it
// began, and to be used once. So nobody can send somebody else the end of a sign-in of their own, and what the person saw is what is used.

const (
	attemptLives = 10 * time.Minute
	keptAttempts = 5 // of a connector

	// finishWait bounds the last step, which goes on when the browser is gone: the code is used up by then, and tokens that arrive have to be kept or given back.
	finishWait = 45 * time.Second
	// patience is how long a person waits to hear whether the server has ended the access.
	patience = 2 * time.Second
)

var _ admin.ConnectorSignIns = (*Service)(nil)

var (
	errOnlyPeople = core.Errorf(core.Forbidden, "only a person can sign in at the server of a connector, on the pages of Gatehouse")
	errNoServer   = core.Errorf(core.Conflict, "this connector leads to an API, and people sign in with a browser at MCP servers only")
	errNoOffer    = core.Errorf(core.Conflict,
		"what the server said counts for ten minutes, once, and in the browser session where you asked for it; ask the server again").Because(admin.ErrLookAgain)
	errNoAttempt = core.Errorf(core.Conflict,
		"no sign-in waits for this answer: it counts for ten minutes, once, and in the browser session where it began; begin the sign-in again").Because(admin.ErrLookAgain)
	errChanged = core.Errorf(core.Conflict,
		"somebody has changed the connector, or has signed in or out there, in the meantime; begin the sign-in again").Because(admin.ErrLookAgain)
	errNobody = core.Errorf(core.NotFound, "nobody is signed in at the server of this connector")
)

// Steps of an attempt.
const (
	stepFound = "found" // the person reads what the server said
	stepBegun = "begun" // the person is at the server
)

// attempt is what is sealed. Nothing outside of it decides anything, so it repeats what the row has in the clear.
type attempt struct {
	Step      string         `json:"step"`
	Person    uuid.UUID      `json:"person"`
	Connector uuid.UUID      `json:"connector"`
	Slug      string         `json:"slug"`
	Until     time.Time      `json:"until"` // for people. The row has what counts
	Revision  int32          `json:"revision"`
	Place     string         `json:"place"`             // see placeOf
	Replaces  uuid.UUID      `json:"replaces,omitzero"` // the sign-in that was there
	Way       *connector.Way `json:"way,omitzero"`      // for stepFound
	Begun     jsontext.Value `json:"begun,omitzero"`    // for stepBegun: a connector.Begun
}

// fits reports whether the connector is as it was when the attempt began. Every change that we make raises the revision. The rest is for a change that somebody
// made in the database.
func (a *attempt) fits(now *db.ConnectorsRow) bool {
	return a.Connector == now.ID && a.Revision == now.Revision && a.Replaces == value(now.SignInID) && a.Place == placeOf(rowSettings(now))
}

// rowSettings are those that decide where the tokens of a person go. The way to sign in is left out: this has to work for a connector whose own cannot be read.
func rowSettings(r *db.ConnectorsRow) *connector.Settings {
	return &connector.Settings{
		ID: r.ID, Project: r.ProjectID, Slug: r.Slug, Name: r.Name, Kind: r.Kind, BaseURL: r.BaseUrl, CA: value(r.CaPem), Networks: r.AllowNetworks,
		Auth: connector.Auth{Kind: connector.Browser}, SignIn: value(r.SignInID),
	}
}

// openly is the use of a connector that asks how a person can sign in. It takes no credential, so one that does not open is no obstacle.
func openly(_ context.Context, _ *db.Queries, now *db.ConnectorsRow) (*connector.Settings, error) {
	return rowSettings(now), nil
}

func placeOf(s *connector.Settings) string {
	networks := make([]string, 0, len(s.Networks))
	for _, n := range s.Networks {
		networks = append(networks, n.String())
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{s.ID.String(), s.BaseURL, strings.Join(networks, " "), s.CA}, "\n")))
	return hex.EncodeToString(sum[:])
}

// attemptID finds an attempt. With the session in it, the value counts nowhere else.
func attemptID(p *core.Principal, value string) []byte {
	session := p.CredentialID
	sum := sha256.Sum256(slices.Concat([]byte("gatehouse connector sign-in 1\n"), session[:], []byte(value)))
	return sum[:]
}

// seal prepares an attempt. The value is all that the browser gets.
func (s *Service) seal(ctx context.Context, p *core.Principal, a *attempt) (value string, row *db.KeepAttemptParams, err error) {
	value = rand.Text()
	hash := attemptID(p, value)
	b, err := json.Marshal(a)
	if err != nil {
		return "", nil, fmt.Errorf("a sign-in that begins: %w", err)
	}
	sealed, err := s.o.Box.Seal(ctx, connector.AttemptLabel(hash), b)
	if err != nil {
		return "", nil, fmt.Errorf("seal a sign-in that begins: %w", err)
	}
	return value, &db.KeepAttemptParams{IDHash: hash, ConnectorID: a.Connector, Sealed: sealed, Life: attemptLives.Seconds()}, nil
}

func keepAttempt(ctx context.Context, q *db.Queries, row *db.KeepAttemptParams) error {
	if err := q.KeepAttempt(ctx, *row); err != nil {
		return fmt.Errorf("store a sign-in that begins: %w", err)
	}
	if err := q.TrimAttempts(ctx, db.TrimAttemptsParams{ConnectorID: row.ConnectorID, Keep: keptAttempts}); err != nil {
		return fmt.Errorf("remove old attempts to sign in: %w", err)
	}
	return nil
}

// unseal reads an attempt of this person at one step. It is false for a row that was changed, moved or meant for something else.
func (s *Service) unseal(ctx context.Context, p *core.Principal, hash, sealed []byte, step string) (*attempt, bool) {
	b, err := s.o.Box.Open(ctx, connector.AttemptLabel(hash), sealed)
	if err != nil {
		return nil, false
	}
	var a attempt
	if json.Unmarshal(b, &a) != nil || a.Step != step || a.Person != p.UserID {
		return nil, false
	}
	return &a, true
}

// redirect is the address where people come back from the authorization server with this name.
func (s *Service) redirect(issuer string) string {
	sum := sha256.Sum256([]byte(issuer))
	return s.o.PublicURL + admin.ConnectorCallback + hex.EncodeToString(sum[:16])
}

// atBrowser refuses everything but a person in a browser session. The guard does not: a token has no sign-in that could be too old, so it passes there.
func atBrowser(p *core.Principal) error {
	switch {
	case p == nil:
		return core.Errorf(core.Unauthenticated, "authentication is required")
	case p.Credential != core.Session || !p.HasUser() || p.HasAgent() || p.CredentialID == uuid.UUID{}:
		return errOnlyPeople
	}
	return nil
}

// refuse has the log hear of an attempt that comes to nothing.
func (s *Service) refuse(ctx context.Context, p *core.Principal, c admin.Change, why error) error {
	return s.guard.Change(ctx, p, c, func(context.Context, pgx.Tx) (any, error) { return nil, why })
}

// personal is aim for the steps that need a person at a browser and a connector that they can sign in at. Only one that reads is routine.
func (s *Service) personal(ctx context.Context, p *core.Principal, slug, step string, routine bool) (*db.ConnectorsRow, error) {
	r, c, err := s.aim(ctx, p, slug, what{event: admin.EventConnectorSignIn, detail: map[string]string{"step": step}, routine: routine})
	if err != nil {
		return nil, err
	}
	if err := atBrowser(p); err != nil {
		return nil, s.refuse(ctx, p, c, err)
	}
	if r.Kind != string(admin.ConnectorMCP) {
		return nil, errNoServer
	}
	if s.o.PublicURL == "" {
		return nil, core.Errorf(core.Conflict, "this installation does not know its own address (public_url), so nobody could come back to it")
	}
	return r, nil
}

// ---- What the server offers ----

// hosts are those of a sign-in that a person has to know: every one that the server named, and its own.
type hosts struct {
	Receives string   `json:"receives"`
	SignsIn  string   `json:"signs_in"`
	Renews   string   `json:"renews"`
	Also     []string `json:"also,omitempty"` // where Gatehouse registers itself and ends the access, when these are none of the three
}

func hostsOf(baseURL string, w *connector.Way) (h hosts, err error) {
	all := make([]string, 0, 5)
	for _, address := range []string{baseURL, w.Authorization, w.Token, w.Registration, w.Revocation} {
		u, err := url.Parse(address)
		if err != nil {
			return h, errors.New("an address that was checked before cannot be read")
		}
		all = append(all, strings.ToLower(u.Host))
	}
	h.Receives, h.SignsIn, h.Renews = all[0], all[1], all[2]
	for i, name := range all[3:] {
		if name != "" && !slices.Contains(all[:3+i], name) {
			h.Also = append(h.Also, name)
		}
	}
	return h, nil
}

// apart reports whether these hosts can belong to different owners. A server can name the genuine sign-in of somebody else, and gets the access to it when
// the person does not look closely.
func (h *hosts) apart() bool {
	return slices.ContainsFunc(append([]string{h.SignsIn, h.Renews}, h.Also...), func(name string) bool { return site(name) != site(h.Receives) })
}

// site is what one owner has: example.com for mcp.example.com. An address in numbers and a name without a dot are sites of their own.
func site(host string) string {
	name := (&url.URL{Host: host}).Hostname()
	name = strings.TrimSuffix(name, ".")
	if _, err := netip.ParseAddr(name); err == nil || !strings.Contains(name, ".") {
		return name
	}
	if s, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return s
	}
	return name // it is a public suffix itself
}

// Look implements admin.ConnectorSignIns.
func (s *Service) Look(ctx context.Context, p *core.Principal, slug string) (*admin.SignInOffer, error) {
	r, err := s.personal(ctx, p, slug, "look", false)
	if err != nil {
		return nil, err
	}
	leave, err := s.enterTest(p, r.ID)
	if err != nil {
		return nil, err
	}
	defer leave()
	try, revision, err := s.announce(ctx, p, slug, map[string]string{"for": admin.EventConnectorSignIn}, openly)
	if err != nil {
		return nil, err
	}
	if revision != r.Revision {
		return nil, stale
	}
	way, err := s.o.Runtime.FindSignIn(ctx, try)
	if gone := ctx.Err(); gone != nil {
		return nil, gone
	}
	if err != nil {
		return nil, err
	}
	a := &attempt{
		Step: stepFound, Person: p.UserID, Connector: r.ID, Slug: r.Slug, Until: s.now().Add(attemptLives), Revision: revision, Place: placeOf(try),
		Replaces: value(r.SignInID), Way: way,
	}
	ticket, row, err := s.seal(ctx, p, a)
	if err != nil {
		return nil, err
	}
	out, err := s.offer(ctx, r, a, ticket)
	if err != nil {
		return nil, err
	}
	// The log has the test that asked the server. What it answered changes nothing here, so this is no change of its own.
	if err := store.Tx(ctx, s.guard.Pool, func(tx pgx.Tx) error { return keepAttempt(ctx, db.New(tx), row) }); err != nil {
		return nil, err
	}
	return out, nil
}

// Offer implements admin.ConnectorSignIns.
func (s *Service) Offer(ctx context.Context, p *core.Principal, slug, ticket string) (*admin.SignInOffer, error) {
	r, err := s.personal(ctx, p, slug, "look", true)
	if err != nil {
		return nil, err
	}
	a, _, err := s.found(ctx, p, r, ticket)
	if err != nil {
		return nil, err
	}
	return s.offer(ctx, r, a, ticket)
}

// found reads what a server offered, without using it up.
func (s *Service) found(ctx context.Context, p *core.Principal, r *db.ConnectorsRow, ticket string) (a *attempt, hash []byte, err error) {
	hash = attemptID(p, ticket)
	sealed, err := s.q.Attempt(ctx, hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, errNoOffer
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read what a server offered: %w", err)
	}
	a, ok := s.unseal(ctx, p, hash, sealed, stepFound)
	switch {
	case !ok || a.Way == nil:
		return nil, nil, errNoOffer
	case !a.fits(r):
		return nil, nil, errChanged
	}
	return a, hash, nil
}

// offer is what the person sees of an attempt.
func (s *Service) offer(ctx context.Context, r *db.ConnectorsRow, a *attempt, ticket string) (*admin.SignInOffer, error) {
	way := a.Way
	h, err := hostsOf(r.BaseUrl, way)
	if err != nil {
		return nil, err
	}
	out := &admin.SignInOffer{
		Ticket: ticket, ExpiresAt: a.Until, Project: admin.Ref{ID: r.ProjectID, Slug: r.ProjectSlug, Name: r.ProjectName}, Receives: h.Receives, SignsIn: h.SignsIn,
		Renews: h.Renews, Also: h.Also, MustType: h.apart(), Issuer: way.Issuer, Lasting: way.Lasting, Registers: way.Registers(), Redirect: s.redirect(way.Issuer),
	}
	if way.Resource != "" && strings.TrimSuffix(way.Resource, "/") != strings.TrimSuffix(r.BaseUrl, "/") {
		out.Resource = way.Resource
	}
	for _, name := range way.Rights {
		out.Rights = append(out.Rights, admin.OfferedRight{Name: name, Ticked: len(r.SignInAsked) == 0 || slices.Contains(r.SignInAsked, name)})
	}
	for _, name := range r.SignInAsked {
		if name != connector.Lasting && !slices.Contains(way.Rights, name) {
			out.Others = append(out.Others, name)
		}
	}
	client, err := s.entered(ctx, r, way)
	if err != nil {
		return nil, err
	}
	if client != nil {
		out.ClientID, out.HasSecret = client.ID, !client.Secret.Empty()
	}
	return out, nil
}

// entered returns the client that a person entered for the sign-in that is there. It counts for the same authorization server only: its secret must not go to
// another one that the MCP server names today.
func (s *Service) entered(ctx context.Context, r *db.ConnectorsRow, w *connector.Way) (*connector.Client, error) {
	if r.SignInID == nil {
		return nil, nil
	}
	row, err := s.q.SignIn(ctx, r.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read a sign-in: %w", err)
	}
	g, err := connector.OpenGrant(ctx, s.o.Box, r.ID, row.ID, row.Sealed)
	if err != nil || !g.Client.ByHand || g.Issuer != w.Issuer || g.Token != w.Token || g.Redirect != s.redirect(w.Issuer) {
		return nil, nil //nolint:nilerr // what does not open cannot be offered, and a new sign-in is the way out of that
	}
	return &g.Client, nil
}

// ---- Going there ----

// Begin implements admin.ConnectorSignIns.
func (s *Service) Begin(ctx context.Context, p *core.Principal, slug string, c admin.SignInChoice) (address string, err error) {
	r, err := s.personal(ctx, p, slug, "begin", false)
	if err != nil {
		return "", err
	}
	a, ticket, err := s.found(ctx, p, r, c.Ticket) // it is used up at the end, so that a wrong entry is no reason to ask the server again
	if err != nil {
		return "", err
	}
	h, err := hostsOf(r.BaseUrl, a.Way)
	if err != nil {
		return "", err
	}
	if h.apart() && !strings.EqualFold(strings.TrimSpace(c.Host), h.Receives) {
		return "", invalid("host", "enter the name of the server that gets the access: %s", h.Receives)
	}
	asked, err := rights(a.Way, &c)
	if err != nil {
		return "", err
	}
	client, err := s.client(ctx, p, r, a, &c, asked)
	if err != nil {
		return "", err
	}

	begun := connector.Begin(a.Way, client, s.redirect(a.Way.Issuer), asked)
	next := *a
	next.Step, next.Way = stepBegun, nil
	if next.Begun, err = begun.Reveal(); err != nil {
		return "", errors.New("a sign-in that begins cannot be written")
	}
	state, row, err := s.seal(ctx, p, &next)
	if err != nil {
		return "", err
	}
	detail := struct {
		Step string `json:"step"`
		hosts
		Issuer string   `json:"issuer"`
		Asked  []string `json:"asked"`
		Client string   `json:"client"`
	}{"begin", h, a.Way.Issuer, asked, "registered"}
	if client.ByHand {
		detail.Client = "entered"
	}
	w := what{event: admin.EventConnectorSignIn, detail: detail}
	if err := s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		if !a.fits(now) {
			return nil, errChanged
		}
		if _, err := q.TakeAttempt(ctx, ticket); errors.Is(err, pgx.ErrNoRows) {
			return nil, errNoOffer
		} else if err != nil {
			return nil, fmt.Errorf("use what a server offered: %w", err)
		}
		return nil, keepAttempt(ctx, q, row)
	}); err != nil {
		return "", err
	}
	return begun.Address(state), nil
}

const mostRights = 50

// rights puts together what is asked for. What was ticked has to be on offer, so that a form that somebody else made asks for nothing that the page does not show.
func rights(w *connector.Way, c *admin.SignInChoice) ([]string, error) {
	asked := []string{}
	for _, name := range c.Rights {
		if !slices.Contains(w.Rights, name) {
			return nil, invalid("rights", "has something that the server does not offer")
		}
		if !slices.Contains(asked, name) {
			asked = append(asked, name)
		}
	}
	for name := range strings.FieldsSeq(c.Others) {
		if !connector.ValidRight(name) {
			return nil, invalid("others", "has to be a list of names as the server uses them, with blanks between them")
		}
		if !slices.Contains(asked, name) {
			asked = append(asked, name)
		}
	}
	if len(asked) == 0 && len(w.Rights) > 0 { // a server that is asked for nothing decides by itself, and that can be everything
		return nil, invalid("rights", "choose at least one")
	}
	if len(asked) > mostRights {
		return nil, invalid("others", "is too long: %d rights can be asked for together", mostRights)
	}
	if w.Lasting && !slices.Contains(asked, connector.Lasting) {
		asked = append(asked, connector.Lasting)
	}
	return asked, nil
}

// client is what the person entered, or else a new registration.
func (s *Service) client(ctx context.Context, p *core.Principal, r *db.ConnectorsRow, a *attempt, c *admin.SignInChoice, asked []string) (*connector.Client, error) {
	entered := c.ClientSecret != nil && c.ClientSecret.Reveal() != ""
	if id := strings.TrimSpace(c.ClientID); id != "" {
		var secret connector.Credential
		switch {
		case entered:
			secret = connector.NewCredential(c.ClientSecret.Reveal())
		case c.KeepSecret:
			old, err := s.entered(ctx, r, a.Way)
			if err != nil {
				return nil, err
			}
			if old == nil || old.ID != id {
				return nil, invalid("client_secret", "enter the secret again: the stored one was given for another client ID or another server")
			}
			secret = old.Secret
		}
		return a.Way.ByHand(id, secret)
	}
	switch {
	case entered:
		return nil, invalid("client_id", "is missing: a secret belongs to one")
	case !a.Way.Registers():
		return nil, invalid("client_id", "is needed: the server does not let Gatehouse register itself, so ask its owners for one")
	}
	leave, err := s.enterTest(p, r.ID)
	if err != nil {
		return nil, err
	}
	defer leave()
	try, revision, err := s.announce(ctx, p, r.Slug, map[string]string{"for": admin.EventConnectorSignIn}, openly)
	if err != nil {
		return nil, err
	}
	if revision != a.Revision || placeOf(try) != a.Place {
		return nil, errChanged
	}
	client, err := s.o.Runtime.Register(ctx, try, a.Way, s.redirect(a.Way.Issuer), asked)
	if errors.Is(err, connector.ErrNotRegistered) {
		return nil, invalid("client_id", "%s, and enter it here", core.Public(err).Message).Because(errors.Join(admin.ErrNotRegistered, err))
	}
	return client, err
}

// ---- Coming back ----

// Finish implements admin.ConnectorSignIns.
func (s *Service) Finish(ctx context.Context, p *core.Principal, key string, query url.Values) (slug string, done *admin.SignedIn, err error) {
	if err := atBrowser(p); err != nil {
		return "", nil, err
	}
	if len(query["state"]) != 1 {
		return "", nil, errNoAttempt
	}
	// From here on the attempt is gone, whatever comes of it. An answer in the wrong session finds none, and so uses none up.
	hash := attemptID(p, query.Get("state"))
	sealed, err := s.q.TakeAttempt(ctx, hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, errNoAttempt
	}
	if err != nil {
		return "", nil, fmt.Errorf("read a sign-in that began: %w", err)
	}
	a, ok := s.unseal(ctx, p, hash, sealed, stepBegun)
	if !ok {
		return "", nil, errNoAttempt
	}
	begun, err := connector.ParseBegun(a.Begun)
	if err != nil {
		return "", nil, err
	}

	// The attempt is the proof of a fresh sign-in at Gatehouse, minutes ago and in this session. Asking for another one would make a new session, in which this answer
	// does not count any more. The right is asked for again.
	w := what{event: admin.EventConnectorSignIn, detail: map[string]any{"step": "finish", "issuer": begun.Way.Issuer, "asked": begun.Asked}, routine: true}
	r, c, err := s.aim(ctx, p, a.Slug, w)
	if core.Is(err, core.NotFound) {
		return "", nil, err
	}
	if err != nil {
		return a.Slug, nil, err
	}
	code, err := "", error(nil)
	if begun.Redirect != s.o.PublicURL+admin.ConnectorCallback+key {
		err = core.Errorf(core.Upstream, "the answer came back to the address of another server, so Gatehouse does not use it; begin the sign-in again")
	} else if code, err = begun.Answer(query); errors.Is(err, connector.ErrDeclined) {
		err = core.Errorf(core.Upstream, "%s", core.Public(err).Message).Because(admin.ErrSignInDeclined)
	}
	if err == nil && !a.fits(r) {
		err = errChanged
	}
	if err != nil {
		return a.Slug, nil, s.refuse(ctx, p, c, err)
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishWait)
	defer cancel()
	try := rowSettings(r)
	got, err := s.o.Runtime.Exchange(ctx, try, begun, code)
	if err != nil {
		return a.Slug, nil, s.refuse(ctx, p, c, err)
	}
	done, err = s.replace(ctx, p, a, begun, got, w)
	if err != nil {
		if !errors.Is(err, store.ErrUnknown) { // then they can be in use already
			s.giveBack(ctx, try, got.Grant)
		}
		return a.Slug, nil, err
	}
	return a.Slug, done, nil
}

// giveBack has the server end an access that is not kept. It does so only when the sign-in that is there now cannot end with it, see connector.Grant.SameClient.
// Otherwise the access stays until it runs out: nobody has it any more.
func (s *Service) giveBack(ctx context.Context, at *connector.Settings, g *connector.Grant) {
	switch row, err := s.q.SignIn(ctx, at.ID); {
	case errors.Is(err, pgx.ErrNoRows), err == nil && row.Ended:
	case err != nil:
		return
	default:
		now, err := connector.OpenGrant(ctx, s.o.Box, at.ID, row.ID, row.Sealed)
		if err != nil || now.SameClient(g) {
			return
		}
	}
	s.o.Runtime.RevokeSoon(ctx, at, g)
}

// replace puts a new sign-in into the place of the one that was there, or of a credential that somebody had entered.
func (s *Service) replace(ctx context.Context, p *core.Principal, a *attempt, b *connector.Begun, got *connector.Received, w what) (*admin.SignedIn, error) {
	id := uuid.NewV7()
	sealed, err := got.Grant.Seal(ctx, s.o.Box, id)
	if err != nil {
		return nil, fmt.Errorf("seal a sign-in: %w", err)
	}
	now := s.now()
	done, ends := &admin.SignedIn{Rights: got.Rights, Said: got.Said, Renewable: got.Lasts()}, got.Ends(now)
	if ends > 0 {
		done.EndsAt = now.Add(ends)
	}
	for _, name := range b.Asked {
		if name != connector.Lasting && !slices.Contains(got.Rights, name) { // whether that one was given shows in EndsAt
			done.Missing = append(done.Missing, name)
		}
	}
	var old *forgotten
	if err := s.change(ctx, p, a.Slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (any, error) {
		if !a.fits(now) {
			return nil, errChanged
		}
		var err error
		if old, err = forget(ctx, q, now); err != nil {
			return nil, err
		}
		if err := q.InsertSignIn(ctx, db.InsertSignInParams{
			ConnectorID: now.ID, ID: id, Sealed: sealed, Issuer: b.Way.Issuer, Scopes: list(got.Rights), Asked: list(b.Asked), Life: seconds(got.Life), Ends: seconds(ends),
			Renewable: done.Renewable, SignedInBy: person(p),
		}); err != nil {
			return nil, fmt.Errorf("store a sign-in: %w", err)
		}
		if err := q.MarkConnector(ctx, db.MarkConnectorParams{UpdatedBy: person(p), ID: now.ID}); err != nil {
			return nil, fmt.Errorf("mark a connector: %w", err)
		}
		out := map[string]any{"sign_in": id, "rights": got.Rights, "rights_said": got.Said, "replaced": old != nil}
		return out, useBrowser(ctx, q, now, out)
	}); err != nil {
		return nil, err
	}
	if g := s.grantOf(ctx, old); g != nil && !g.SameClient(got.Grant) {
		s.o.Runtime.RevokeSoon(ctx, old.settings, g)
	}
	return done, nil
}

// useBrowser makes the sign-in of a person the way of the connector, if it had another one until now, and says so in the log. What was entered for that one has no
// use any more.
func useBrowser(ctx context.Context, q *db.Queries, now *db.ConnectorsRow, log map[string]any) error {
	was, err := authOf(now)
	if err != nil {
		was = &admin.ConnectorAuth{} // one that cannot be read is replaced like any other
	}
	if was.Kind == admin.ConnectorBrowser {
		return nil
	}
	auth, err := json.Marshal(admin.ConnectorAuth{Kind: admin.ConnectorBrowser})
	if err != nil {
		return fmt.Errorf("the way to sign in: %w", err)
	}
	if err := q.UseBrowser(ctx, db.UseBrowserParams{Auth: auth, ID: now.ID}); err != nil {
		return fmt.Errorf("change the way to sign in: %w", err)
	}
	log["auth_before"] = was.Kind
	if now.SecretID != nil {
		if err := q.DeleteSecret(ctx, *now.SecretID); err != nil {
			return fmt.Errorf("forget a credential: %w", err)
		}
		log["credential"] = "forgotten"
	}
	return nil
}

func list(s []string) []string { return append([]string{}, s...) } // never NULL

func seconds(d time.Duration) *float64 {
	if d <= 0 {
		return nil
	}
	return new(d.Seconds())
}

// ---- Leaving ----

// forgotten is a sign-in that was taken out of the database. When that is committed, the access can end at the server as well.
type forgotten struct {
	settings *connector.Settings // the connector as it was: the tokens go nowhere else
	id       uuid.UUID
	sealed   []byte
	issuer   string
}

// forget removes the sign-in of a connector, if there is one.
func forget(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (*forgotten, error) {
	row, err := q.ForgetSignIn(ctx, now.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("forget a sign-in: %w", err)
	}
	return &forgotten{rowSettings(now), row.ID, row.Sealed, value(now.SignInIssuer)}, nil
}

// grantOf opens a sign-in that was forgotten. There is nothing in one that came from a backup, and nothing to do about one that does not open.
func (s *Service) grantOf(ctx context.Context, f *forgotten) *connector.Grant {
	if f == nil || len(f.sealed) == 0 {
		return nil
	}
	g, err := connector.OpenGrant(ctx, s.o.Box, f.settings.ID, f.id, f.sealed)
	if err != nil {
		return nil
	}
	return g
}

// revoke has the server end the access of a sign-in that is forgotten here. It is nil when that cannot even be tried.
func (s *Service) revoke(ctx context.Context, f *forgotten) <-chan error {
	g := s.grantOf(ctx, f)
	if g == nil {
		return nil
	}
	return s.o.Runtime.RevokeSoon(ctx, f.settings, g)
}

// SignOut implements admin.ConnectorSignIns.
func (s *Service) SignOut(ctx context.Context, p *core.Principal, slug string) (*admin.SignedOut, error) {
	var gone *forgotten
	w := what{event: admin.EventConnectorSignOut, routine: true}
	if err := s.change(ctx, p, slug, w, func(ctx context.Context, q *db.Queries, now *db.ConnectorsRow) (_ any, err error) {
		if gone, err = forget(ctx, q, now); err != nil {
			return nil, err
		}
		if gone == nil {
			return nil, errNobody
		}
		if err := q.MarkConnector(ctx, db.MarkConnectorParams{UpdatedBy: person(p), ID: now.ID}); err != nil {
			return nil, fmt.Errorf("mark a connector: %w", err)
		}
		return map[string]any{"sign_in": gone.id, "issuer": gone.issuer}, nil
	}); err != nil {
		return nil, err
	}
	out := &admin.SignedOut{Access: admin.AccessUnconfirmed}
	if u, err := url.Parse(gone.issuer); err == nil {
		out.Host = u.Host
	}
	answer := s.revoke(ctx, gone)
	if answer == nil {
		return out, nil
	}
	timer := time.NewTimer(patience)
	defer timer.Stop()
	select {
	case err := <-answer:
		if err == nil {
			out.Access = admin.AccessEnded
		} else if errors.Is(err, connector.ErrNoRevocation) {
			out.Access = admin.AccessStays
		}
	case <-timer.C:
	case <-ctx.Done():
	}
	return out, nil
}

// signIn is what the pages show of a sign-in.
func signIn(r *db.ConnectorsRow) *admin.ConnectorSignIn {
	if r.SignInID == nil {
		return nil
	}
	out := &admin.ConnectorSignIn{
		State: admin.SignInActive, Issuer: value(r.SignInIssuer), Scopes: r.SignInScopes, Asked: r.SignInAsked, SignedInBy: ref(r.SignedInBy, r.SignedInByName),
		SignedInAt: value(r.SignedInAt), RefreshedAt: value(r.RefreshedAt), EndsAt: value(r.SignInEndsAt), Renewable: value(r.SignInRenewable), EndedReason: r.SignInEnded,
		PersonDisabled: r.SignedInByDisabled,
	}
	if out.EndedReason != "" {
		out.State, out.EndedAt = admin.SignInEnded, value(r.SignInEndedAt)
		if out.EndedReason == admin.SignInExpired {
			out.EndedAt = out.EndsAt
		}
	}
	return out
}
