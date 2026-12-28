package connector

import (
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"
	"uuid"

	"example.com/gatehouse/internal/audit"
)

const (
	leastLife = time.Minute // a server that gives shorter ones would have us ask for nearly every call

	// Renewing begins in the background this long before the end, or a third of the life, and calls wait for it only when even less is left. So all the calls at
	// the moment when a token ends do not stand still together.
	renewEarly = 5 * time.Minute
	renewLate  = 30 * time.Second

	// One gateway holds the right to renew for longer than it needs: the request takes up to tokenWait, and storing up to storeWait.
	renewLease = 45 * time.Second
	storeWait  = 20 * time.Second
	storeTry   = 5 * time.Second
	lastStore  = 5 * time.Second // while the process ends

	lookEvery = 250 * time.Millisecond // while another gateway renews; up to twice that
	longRest  = 5 * time.Minute        // after failures. The first rest is tokenRest

	// refusedAge: a server that refuses a younger token refuses the account or the call, and another token would not help.
	refusedAge = time.Minute

	// refusedRest: a new token that is refused as well says that the refusals are not about the token, or that the server did not know it yet. After this time a
	// refusal counts again, because at a server that never says how long a token lives, it is the only sign of the end.
	refusedRest = 15 * time.Minute
)

// person is the signer for the sign-in of a person. Its tokens are in the database, where all gateways share them, because many servers take each refresh token
// once and end the whole sign-in when one comes twice. So one gateway at a time renews them, and the new ones are stored before anybody uses them.
//
// There can be several of these for one sign-in, in this process as well: a test of the connector has its own. The database makes that safe.
type person struct {
	r *Runtime
	s *Settings

	mu     sync.Mutex // whoever has it must not take the one of Runtime
	now    *held      // nil: nothing was read yet
	flight *flight    // nil: none is on its way
	over   error      // every call fails with it, until the policy brings something new

	// After a failure, nobody asks again before rest.
	rest     time.Time
	resting  *errMoment
	failures int // with the tokens that are here

	unsaved *unsaved // only for the flight
}

// held is one generation of the tokens. Only the times and the marks of one change, with the lock of person.
type held struct {
	generation int64
	grant      *Grant
	mask       *masker
	since      time.Time // when the token was given
	early      time.Time // from then on it is renewed in the background. Zero: never ahead of time
	late       time.Time // from then on calls wait for the next one
	end        time.Time // zero: not known
	useless    bool      // a server has refused it right after it was renewed because of a refusal, see refusedRest
	looked     time.Time // when the database was asked for the last time because of a refusal
}

func (h *held) good(now time.Time) bool { return h != nil && (h.end.IsZero() || now.Before(h.end)) }

func reached(now, limit time.Time) bool { return !limit.IsZero() && !now.Before(limit) }

// flight is one look at what is stored, with a renewal when it is time. It goes on when the call that began it is given up, because the refresh token may be used
// up by then.
type flight struct {
	done chan struct{}
	err  error // after done
}

// unsaved are tokens that a server gave and that the database has not confirmed.
type unsaved struct {
	generation int64 // that they replace
	grant      *Grant
	rights     []string
	life       time.Duration
	at         time.Time
}

// errMoment: the sign-in cannot be used at this moment, and nothing was sent to the server. So it says nothing about the server either.
type errMoment struct {
	text string // goes on after "the sign-in of this connector "
	wait time.Duration
	err  error // for the log
}

func (e *errMoment) Error() string {
	if e.err == nil {
		return "the sign-in " + e.text
	}
	return "the sign-in " + e.text + ": " + e.err.Error()
}
func (e *errMoment) Unwrap() error { return e.err }

// Why a sign-in does not work until a person signs in again.
var (
	errNobody   = &errSignIn{"nobody has signed in", nil, errRefusedSignIn}
	errOver     = &errSignIn{"the sign-in has ended", nil, errRefusedSignIn}
	errReplaced = &errSignIn{"somebody has just signed out or signed in again", nil, errRefusedSignIn}
	errRunOut   = &errSignIn{"the access has run out, and the server gave no way to renew it", nil, errRefusedSignIn}
	errMoved    = &errSignIn{"the sign-in was given for other settings than the connector has now", nil, errRefusedSignIn}
	errSealed   = &errSignIn{"the stored sign-in cannot be opened with the keys of this installation", nil, errRefusedSignIn}
)

func newPerson(r *Runtime, s *Settings) *person {
	p := &person{r: r, s: s}
	if s.SignIn == (uuid.UUID{}) {
		p.over = errNobody
	}
	return p
}

func (p *person) sign(ctx context.Context, r *http.Request) (*masker, error) {
	h, err := p.token(ctx)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+h.grant.Access.reveal())
	return h.mask, nil
}

// token returns one that can be used now, and waits for it when there is none.
func (p *person) token(ctx context.Context) (*held, error) {
	for {
		p.mu.Lock()
		now, h := p.r.o.Now(), p.now
		good, resting := h.good(now), now.Before(p.rest)
		switch {
		case p.over != nil:
			p.mu.Unlock()
			return nil, p.over
		case good && !reached(now, h.early), good && resting:
			p.mu.Unlock()
			return h, nil
		case good && !reached(now, h.late):
			p.fly(false) //nolint:contextcheck // whoever goes away does not end the renewal: the refresh token is used up by then
			p.mu.Unlock()
			return h, nil
		case !good && h != nil && !h.grant.renewable():
			p.mu.Unlock()
			return nil, p.lose(errRunOut)
		case resting:
			defer p.mu.Unlock()
			return nil, p.waiting(now)
		}
		f := p.fly(false) //nolint:contextcheck // see above
		p.mu.Unlock()
		if err := f.wait(ctx); err != nil {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.over != nil || ctx.Err() != nil || !p.now.good(p.r.o.Now()) {
				return nil, err
			}
			return p.now, nil // whoever renews it is away, and the old one still counts
		}
	}
}

func (f *flight) wait(ctx context.Context) error {
	select {
	case <-f.done:
		return f.err
	case <-ctx.Done():
		return &errMoment{"is being renewed", time.Second, ctx.Err()}
	}
}

// refused hears of a 401. The token can have been replaced since, here or by another gateway, and a server can take one back before its end. So the database is
// asked first, and only for an older token the authorization server. Whatever comes, one token leads to one renewal at most: otherwise a tool that always
// answers 401 would use up a refresh token with each call. All who hear of a refusal while that is on its way wait for it.
func (p *person) refused(ctx context.Context, used *masker, said *challenge) (bool, error) {
	if said.insufficient() {
		return false, nil
	}
	p.mu.Lock()
	now, h := p.r.o.Now(), p.now
	switch {
	case p.over != nil || h == nil:
		p.mu.Unlock()
		return false, nil
	case h.mask != used:
		p.mu.Unlock()
		return true, nil
	case h.useless && now.Sub(h.since) < refusedRest:
		p.mu.Unlock()
		return false, nil
	case now.Before(p.rest):
		defer p.mu.Unlock()
		return false, p.waiting(now)
	case p.flight == nil && now.Sub(h.looked).Abs() < tokenRest:
		p.mu.Unlock()
		return false, nil
	}
	h.looked = now
	f := p.fly(true) //nolint:contextcheck // as in token
	p.mu.Unlock()
	err := f.wait(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.over != nil || p.now != h {
		return p.over == nil, nil // when the sign-in has ended, the refusal says already what there is to do
	}
	return false, err
}

// waiting is what somebody hears before rest. It needs the lock.
func (p *person) waiting(now time.Time) error {
	why := *p.resting
	why.wait = p.rest.Sub(now)
	return &why
}

// refusedAgain hears that a token was no better than the one before it.
func (p *person) refusedAgain(used *masker) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.now != nil && p.now.mask == used {
		p.now.useless = true
	}
}

// is hears from the policy what the database says. A sign-in that has ended never comes back, but a database can: after a failover, or from a backup.
func (p *person) is(ended bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.s.SignIn == (uuid.UUID{}):
	case ended:
		p.over = errOver
	case p.over != nil:
		p.over, p.now = nil, nil
	}
}

// knows reports whether a right was on offer or asked for when the person signed in.
func (p *person) knows(right string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.now != nil && slices.Contains(p.now.grant.Rights, right)
}

// ---- Renewing ----

// fly begins a flight, or joins the one that is on its way. It needs the lock.
func (p *person) fly(refused bool) *flight {
	if p.flight != nil {
		return p.flight
	}
	f := &flight{done: make(chan struct{})}
	if !p.r.renewals.do(func() {
		err := p.renew(refused)
		p.mu.Lock()
		p.flight, f.err = nil, err
		p.mu.Unlock()
		close(f.done)
	}) {
		f.err = errStopping
		close(f.done)
		return f
	}
	p.flight = f
	return f
}

var errStopping = &errMoment{"cannot be renewed by a gateway that is about to stop", time.Second, nil}

// renew reads what is stored, and gets new tokens when that is no better than what is here already. Only one flight of a signer runs at a time.
func (p *person) renew(refused bool) error {
	if u := p.unsaved; u != nil {
		return p.save(u)
	}
	for {
		at := p.r.o.Now()
		row, err := p.read()
		switch {
		case err != nil:
			return p.pause(&errMoment{"cannot be read, because the database does not answer", tokenRest, err})
		case row == nil:
			return p.lose(errReplaced)
		case row.Ended:
			return p.lose(errOver)
		}
		h, another, err := p.adopt(row, at)
		if err != nil {
			return p.lose(err)
		}
		due := reached(at, h.early)
		if another { // somebody waits for it, and what is left can be renewed without them
			due = reached(at, h.late)
		}
		if !another && refused && row.Age >= refusedAge {
			due = true
		}
		switch {
		case !due || !h.grant.renewable():
			return nil
		case row.Rest > 0:
			return p.pause(&errMoment{"could not be renewed a moment ago", row.Rest, nil})
		case !row.Running:
			holder := uuid.New()
			sealed, err := p.claim(holder, row.Generation)
			if err != nil {
				return p.pause(&errMoment{"cannot be renewed, because the database does not answer", tokenRest, err})
			}
			if sealed != nil {
				if done, err := p.redeem(holder, row.Generation, sealed); done {
					return err
				}
			}
		}
		if !p.r.renewals.sleep(lookEvery + rand.N(lookEvery)) { //nolint:gosec // G404: so that the gateways do not look all at once
			return errStopping
		}
	}
}

// redeem uses the refresh token of the generation that this flight has the right to. It is not done when somebody else had the last word.
func (p *person) redeem(holder uuid.UUID, generation int64, sealed []byte) (done bool, _ error) {
	old, err := p.open(sealed)
	if err != nil {
		p.putBack(holder, 0)
		return true, p.lose(err)
	}
	t, err := p.ask(old)
	if err == nil {
		next := *old
		next.Access, next.before = NewCredential(t.access), old.Access
		if t.refresh != "" { // otherwise the old one goes on
			next.Refresh = NewCredential(t.refresh)
		}
		rights := t.rights(old.Rights, next.masker().and(old.Refresh.reveal()))
		return true, p.save(&unsaved{generation: generation, grant: &next, rights: rights, life: lifeWith(t.life, true), at: p.r.o.Now()})
	}
	var from *errToken
	if !errors.As(err, &from) {
		from = &errToken{text: "could not be asked", err: err}
	}
	reason := from.ends()
	switch {
	case reason == "":
	case p.r.renewals.stopping(): // the audit log is about to close. The next gateway finds out the same
		p.putBack(holder, 0)
		return true, errStopping
	default:
		ended, err := p.end(holder, generation, reason)
		if err != nil {
			return true, p.pause(&errMoment{"was refused, and the database does not answer", tokenRest, err})
		}
		if !ended {
			return false, nil // there is another generation, or none any more
		}
		p.count("refused")
		p.tell(reason, from)
		return true, p.lose(errOver)
	}
	p.count("failed")
	p.mu.Lock()
	p.failures++
	rest := max(min(tokenRest<<min(p.failures-1, 10), longRest), from.after)
	p.mu.Unlock()
	p.putBack(holder, rest)
	return true, p.pause(&errMoment{"could not be renewed: the server that gives out the tokens " + from.text, rest, from})
}

func (p *person) ask(g *Grant) (*tokenSet, error) {
	ctx, cancel := context.WithTimeout(context.Background(), tokenWait)
	defer cancel()
	c, err := p.r.clerk(ctx, p.s, 0)
	if err != nil {
		return nil, err
	}
	defer c.close()
	// Without the parameter scope: that means "as before", and some servers accept nothing else.
	return c.tokens(ctx, g.Token, g.Resource, &g.Client, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {g.Refresh.reveal()}})
}

// save stores new tokens and only then lets anybody use them. The refresh token before them is used up, so this does not give up soon: when the database does not
// say what became of it, it is asked. What could not be stored is kept for the next flight.
func (p *person) save(u *unsaved) error {
	p.unsaved = u
	for begin := time.Now(); ; {
		stored, err := p.store(u)
		if err == nil && stored {
			p.unsaved = nil
			p.count("ok")
			p.hold(&held{generation: u.generation + 1, grant: u.grant}, u.at, u.life > 0, u.life, 0)
			return nil
		}
		if err == nil { // an earlier try has done it and nobody told us, or somebody else was here
			at := p.r.o.Now()
			var row *StoredSignIn
			if row, err = p.read(); err == nil {
				p.unsaved = nil
				if row == nil || row.Ended {
					p.discard(u.grant)
					if row == nil {
						return p.lose(errReplaced)
					}
					return p.lose(errOver)
				}
				if _, _, err := p.adopt(row, at); err != nil {
					return p.lose(err)
				}
				return nil
			}
		}
		limit := storeWait
		if p.r.renewals.stopping() {
			limit = lastStore
		}
		if time.Since(begin) >= limit {
			p.count("failed")
			p.log().Error("a renewed sign-in could not be stored", "connector", p.s.Slug, "error", err)
			return p.pause(&errMoment{"was renewed, and the database did not store it", tokenRest, err})
		}
		time.Sleep(lookEvery)
	}
}

// discard gives tokens back that nobody will ever use: the sign-in ended or was replaced while they were on their way. They stay when the sign-in after it has the
// same client, see SameClient.
func (p *person) discard(g *Grant) {
	if keep, err := p.shared(g); keep || err != nil {
		p.log().Warn("the new tokens of a sign-in that is gone were not given back, because that could end the one after it", "connector", p.s.Slug, "error", err)
		return
	}
	p.r.RevokeSoon(context.Background(), p.s, g)
}

// shared reports whether the connector has a sign-in now that counts and has the client of g.
func (p *person) shared(g *Grant) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTry)
	defer cancel()
	now, err := p.r.o.SignIns.Current(ctx, p.s.ID)
	if err != nil || now == nil || now.Ended {
		return false, err
	}
	other, err := OpenGrant(ctx, p.r.o.Box, p.s.ID, now.ID, now.Sealed)
	return err == nil && other.SameClient(g), err
}

// adopt makes what is stored the token of this signer. another: it is not the one that was here before.
func (p *person) adopt(row *StoredSignIn, at time.Time) (h *held, another bool, err error) {
	p.mu.Lock()
	h = p.now
	p.mu.Unlock()
	if another = h == nil || h.generation != row.Generation; another { // not "older": after a failover the number can have gone back
		g, err := p.open(row.Sealed)
		if err != nil {
			return nil, false, err
		}
		h = &held{generation: row.Generation, grant: g}
	}
	p.hold(h, at, row.Finite, row.Left, row.Age)
	return h, another, nil
}

func (p *person) hold(h *held, at time.Time, finite bool, left, age time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if h.mask == nil {
		h.mask = h.grant.masker()
	}
	h.since, h.early, h.late, h.end = at.Add(-age), time.Time{}, time.Time{}, time.Time{}
	if finite {
		h.end = at.Add(left)
		if whole := max(left+age, leastLife); h.grant.renewable() {
			h.early, h.late = h.end.Add(-min(renewEarly, whole/3)), h.end.Add(-min(renewLate, whole/10))
		}
	}
	if h != p.now { // reading the same tokens again is no success
		p.failures = 0
	}
	p.now, p.rest, p.resting = h, time.Time{}, nil
}

// open opens a stored grant and makes sure that it is for this connector as it is.
func (p *person) open(sealed []byte) (*Grant, error) {
	if len(sealed) == 0 {
		return nil, errOver
	}
	g, err := OpenGrant(context.Background(), p.r.o.Box, p.s.ID, p.s.SignIn, sealed)
	if err != nil {
		p.log().Error("a sign-in cannot be used", "connector", p.s.Slug, "error", err)
		return nil, errSealed
	}
	if !g.fits(p.s) {
		p.log().Error("a sign-in was not used, because it was given for other settings of its connector", "connector", p.s.Slug)
		return nil, errMoved
	}
	return g, nil
}

// lose ends the use of the sign-in in this signer.
func (p *person) lose(why error) error {
	p.mu.Lock()
	p.over = why
	p.mu.Unlock()
	if !errors.Is(why, errReplaced) {
		p.figure(func(m *metrics) { m.signedOut.WithLabelValues(p.s.Slug).Set(1) })
	}
	return why
}

// figure changes a figure of the connector, if this is the signer that its tools have now. The one of a test has no figures, and those of a connector that was
// switched off, deleted or changed since are gone or belong to another signer: nobody would take away what comes afterwards, and an alert would stay.
func (p *person) figure(change func(*metrics)) {
	p.r.mu.Lock()
	defer p.r.mu.Unlock()
	if h := p.r.hosts[p.s.ID]; h != nil && h.signer == signer(p) {
		change(p.r.metrics)
	}
}

// pause keeps everybody from asking again for a while.
func (p *person) pause(why *errMoment) error {
	p.log().Warn("a sign-in could not be renewed", "connector", p.s.Slug, "again_in", why.wait.String(), "error", why)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rest, p.resting = p.r.o.Now().Add(why.wait), why
	return why
}

// tell writes down that this gateway has ended the sign-in. Nobody asked for it, so the event has no person.
func (p *person) tell(reason string, from *errToken) {
	p.log().Warn("a sign-in has ended", "connector", p.s.Slug, "reason", reason, "error", from)
	if p.r.o.Audit == nil {
		return
	}
	type thing struct {
		ID   uuid.UUID `json:"id"`
		Slug string    `json:"slug"`
		Name string    `json:"name"`
	}
	detail, err := json.Marshal(map[string]any{
		"names": map[string]any{"connector": thing{p.s.ID, p.s.Slug, p.s.Name}}, "outcome": map[string]string{"reason": reason},
	})
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), storeTry)
		defer cancel()
		err = p.r.o.Audit.Log(ctx, audit.Event{
			OccurredAt: time.Now(), RequestID: uuid.NewV7(), Project: p.s.Project, Action: EventSignInEnded, Resource: "connector/" + p.s.Slug, Decision: audit.Allow,
			Status: audit.OK, Detail: detail,
		})
	}
	if err != nil {
		p.log().Error("the end of a sign-in is missing in the audit log", "connector", p.s.Slug, "error", err)
	}
}

// EventSignInEnded is what the audit log calls the end of a sign-in that a gateway has found out. admin has the same.
const EventSignInEnded = "tools.connector.sign_in_ended"

func (p *person) count(result string) {
	p.figure(func(m *metrics) { m.renewals.WithLabelValues(p.s.Slug, result).Inc() })
}

func (g *Grant) renewable() bool { return g.Refresh.reveal() != "" }

// ---- The database ----

func (p *person) read() (*StoredSignIn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTry)
	defer cancel()
	return p.r.o.SignIns.Read(ctx, p.s.ID, p.s.SignIn)
}

func (p *person) claim(holder uuid.UUID, generation int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTry)
	defer cancel()
	return p.r.o.SignIns.Claim(ctx, p.s.ID, p.s.SignIn, holder, generation, renewLease)
}

func (p *person) store(u *unsaved) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTry)
	defer cancel()
	sealed, err := u.grant.Seal(ctx, p.r.o.Box, p.s.SignIn)
	if err != nil {
		return false, err
	}
	next := &RenewedSignIn{Sealed: sealed, Rights: u.rights, Life: u.life}
	if u.life > 0 {
		next.Life = max(u.life-p.r.o.Now().Sub(u.at), time.Second)
	}
	return p.r.o.SignIns.Store(ctx, p.s.ID, p.s.SignIn, u.generation, next)
}

// putBack need not work: the right to renew ends by itself.
func (p *person) putBack(holder uuid.UUID, rest time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTry)
	defer cancel()
	if err := p.r.o.SignIns.PutBack(ctx, p.s.SignIn, holder, rest); err != nil {
		p.log().Warn("the right to renew a sign-in could not be given back", "connector", p.s.Slug, "error", err)
	}
}

func (p *person) end(holder uuid.UUID, generation int64, reason string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTry)
	defer cancel()
	return p.r.o.SignIns.End(ctx, p.s.ID, p.s.SignIn, holder, generation, reason)
}

func (p *person) log() *slog.Logger { return p.r.o.Log }

// ---- The end of the process ----

// renewals are the flights of all signers. A process must not end in the middle of one, or a refresh token is used up and nobody has the next.
type renewals struct {
	mu   sync.Mutex
	wg   sync.WaitGroup
	stop chan struct{} // closed: no new one begins
}

// do runs f beside the caller, or says that it is too late for that.
func (r *renewals) do(f func()) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping() {
		return false
	}
	r.wg.Go(f)
	return true
}

func (r *renewals) stopping() bool {
	select {
	case <-r.stop:
		return true
	default:
		return false
	}
}

// sleep is false when the process is about to end.
func (r *renewals) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-r.stop:
		return false
	}
}

// KeepSignIns returns when ctx has ended and the renewals that were on their way are stored. It has to run beside the calls, and the database has to be there
// until it returns.
func (r *Runtime) KeepSignIns(ctx context.Context) error {
	<-ctx.Done()
	r.renewals.mu.Lock()
	if !r.renewals.stopping() {
		close(r.renewals.stop)
	}
	r.renewals.mu.Unlock()
	r.renewals.wg.Wait()
	return nil
}
