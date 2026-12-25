package httpx

import (
	"context"
	"crypto/rsa"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"
)

var (
	// ErrUnknownKey: the key set is up to date and has no such key. The token is bad.
	ErrUnknownKey = errors.New("unknown signing key")
	// ErrNoKeys: the key server could not be asked, so nothing can be said about the token.
	ErrNoKeys = errors.New("the signing keys cannot be read")
)

// KeySetOptions describe the key set (JWKS) of a server whose tokens we check.
type KeySetOptions struct {
	URL    string
	Client *http.Client // from NewClient
	// MinInterval lies between two fetches because of unknown key ids, default 30 s. Anyone can send us tokens with made-up ids.
	MinInterval time.Duration
	// MaxAge is how old keys may get while the server answers, default 10 min. Run fetches them twice as often, so a key that
	// the server withdrew is gone after half of it.
	MaxAge time.Duration
	// MaxStale is how much longer old keys may be used while the server does not answer, default 1 h.
	MaxStale time.Duration
	// Algorithms that VerifySignature accepts, default RS256, PS256, ES256, EdDSA. Never a symmetric one.
	Algorithms []jose.SignatureAlgorithm

	now func() time.Time
}

// KeySet caches signing keys. It differs from the one in go-oidc in two ways that matter for tokens that anyone can send:
// made-up key ids do not cause a fetch each, and a key that the server withdrew does not stay for ever.
type KeySet struct {
	o     KeySetOptions
	state atomic.Pointer[keys]
	last  atomic.Pointer[attempt]
	group singleflight.Group
}

type keys struct {
	byID    map[string]jose.JSONWebKey // see parseKeySet
	fetched time.Time
}

type attempt struct {
	ended time.Time
	ok    bool
	err   error
}

// NewKeySet makes a cache. It fetches nothing until Run or Key is called.
func NewKeySet(o KeySetOptions) (*KeySet, error) {
	if o.URL == "" || o.Client == nil {
		return nil, errors.New("key set: URL and Client are required")
	}
	o.MinInterval, o.MaxAge = orDefault(o.MinInterval, 30*time.Second), orDefault(o.MaxAge, 10*time.Minute)
	o.MaxStale = orDefault(o.MaxStale, time.Hour)
	if len(o.Algorithms) == 0 {
		o.Algorithms = []jose.SignatureAlgorithm{jose.RS256, jose.PS256, jose.ES256, jose.EdDSA}
	}
	for _, a := range o.Algorithms {
		switch a {
		case jose.HS256, jose.HS384, jose.HS512, "none", "":
			return nil, fmt.Errorf("key set: algorithm %q is not for public keys", a)
		}
	}
	if o.now == nil {
		o.now = time.Now
	}
	return &KeySet{o: o}, nil
}

// Run keeps the keys fresh until ctx ends, so that no request waits for a key that is known.
func (s *KeySet) Run(ctx context.Context) {
	for {
		wait := s.o.MaxAge / 2
		if err := s.refresh(ctx); err != nil {
			wait = min(wait, s.o.MinInterval)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// Key returns the key with this id. A known key is returned at once, however slow the server is. An unknown one causes a fetch,
// but not more often than MinInterval. The error is ErrUnknownKey or ErrNoKeys.
//
// An empty id means the only key of a server that has just one: such a server need not name it, neither in the key set nor in a token. When
// it changes the key, only the next regular fetch notices, because the old one is still found under the same empty id.
//
// Compare the algorithm of a token with the key's only when the key names one: in many key sets none does.
func (s *KeySet) Key(ctx context.Context, id string) (jose.JSONWebKey, error) {
	if k, ok := s.cached(id); ok {
		if s.o.now().Sub(s.state.Load().fetched) >= s.o.MaxAge && s.mayAsk() {
			s.start(ctx) // Run does not run or does not get through; nobody waits for this
		}
		return k, nil
	}
	if s.mayAsk() {
		if err := s.refresh(ctx); err != nil && ctx.Err() != nil {
			return jose.JSONWebKey{}, fmt.Errorf("%w: %w", ErrNoKeys, ctx.Err())
		}
	}
	// Look again even without a fetch of our own: another caller's may have ended since the first look.
	if k, ok := s.cached(id); ok {
		return k, nil
	}
	switch a := s.last.Load(); {
	case a == nil:
		return jose.JSONWebKey{}, ErrNoKeys
	case !a.ok: // the server may have a key that we could not see
		return jose.JSONWebKey{}, fmt.Errorf("%w: %w", ErrNoKeys, a.err)
	}
	return jose.JSONWebKey{}, ErrUnknownKey
}

func (s *KeySet) mayAsk() bool {
	a := s.last.Load()
	return a == nil || s.o.now().Sub(a.ended) >= s.o.MinInterval
}

func (s *KeySet) cached(id string) (jose.JSONWebKey, bool) {
	st := s.state.Load()
	if st == nil || s.o.now().Sub(st.fetched) >= s.o.MaxAge+s.o.MaxStale {
		return jose.JSONWebKey{}, false
	}
	k, ok := st.byID[id]
	return k, ok
}

// VerifySignature checks a signed token in compact form and returns its payload. It makes KeySet an oidc.KeySet.
func (s *KeySet) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(token, s.o.Algorithms)
	if err != nil {
		return nil, err
	}
	k, err := s.Key(ctx, jws.Signatures[0].Header.KeyID)
	if err != nil {
		return nil, err
	}
	if k.Algorithm != "" && k.Algorithm != jws.Signatures[0].Header.Algorithm {
		return nil, fmt.Errorf("the key is for %s", k.Algorithm)
	}
	return jws.Verify(k)
}

// start fetches the keys, or joins the fetch that is running. It ends by itself after at most 10 s.
func (s *KeySet) start(ctx context.Context) <-chan singleflight.Result {
	return s.group.DoChan("", func() (_ any, err error) {
		defer func() {
			if v := recover(); v != nil { // the document comes from outside
				err = fmt.Errorf("key set: panic while reading it: %T", v)
			}
			// At the end, not at the start: until then, everyone who needs a key must join this fetch and wait.
			s.last.Store(&attempt{s.o.now(), err == nil, err})
		}()
		// Not the caller's context: the others who wait must not fail because the first one hung up.
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return nil, s.fetch(c)
	})
}

func (s *KeySet) refresh(ctx context.Context) error {
	select {
	case r := <-s.start(ctx):
		return r.Err
	case <-ctx.Done():
		return ctx.Err()
	}
}

const maxKeySet = 256 << 10

func (s *KeySet) fetch(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.o.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.o.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("key set: status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxKeySet+1))
	if err != nil {
		return err
	}
	if len(b) > maxKeySet {
		return errors.New("key set: too large")
	}
	byID, err := parseKeySet(b)
	if err != nil {
		return err
	}
	s.state.Store(&keys{byID, s.o.now()})
	return nil
}

// parseKeySet returns the usable keys by their ids. When there is exactly one, it is also there under the empty id. With several, one that
// has no id is left out: nobody could say which token it belongs to.
func parseKeySet(b []byte) (map[string]jose.JSONWebKey, error) {
	var raw struct {
		Keys []jsontext.Value `json:"keys"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("key set: %w", err)
	}
	var usable []jose.JSONWebKey
	for _, v := range raw.Keys {
		var k jose.JSONWebKey
		// One key of a kind we do not know must not lose the others.
		if k.UnmarshalJSON(v) != nil || !k.Valid() || !k.IsPublic() || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if r, ok := k.Key.(*rsa.PublicKey); ok && r.N.BitLen() < 2048 {
			continue
		}
		usable = append(usable, k)
	}
	byID := map[string]jose.JSONWebKey{}
	for _, k := range usable {
		if k.KeyID != "" {
			byID[k.KeyID] = k
		}
	}
	if len(usable) == 1 {
		byID[""] = usable[0]
	}
	switch {
	case len(usable) == 0:
		return nil, errors.New("key set: no usable key")
	case len(byID) == 0:
		return nil, fmt.Errorf("key set: %d keys, and none has an id", len(usable))
	}
	return byID, nil
}
