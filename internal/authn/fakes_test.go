package authn

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"example.com/gatehouse/internal/audit"
	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/keys"
	"example.com/gatehouse/internal/ratelimit"
	"example.com/gatehouse/internal/snapshot"
)

var caller = netip.MustParseAddr("203.0.113.7")

// clock is a time that only a test moves.
type clock struct{ at atomic.Int64 }

func newClock(t time.Time) *clock {
	c := &clock{}
	c.at.Store(t.UnixNano())
	return c
}
func (c *clock) now() time.Time      { return time.Unix(0, c.at.Load()) }
func (c *clock) add(d time.Duration) { c.at.Add(int64(d)) }

type fakeSnapshot struct {
	mu      sync.Mutex
	snap    *snapshot.Snapshot
	err     error
	tokens  map[[sha256.Size]byte]snapshot.Token
	revoked map[string]bool
}

func (f *fakeSnapshot) Get() (*snapshot.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap, f.err
}

func (f *fakeSnapshot) Token(h [sha256.Size]byte) (snapshot.Token, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.tokens[h]
	return t, ok
}

func (f *fakeSnapshot) GrantRevoked(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.revoked[id]
}

func (f *fakeSnapshot) Subscribe(func()) func() { return func() {} }

type fakeKeys map[string]crypto.PublicKey

func (f fakeKeys) Signer(keys.Purpose) (string, crypto.Signer, error) {
	return "", nil, errors.New("not used")
}

func (f fakeKeys) Verifiers(p keys.Purpose) map[string]crypto.PublicKey {
	if p != keys.OAuthSigning {
		return nil
	}
	return f
}

func (f fakeKeys) Secrets(keys.Purpose) ([]keys.Secret, error) { return nil, errors.New("not used") }

// fakeBox is no encryption, but it notices a value that was moved to another place.
type fakeBox struct{ fail error }

func (b *fakeBox) Seal(_ context.Context, label string, p []byte) ([]byte, error) {
	return []byte("sealed:" + label + ":" + base64.StdEncoding.EncodeToString(p)), b.fail
}

func (b *fakeBox) Open(_ context.Context, label string, s []byte) ([]byte, error) {
	rest, ok := strings.CutPrefix(string(s), "sealed:"+label+":")
	if !ok || b.fail != nil {
		return nil, errors.New("does not open")
	}
	return base64.StdEncoding.DecodeString(rest)
}

type fakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
	fail   error
}

func (f *fakeAudit) Log(_ context.Context, e audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail == nil {
		f.events = append(f.events, e)
	}
	return f.fail
}
func (f *fakeAudit) LogSync(ctx context.Context, e audit.Event) error { return f.Log(ctx, e) }
func (f *fakeAudit) setFail(err error)                                { f.mu.Lock(); f.fail = err; f.mu.Unlock() }

// take returns the events since the last time.
func (f *fakeAudit) take() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.events
	f.events = nil
	return out
}

// of returns the events with this action.
func (f *fakeAudit) of(action string) (out []audit.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.events {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// fakeLimiter allows each key its burst and never forgets.
type fakeLimiter struct {
	mu   sync.Mutex
	used map[string]int
	fail error
}

func (f *fakeLimiter) Admit(_ context.Context, rates []ratelimit.Rate, _ []ratelimit.Slot, _ []ratelimit.Quota) (func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	if f.used == nil {
		f.used = map[string]int{}
	}
	for _, r := range rates {
		if !r.Stranger { // nobody has signed in when this package counts
			return nil, errors.New("the key of a stranger is counted among those of known callers")
		}
		if f.used[r.Key] >= r.Burst {
			return nil, &core.Error{Kind: core.Limited, Message: "slow down", RetryAfter: 7 * time.Second}
		}
		f.used[r.Key]++
	}
	return func() {}, nil
}

// fakeKeySource knows a fixed set of keys and counts the questions.
type fakeKeySource struct {
	mu    sync.Mutex
	keys  map[string]jose.JSONWebKey
	fail  error
	asked atomic.Int64
	runs  atomic.Int64
}

func (f *fakeKeySource) Key(_ context.Context, id string) (jose.JSONWebKey, error) {
	f.asked.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return jose.JSONWebKey{}, f.fail
	}
	k, ok := f.keys[id]
	if !ok {
		return k, ErrUnknownKey
	}
	return k, nil
}

func (f *fakeKeySource) Run(ctx context.Context) {
	f.runs.Add(1)
	defer f.runs.Add(-1)
	<-ctx.Done()
}

func newECKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newRSAKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// sign makes a JWT with any header and claims.
func sign(t testing.TB, alg jose.SignatureAlgorithm, key any, header map[string]any, claims any) string {
	t.Helper()
	o := &jose.SignerOptions{}
	for k, v := range header {
		o.WithHeader(jose.HeaderKey(k), v)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, o)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// unsigned makes a token with alg none, which no library wants to make.
func unsigned(header, claims map[string]any) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c) + "."
}

// signES384 uses a P-256 key for ES384. The library refuses to make such a token.
func signES384(t testing.TB, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	text := strings.TrimSuffix(unsigned(merge(header, map[string]any{"alg": "ES384"}), claims), ".")
	hash := sha512.Sum384([]byte(text))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 96)
	r.FillBytes(signature[:48])
	s.FillBytes(signature[48:])
	return text + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func merge(a map[string]any, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

func quiet() *slog.Logger { return slog.New(slog.DiscardHandler) }

// logged is a log that a test can read while the work in the background writes into it.
type logged struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logged) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }

func (l *logged) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// fakeOP is an OIDC provider whose answers a test can bend.
type fakeOP struct {
	*httptest.Server
	key  *ecdsa.PrivateKey
	keys *fakeKeySource // what the gateway uses for tokens from strangers

	issParam, endSession, down atomic.Bool
	unnamed                    atomic.Bool // the key has no id, neither in the key set nor in tokens
	jwksHits, infoHits         atomic.Int64

	mu       sync.Mutex
	codes    map[string]url.Values // the authorization request for each code
	person   map[string]any        // claims of the next person who signs in
	idToken  func(claims map[string]any) string
	metadata map[string]any // replaces what the discovery document says
	info     func(http.ResponseWriter)
	lastEnd  url.Values
	lastAuth url.Values // the newest authorization request
	now      func() time.Time
	lastID   string
}

func newFakeOP(t testing.TB) *fakeOP {
	t.Helper()
	f := &fakeOP{now: time.Now, key: newECKey(t), codes: map[string]url.Values{}, person: map[string]any{"sub": "alice", "name": "Alice", "email": "alice@example.com"}}
	f.endSession.Store(true)
	pub := jose.JSONWebKey{Key: f.key.Public(), KeyID: "k1", Algorithm: "ES256", Use: "sig"}
	f.keys = &fakeKeySource{keys: map[string]jose.JSONWebKey{"k1": pub}}
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.MarshalWrite(w, v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		if f.down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		m := map[string]any{
			"issuer": f.URL, "authorization_endpoint": f.URL + "/authorize", "token_endpoint": f.URL + "/token", "jwks_uri": f.URL + "/jwks", "userinfo_endpoint": f.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"ES256", "HS256", "none"}, "authorization_response_iss_parameter_supported": f.issParam.Load(),
		}
		if f.endSession.Load() {
			m["end_session_endpoint"] = f.URL + "/end?x=1"
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		reply(w, merge(m, f.metadata))
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		f.jwksHits.Add(1)
		k := pub
		if f.unnamed.Load() {
			k.KeyID = ""
		}
		reply(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{k}})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		code := rand.Text()
		f.mu.Lock()
		f.codes[code], f.lastAuth = q, q
		f.mu.Unlock()
		back := url.Values{"code": {code}, "state": {q.Get("state")}}
		if f.issParam.Load() {
			back.Set("iss", f.URL)
		}
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		q := f.codes[r.PostFormValue("code")]
		delete(f.codes, r.PostFormValue("code"))
		id, secret, _ := r.BasicAuth()
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if q == nil || id != "gatehouse" || secret != "test-secret" || q.Get("code_challenge_method") != "S256" ||
			q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) || r.PostFormValue("redirect_uri") != q.Get("redirect_uri") {
			w.WriteHeader(http.StatusBadRequest)
			reply(w, map[string]any{"error": "invalid_grant"})
			return
		}
		claims := merge(f.claims(), map[string]any{"nonce": q.Get("nonce")})
		answer := map[string]any{"access_token": "opaque", "token_type": "Bearer", "expires_in": 60}
		if f.idToken != nil {
			if t := f.idToken(claims); t != "" {
				answer["id_token"] = t
			}
		} else {
			answer["id_token"] = f.sign(t, claims)
		}
		f.lastID, _ = answer["id_token"].(string)
		reply(w, answer)
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		f.infoHits.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Header.Get("Authorization") != "Bearer opaque":
			w.WriteHeader(http.StatusUnauthorized)
		case f.info != nil:
			f.info(w)
		default:
			reply(w, map[string]any{"sub": f.person["sub"]})
		}
	})
	mux.HandleFunc("GET /end", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.lastEnd = r.URL.Query()
		f.mu.Unlock()
		http.Redirect(w, r, r.URL.Query().Get("post_logout_redirect_uri"), http.StatusSeeOther)
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

// claims of a correct ID token, without the nonce.
func (f *fakeOP) claims() map[string]any {
	now := f.now().Unix()
	return merge(map[string]any{"iss": f.URL, "aud": "gatehouse", "iat": now, "exp": now + 300}, f.person)
}

func (f *fakeOP) sign(t testing.TB, claims map[string]any) string {
	header := map[string]any{"kid": "k1", "typ": "JWT"}
	if f.unnamed.Load() {
		delete(header, "kid")
	}
	return sign(t, jose.ES256, f.key, header, claims)
}

// next sets the claims of the next person who signs in.
func (f *fakeOP) next(claims map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.person = claims
}

// setInfo sets the answer of the UserInfo endpoint. Without one it says nothing but the subject.
func (f *fakeOP) setInfo(answer func(http.ResponseWriter)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.info = answer
}

func (f *fakeOP) setIDToken(make func(map[string]any) string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.idToken = make
}
