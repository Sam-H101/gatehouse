package httpx

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// keyServer is a server of signing keys that the test controls.
type keyServer struct {
	*httptest.Server
	mu     sync.Mutex
	body   string
	status int
	hang   chan struct{} // closed: answer
	asked  atomic.Int64

	clock atomic.Int64
}

func (k *keyServer) set(status int, keys ...jose.JSONWebKey) {
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: keys})
	if err != nil {
		panic(err)
	}
	k.setBody(status, string(b))
}

func (k *keyServer) setBody(status int, body string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.status, k.body = status, body
}

func (k *keyServer) setHang(c chan struct{}) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.hang = c
}

func (k *keyServer) pass(d time.Duration) { k.clock.Add(int64(d)) }

func newKeyServer(t testing.TB) (*keyServer, *KeySet) {
	t.Helper()
	k := &keyServer{}
	k.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k.asked.Add(1)
		k.mu.Lock()
		status, body, hang := k.status, k.body, k.hang
		k.mu.Unlock()
		if hang != nil {
			select {
			case <-hang:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(k.Close)
	start := time.Unix(1_800_000_000, 0)
	s, err := NewKeySet(KeySetOptions{
		URL: k.URL + "/jwks", Client: client(t, ClientOptions{AllowNetworks: loopback, AllowHTTP: true}),
		now: func() time.Time { return start.Add(time.Duration(k.clock.Load())) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return k, s
}

func ecKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func publicKey(id string, k crypto.Signer) jose.JSONWebKey {
	return jose.JSONWebKey{KeyID: id, Key: k.Public(), Use: "sig"}
}

func sign(t testing.TB, alg jose.SignatureAlgorithm, id string, key any) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", id))
	if err != nil {
		t.Fatal(err)
	}
	jws, err := s.Sign([]byte(`{"sub":"alice"}`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func wantKey(t testing.TB, s *KeySet, id string, want error) {
	t.Helper()
	k, err := s.Key(t.Context(), id)
	if !errors.Is(err, want) || err == nil && k.KeyID != id {
		t.Errorf("key %q: %v %v, want %v", id, k.KeyID, err, want)
	}
}

func eventually(t testing.TB, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !f(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("never: %s", what)
		}
	}
}

// Anyone can send tokens with made-up key ids. They must not turn into requests to the key server.
func TestForgedKeyIDs(t *testing.T) {
	ks, s := newKeyServer(t)
	a, b := ecKey(t), ecKey(t)
	hang := make(chan struct{})
	ks.set(200, publicKey("a", a))
	ks.setHang(hang)
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Go(func() {
			if i%2 == 0 {
				wantKey(t, s, "a", nil)
			} else {
				wantKey(t, s, fmt.Sprint("forged", i), ErrUnknownKey)
			}
		})
	}
	eventually(t, "the first fetch", func() bool { return ks.asked.Load() > 0 })
	time.Sleep(50 * time.Millisecond)
	close(hang)
	wg.Wait()
	for i := range 1000 {
		wantKey(t, s, fmt.Sprint("forged", i), ErrUnknownKey)
	}
	if n := ks.asked.Load(); n != 1 {
		t.Fatalf("%d fetches", n)
	}
	ks.set(200, publicKey("a", a), publicKey("b", b))
	ks.pass(29 * time.Second)
	wantKey(t, s, "b", ErrUnknownKey)
	ks.pass(time.Second)
	wantKey(t, s, "b", nil) // a new key works after MinInterval at the latest, without waiting for Run
	if n := ks.asked.Load(); n != 2 {
		t.Errorf("%d fetches", n)
	}
}

func TestStaleKeys(t *testing.T) {
	ks, s := newKeyServer(t)
	ks.setBody(500, "")
	wantKey(t, s, "a", ErrNoKeys)
	a := ecKey(t)
	ks.set(200, publicKey("a", a))
	wantKey(t, s, "a", ErrNoKeys) // the failure counts for MinInterval as well
	if n := ks.asked.Load(); n != 1 {
		t.Errorf("%d fetches while the server is down", n)
	}
	ks.pass(30 * time.Second)
	wantKey(t, s, "a", nil)

	ks.setBody(503, "")
	ks.pass(69 * time.Minute)
	wantKey(t, s, "a", nil)
	eventually(t, "somebody asks although Run does not run", func() bool { a := s.last.Load(); return ks.asked.Load() == 3 && !a.ok })
	wantKey(t, s, "b", ErrNoKeys) // it may well exist: the answer is "try again" and not "bad token"
	ks.pass(time.Minute)
	wantKey(t, s, "a", ErrNoKeys)

	// Back, but with other keys: the old one was withdrawn.
	ks.set(200, publicKey("b", a))
	ks.pass(time.Minute)
	wantKey(t, s, "a", ErrUnknownKey)
	wantKey(t, s, "b", nil)
}

func TestSlowKeyServer(t *testing.T) {
	ks, s := newKeyServer(t)
	a := ecKey(t)
	ks.set(200, publicKey("a", a))
	wantKey(t, s, "a", nil)
	ks.pass(11 * time.Minute)
	hang := make(chan struct{})
	ks.setHang(hang)
	start := time.Now()
	wantKey(t, s, "a", nil)
	if d := time.Since(start); d > time.Second {
		t.Errorf("a known key took %v", d)
	}
	ks.set(200, publicKey("a", a), publicKey("b", a))
	eventually(t, "the fetch began", func() bool { return ks.asked.Load() == 2 })

	close(hang)
	eventually(t, "the fetch ended", func() bool { return s.mayAsk() == false })

	// The first caller, whose fetch it is, gives up. The second one, who waits for the same fetch, must still get its answer.
	ks.pass(time.Minute)
	hang = make(chan struct{})
	ks.setHang(hang)
	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() { _, err := s.Key(ctx, "x"); first <- err }()
	eventually(t, "the next fetch began", func() bool { return ks.asked.Load() == 3 })
	second := make(chan error, 1)
	go func() { _, err := s.Key(t.Context(), "y"); second <- err }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-first; !errors.Is(err, ErrNoKeys) || !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	close(hang)
	if err := <-second; !errors.Is(err, ErrUnknownKey) {
		t.Errorf("%v", err)
	}
	if n := ks.asked.Load(); n != 3 {
		t.Errorf("%d fetches", n)
	}
}

func TestKeySetRun(t *testing.T) {
	ks, s := newKeyServer(t)
	s.o.MaxAge, s.o.MinInterval = 40*time.Millisecond, 10*time.Millisecond
	a := ecKey(t)
	ks.set(200, publicKey("a", a))
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { s.Run(ctx); close(ended) }()
	eventually(t, "the first keys", func() bool { _, ok := s.cached("a"); return ok })
	ks.set(200, publicKey("b", a))
	eventually(t, "the withdrawn key is gone", func() bool { _, ok := s.cached("a"); return !ok })
	if _, ok := s.cached("b"); !ok {
		t.Error("the new key is not there")
	}
	hang := make(chan struct{})
	defer close(hang)
	ks.setHang(hang)
	n := ks.asked.Load()
	eventually(t, "it hangs", func() bool { return ks.asked.Load() > n })
	cancel()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("Run does not end while the server hangs")
	}
}

func TestVerifySignature(t *testing.T) {
	ks, s := newKeyServer(t)
	ec, other := ecKey(t), ecKey(t)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	rs, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Skip("this toolchain refuses to make a weak key: ", err)
	}
	named := publicKey("named", rs)
	named.Algorithm = "RS256"
	forEncryption := publicKey("enc", ec)
	forEncryption.Use = "enc"
	ks.set(200, publicKey("ec", ec), publicKey("ed", ed), publicKey("rs", rs), named, forEncryption, publicKey("weak", weak), publicKey("", other),
		jose.JSONWebKey{KeyID: "oct", Key: []byte("a secret that everybody can read")}, jose.JSONWebKey{KeyID: "private", Key: other})
	for name, c := range map[string]struct {
		token string
		ok    bool
	}{
		"ES256":                     {sign(t, jose.ES256, "ec", ec), true},
		"EdDSA":                     {sign(t, jose.EdDSA, "ed", ed), true},
		"RS256":                     {sign(t, jose.RS256, "rs", rs), true},
		"PS256":                     {sign(t, jose.PS256, "rs", rs), true},
		"the algorithm of the key":  {sign(t, jose.RS256, "named", rs), true},
		"another algorithm":         {sign(t, jose.PS256, "named", rs), false},
		"another key":               {sign(t, jose.ES256, "ec", other), false},
		"a key for encryption":      {sign(t, jose.ES256, "enc", ec), false},
		"a weak key":                {sign(t, jose.RS256, "weak", weak), false},
		"a published secret":        {sign(t, jose.HS256, "oct", []byte("a secret that everybody can read")), false},
		"a published private key":   {sign(t, jose.ES256, "private", other), false},
		"no key id":                 {sign(t, jose.ES256, "", other), false},
		"public key as HMAC secret": {sign(t, jose.HS256, "rs", rs.N.Bytes()), false},
		"none":                      {"eyJhbGciOiJub25lIiwia2lkIjoiZWMifQ.eyJzdWIiOiJhbGljZSJ9.", false},
		"no token":                  {"", false},
	} {
		b, err := s.VerifySignature(t.Context(), c.token)
		if (err == nil) != c.ok || c.ok && string(b) != `{"sub":"alice"}` {
			t.Errorf("%s: %q %v", name, b, err)
		}
	}
	for _, id := range []string{"enc", "weak", "oct", "private", ""} {
		wantKey(t, s, id, ErrUnknownKey)
	}
	tampered := strings.Replace(sign(t, jose.ES256, "ec", ec), ".eyJzdWIi", ".eyJzdWIj", 1)
	if _, err := s.VerifySignature(t.Context(), tampered); err == nil {
		t.Error("a changed token was accepted")
	}
}

// A server with one key need not name it. With several, a token has to say which one it means, and we do not guess.
func TestKeysWithoutID(t *testing.T) {
	a, b := ecKey(t), ecKey(t)
	forEncryption := publicKey("", b)
	forEncryption.Use = "enc"
	for name, c := range map[string]struct {
		keys                     []jose.JSONWebKey
		none, other, wrong, byID bool // which tokens are good: without an id, with an id that nobody has, by another key, with the id "a"
	}{
		"one without an id":              {keys: []jose.JSONWebKey{publicKey("", a)}, none: true},
		"one with an id":                 {keys: []jose.JSONWebKey{publicKey("a", a)}, none: true, byID: true},
		"one for signatures":             {keys: []jose.JSONWebKey{forEncryption, publicKey("", a)}, none: true},
		"two with an id":                 {keys: []jose.JSONWebKey{publicKey("a", a), publicKey("b", b)}, byID: true},
		"one of two without an id":       {keys: []jose.JSONWebKey{publicKey("a", a), publicKey("", b)}, byID: true},
		"the other of two without an id": {keys: []jose.JSONWebKey{publicKey("", a), publicKey("b", b)}},
		"two without an id":              {keys: []jose.JSONWebKey{publicKey("", a), publicKey("", b)}},
	} {
		ks, s := newKeyServer(t)
		ks.set(200, c.keys...)
		for token, want := range map[string]bool{
			sign(t, jose.ES256, "", a): c.none, sign(t, jose.ES256, "x", a): c.other, sign(t, jose.ES256, "", b): c.wrong, sign(t, jose.ES256, "a", a): c.byID,
		} {
			if _, err := s.VerifySignature(t.Context(), token); (err == nil) != want {
				t.Errorf("%s: %.30s: %v", name, token, err)
			}
		}
		if n := ks.asked.Load(); n != 1 {
			t.Errorf("%s: %d fetches", name, n)
		}
	}
	ks, s := newKeyServer(t)
	ks.set(200, publicKey("", a), publicKey("", b))
	if _, err := s.Key(t.Context(), ""); !errors.Is(err, ErrNoKeys) || !strings.Contains(err.Error(), "none has an id") {
		t.Errorf("the reason is missing: %v", err)
	}
}

func TestBadKeySets(t *testing.T) {
	good, _ := json.Marshal(publicKey("a", ecKey(t)))
	for name, body := range map[string]string{
		"empty": "", "not JSON": "<html>", "null": "null", "list": "[]", "no keys": `{"keys":[]}`, "nothing usable": `{"keys":[{"kty":"new"},7,null,"x"]}`,
		"too large": `{"keys":[` + string(good) + `],"x":"` + strings.Repeat("x", maxKeySet) + `"}`, "more behind it": `{"keys":[` + string(good) + `]} x`,
	} {
		ks, s := newKeyServer(t)
		ks.setBody(200, body)
		if _, err := s.Key(t.Context(), "a"); !errors.Is(err, ErrNoKeys) {
			t.Errorf("%s: %v", name, err)
		}
	}
	ks, s := newKeyServer(t)
	ks.setBody(200, `{"keys":[{"kty":"new"},7,`+string(good)+`]}`)
	wantKey(t, s, "a", nil) // a kind of key that we do not know must not lose the others

	for name, o := range map[string]KeySetOptions{
		"no URL": {Client: http.DefaultClient}, "no client": {URL: "https://a.example.com"},
		"symmetric": {URL: "https://a.example.com", Client: http.DefaultClient, Algorithms: []jose.SignatureAlgorithm{jose.RS256, jose.HS256}},
		"none":      {URL: "https://a.example.com", Client: http.DefaultClient, Algorithms: []jose.SignatureAlgorithm{"none"}},
	} {
		if _, err := NewKeySet(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParseKeySet(f *testing.F) {
	good, _ := json.Marshal(publicKey("a", ecKey(f)))
	f.Add([]byte(`{"keys":[` + string(good) + `]}`))
	f.Add([]byte(`{"keys":[{"kty":"RSA","n":"AA","e":"AQAB","kid":"x"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"oct","k":"AAAA","kid":"x"}]}`))
	f.Add([]byte(`{"keys":null}`))
	unnamed, _ := json.Marshal(publicKey("", ecKey(f)))
	f.Add([]byte(`{"keys":[` + string(unnamed) + `]}`))
	f.Add([]byte(`{"keys":[` + string(unnamed) + `,` + string(good) + `]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseKeySet(b)
		if (err == nil) != (len(m) > 0) {
			t.Fatalf("%d keys and %v", len(m), err)
		}
		for id, k := range m {
			if id != "" && id != k.KeyID || !k.IsPublic() || !k.Valid() {
				t.Fatalf("%q: %+v", id, k)
			}
		}
		if sole, ok := m[""]; ok && len(m) > 1 && (len(m) != 2 || m[sole.KeyID].KeyID != sole.KeyID) {
			t.Fatalf("one of %d keys stands for tokens that name none", len(m))
		}
	})
}
