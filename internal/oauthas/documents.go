package oauthas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	fjose "authelia.com/provider/jose"
	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/cimd"
	"github.com/jackc/pgx/v5"

	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas/db"
	"example.com/gatehouse/internal/oauthas/grants"
)

// A client can be described by a document at an address that is its id (draft-ietf-oauth-client-id-metadata-document). The library fetches
// it, with the limits of the draft: 5 KiB, no redirects, a few at a time for each domain. An old copy serves for a day while its host is
// down.
const (
	fetchWait = 10 * time.Second
	maxKeySet = 256 << 10 // of an answer with keys. The library stops reading a document much earlier
	// leastLife: some documents forbid to be kept, and one that many people use would be fetched at each refresh of each of them. Its
	// host would learn when they work, and nobody could work while it is down. The draft allows asking less often.
	leastLife = 5 * time.Minute
)

// mayFetch runs before anything is read or fetched for a client id: only for a client that an administrator has approved. An unknown
// address therefore cannot make us send a request.
func (s *Server) mayFetch(ctx context.Context, id *url.URL) error {
	refused := oauth2.ErrUnauthorizedClient.WithHint("This client is not approved.")
	address := id.String()
	if !plainID(address) || strings.EqualFold(id.Host, s.host) {
		return refused
	}
	row, err := s.store.q(ctx).Client(ctx, address)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (!row.Approved || row.Kind != kindMetadata) {
		return refused
	}
	if err != nil {
		return oauth2.ErrTemporarilyUnavailable.WithWrap(err)
	}
	return nil
}

// documentFilter gives a client what its document cannot give it, before the document is checked and kept.
type documentFilter struct{ resource string }

func (f documentFilter) FilterClientRegistrationMetadata(_ context.Context, _ oauth2.Client, m *oauth2.ClientRegistrationMetadata) error {
	m.Resource = []string{f.resource}
	// Real documents name no scopes, which would leave the client with none. What this client may have is cut in Server.cut: a limit in
	// here would be kept with the document, after an administrator has changed it.
	m.Scope = strings.Join(allScopes, " ")
	m.AccessTokenSignedResponseAlg = string(fjose.ES256)
	// Without a type a client counts as a web site, which may have no loopback address. The example in the MCP specification has one and
	// names no type, so the address decides.
	if m.ApplicationType == "" && slices.ContainsFunc(m.RedirectURIs, isLoopback) {
		m.ApplicationType = "native"
	}
	return nil
}

// localhostToo lets programs on the person's computer use http://localhost. The library allows the two addresses only (RFC 8252 advises
// against the name), but MCP allows it and widely used clients have it. The comparison at the authorization endpoint knows it already.
type localhostToo struct {
	next oauth2.ClientRegistrationValidator
}

func (v localhostToo) ValidateClientRegistrationMetadata(ctx context.Context, c oauth2.Client, m *oauth2.ClientRegistrationMetadata) error {
	original := m.RedirectURIs
	defer func() { m.RedirectURIs = original }()
	if m.ApplicationType == "native" {
		m.RedirectURIs = slices.Clone(original)
		for i, raw := range m.RedirectURIs {
			if u, err := url.Parse(raw); err == nil && u.Scheme == "http" && u.Hostname() == "localhost" {
				u.Host = "127.0.0.1"
				m.RedirectURIs[i] = u.String()
			}
		}
	}
	return v.next.ValidateClientRegistrationMetadata(ctx, c, m)
}

// sameRules holds the redirect addresses of a document to the rules for those that an administrator types in. The library looks at their scheme
// only, and takes some where a browser goes to another host than the consent page would show, or to none at all.
type sameRules struct{ addresses grants.Addresses }

func (v sameRules) ValidateClientRegistrationMetadata(_ context.Context, _ oauth2.Client, m *oauth2.ClientRegistrationMetadata) error {
	for _, a := range m.RedirectURIs {
		if err := v.addresses.Redirect(a); err != nil {
			return oauth2.ErrInvalidRedirectURI.WithHintf("The redirect address %q %s.", short(a), err)
		}
	}
	return nil
}

// ---- Fetching ----

// lasting makes a document live for leastLife at least, by changing what its host says about that.
type lasting struct {
	next http.RoundTripper
	f    *figures
	log  *slog.Logger
}

func minimumLife(c *http.Client, f *figures, log *slog.Logger) *http.Client {
	l := *c
	l.Transport = lasting{l.Transport, f, log}
	return &l
}

func (l lasting) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.next.RoundTrip(r)
	if err != nil {
		l.f.fetched.WithLabelValues("failed").Inc()
		l.log.WarnContext(r.Context(), "the document of a client could not be fetched", "client_id", r.URL.String(), "error", httpx.ErrorText(err))
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		l.f.fetched.WithLabelValues("refused").Inc()
		l.log.WarnContext(r.Context(), "the document of a client could not be fetched", "client_id", r.URL.String(), "status", resp.StatusCode)
		return resp, nil
	}
	l.f.fetched.WithLabelValues("ok").Inc()
	if life(resp.Header, time.Now()) < leastLife {
		h := resp.Header
		for _, name := range []string{"Expires", "Age", "Pragma"} {
			h.Del(name)
		}
		h.Set("Cache-Control", "max-age="+strconv.Itoa(int(leastLife.Seconds())))
	}
	return resp, nil
}

// life is how long an answer may be kept, as its host wants it. An answer that says nothing may be kept as long as we like.
func life(h http.Header, now time.Time) time.Duration {
	const free = time.Duration(math.MaxInt64)
	out, named := free, false
	for d := range strings.SplitSeq(strings.ToLower(strings.Join(h.Values("Cache-Control"), ",")), ",") {
		name, arg, _ := strings.Cut(strings.TrimSpace(d), "=")
		switch name {
		case "no-store", "no-cache", "private":
			return 0
		case "max-age", "s-maxage":
			n, err := strconv.ParseInt(strings.Trim(arg, `"`), 10, 32)
			if err != nil || n < 0 {
				return 0
			}
			out, named = min(out, time.Duration(n)*time.Second), true
		}
	}
	if e := h.Get("Expires"); !named && e != "" {
		at, err := http.ParseTime(e)
		if err != nil {
			return 0
		}
		out = max(at.Sub(now), 0)
	}
	if age := h.Get("Age"); age != "" && out != free {
		n, err := strconv.ParseInt(age, 10, 32)
		if err != nil {
			return 0
		}
		out -= time.Duration(n) * time.Second
	}
	return out
}

// ---- Keeping ----

// GetClientIDMetadataDocument is where it turns out whether the library has to ask the host of a document. Then the request gives its place back.
func (s *store) GetClientIDMetadataDocument(ctx context.Context, id string) (*oauth2.ClientIDMetadataDocumentRecord, error) {
	doc, err := s.document(ctx, id)
	v, _ := ctx.Value(visitKey{}).(*visit)
	if err != nil && !errors.Is(err, oauth2.ErrNotFound) || v == nil || v.begun { // begun: the library looks again after it has asked
		return doc, err
	}
	v.begun = true
	now := time.Now() // the clock of the library
	if doc != nil && now.Before(doc.ExpiresAt) {
		return doc, nil
	}
	var full error
	if v.done, full = s.s.waitFor(ctx, id); full == nil {
		return doc, err
	}
	if doc != nil && !doc.MustRevalidate && now.Before(doc.ExpiresAt.Add(cimd.DefaultStaleGracePeriod)) {
		// So many wait already that one more changes nothing. The old copy serves, as it does while the host is down.
		doc.ExpiresAt = now.Add(time.Minute)
		return doc, nil
	}
	return nil, full
}

func (s *store) document(ctx context.Context, id string) (*oauth2.ClientIDMetadataDocumentRecord, error) {
	row, err := s.q(ctx).Document(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, oauth2.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read a client document: %w", err)
	}
	m := &oauth2.ClientRegistrationMetadata{}
	if err := json.Unmarshal(row.Metadata, m); err != nil { // our own text; the type of the library implements the interface of this package
		return nil, fmt.Errorf("read a client document: %w", err)
	}
	if (sameRules{s.s.addresses}).ValidateClientRegistrationMetadata(ctx, nil, m) != nil {
		return nil, oauth2.ErrNotFound // kept by a version that had other rules, or under another public_url: it is fetched and judged anew
	}
	return &oauth2.ClientIDMetadataDocumentRecord{
		ID: id, Domain: row.Domain, Metadata: m, FetchedAt: row.FetchedAt, ExpiresAt: row.ExpiresAt, MustRevalidate: row.MustRevalidate,
	}, nil
}

func (s *store) SetClientIDMetadataDocument(ctx context.Context, r *oauth2.ClientIDMetadataDocumentRecord) error {
	b, err := json.Marshal(r.Metadata)
	if err != nil {
		return fmt.Errorf("keep a client document: %w", err)
	}
	if err := s.q(ctx).KeepDocument(ctx, db.KeepDocumentParams{
		ClientID: r.ID, Domain: r.Domain, Metadata: b, FetchedAt: r.FetchedAt, ExpiresAt: r.ExpiresAt, MustRevalidate: r.MustRevalidate,
	}); err != nil {
		return fmt.Errorf("keep a client document: %w", err)
	}
	return nil
}

func (s *store) DeleteClientIDMetadataDocument(ctx context.Context, id string) error {
	return s.q(ctx).DeleteDocument(ctx, id)
}

// DeleteExpiredClientIDMetadataDocuments does nothing. The library calls it from a goroutine of its own on every replica; the clean-up jobs
// of the gateway delete old documents once for all.
func (*store) DeleteExpiredClientIDMetadataDocuments(context.Context, time.Time) error { return nil }

func (s *store) CountClientIDMetadataDocuments(ctx context.Context, domain string) (int, error) {
	n, err := s.q(ctx).CountDocuments(ctx, domain)
	return int(n), err
}

// RevokeClientIDMetadataDocumentRefreshTokens is called when the document at an address says that it belongs to another client: somebody
// else has the address now.
func (s *store) RevokeClientIDMetadataDocumentRefreshTokens(ctx context.Context, id string) error {
	return s.revoke(because(ctx, eventRevoke, "the document of the client names another client"), grants.Which{ClientID: id})
}
