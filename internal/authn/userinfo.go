package authn

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"

	"golang.org/x/oauth2"
)

// complete returns the claims of the ID token together with what only the UserInfo endpoint says. A provider that also hands out an
// access token may put the name, the address and the groups there and leave them out of the ID token (OpenID Connect Core, section 5.4).
//
// What the ID token says always wins: it is signed. Without an answer nobody signs in whose ID token has no groups, because they
// would be taken for somebody in no group, and a rule that takes something away from a group would not hold for them.
func (p *provider) complete(ctx context.Context, e *endpoints, token *oauth2.Token, subject string, claims map[string]any) (map[string]any, error) {
	groups := p.cfg.GroupsClaim
	noGroups, noMail := claims[groups] == nil, claims["email"] == nil
	noName := claims["name"] == nil && claims["preferred_username"] == nil
	if e.metadata.UserInfo == "" || (!noGroups && !noMail && !noName) {
		if noGroups {
			p.hintNoGroups(ctx)
		}
		return claims, nil
	}
	more, err := p.userInfo(ctx, e.metadata.UserInfo, token)
	if err == nil && more["sub"] != subject { // section 5.3.2: then it is about somebody else
		err = errors.New("it is about another subject")
	}
	if err != nil {
		if noGroups {
			return nil, fmt.Errorf("the ID token has no groups, and UserInfo did not help: %w", err)
		}
		p.log.WarnContext(ctx, "UserInfo could not be read", "issuer", p.cfg.URL, "error", short(err.Error()))
		return claims, nil
	}
	out := maps.Clone(claims)
	add := func(name string) {
		if v := more[name]; v != nil {
			out[name] = v
		}
	}
	if noGroups {
		if more[groups] == nil && elsewhere(more, groups) {
			return nil, errElsewhere
		}
		add(groups)
	}
	if noName {
		add("name")
		add("preferred_username")
	}
	if noMail {
		add("email")
		if v := more["email_verified"]; v != nil { // it belongs to this address
			out["email_verified"] = v
		}
	}
	if out[groups] == nil {
		p.hintNoGroups(ctx)
	}
	return out, nil
}

// hintNoGroups tells the operator once about a provider that names no groups. It cannot be an error: many leave out an empty list.
func (p *provider) hintNoGroups(ctx context.Context) {
	p.noGroups.Do(func() {
		p.log.WarnContext(ctx, "somebody signed in without a group claim: this is right for a person in no group, otherwise check groups_claim and the scopes",
			"issuer", p.cfg.URL, "groups_claim", p.cfg.GroupsClaim)
	})
}

// userInfo asks the provider about the person that the access token was issued for. No text from the answer gets into the error.
func (p *provider) userInfo(ctx context.Context, address string, token *oauth2.Token) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	token.SetAuthHeader(req)
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errProvider, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("status %d", resp.StatusCode)
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			err = fmt.Errorf("%w: %w", errProvider, err)
		}
		return nil, err
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errProvider, err)
	}
	var claims map[string]any
	if json.Unmarshal(body, &claims) != nil || claims == nil {
		return nil, errors.New("the answer is no JSON object: a signed or encrypted one has to be switched off at the provider")
	}
	return claims, nil
}
