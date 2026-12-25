package oauthas

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"slices"

	"example.com/gatehouse/internal/core"
	"example.com/gatehouse/internal/httpx"
	"example.com/gatehouse/internal/oauthas/grants"
	"example.com/gatehouse/internal/ratelimit"
)

const maxRegistration = 16 << 10

// register gives a client that nobody knows an id (RFC 7591), if oauth.dynamic_registration is on. Nothing is stored and nothing is allowed by
// it: the id holds the registration, and it waits for an approval like every other client. See grants.Registration.
func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if !s.o.Config.OAuth.Registration {
		answer(w, http.StatusNotFound, "invalid_request", "Clients cannot register themselves here. An administrator has to add them.")
		return
	}
	source := ratelimit.AddrKey(httpx.ClientAddr(r.Context()))
	if err := s.limit(r.Context(), ratelimit.Rate{Key: "oauth:register:" + source, PerMinute: registerASource, Burst: registerASource}); err != nil {
		s.refuseEarly(w, r, "register", err)
		return
	}
	refuse := func(code, description string) {
		s.figures.answered("register", code)
		answer(w, http.StatusBadRequest, code, description)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxRegistration+1))
	if err != nil {
		s.refuseEarly(w, r, "register", core.Errorf(core.Invalid, "the registration cannot be read").Because(err))
		return
	}
	// The other fields of the RFC are ignored, as it demands for those that a server does not use.
	var in struct {
		Name      string   `json:"client_name"`
		Redirects []string `json:"redirect_uris"`
		Grants    []string `json:"grant_types"`
		Responses []string `json:"response_types"`
	}
	if len(b) > maxRegistration || json.Unmarshal(b, &in) != nil {
		refuse("invalid_client_metadata", "The registration is not a JSON object, or it is too long.")
		return
	}
	if in.Grants != nil && !slices.Contains(in.Grants, grantCode) || in.Responses != nil && !slices.Contains(in.Responses, "code") {
		refuse("invalid_client_metadata", "A client that registers itself has to use authorization codes.")
		return
	}
	reg := grants.Registration{Name: in.Name, RedirectURIs: in.Redirects, Refresh: slices.Contains(in.Grants, grantRefresh)}
	id, err := reg.ClientID()
	if errors.Is(err, grants.ErrRedirect) {
		refuse("invalid_redirect_uri", sentence(grants.ErrRedirect.Error()))
		return
	}
	if err != nil {
		refuse("invalid_client_metadata", sentence(grants.ErrRegistration.Error()))
		return
	}
	out := struct {
		ID        string   `json:"client_id"`
		Issued    int64    `json:"client_id_issued_at"`
		Name      string   `json:"client_name,omitzero"`
		Redirects []string `json:"redirect_uris"`
		Grants    []string `json:"grant_types"`
		Responses []string `json:"response_types"`
		Auth      string   `json:"token_endpoint_auth_method"`
	}{ID: id, Issued: s.o.Now().Unix(), Redirects: in.Redirects, Grants: []string{grantCode}, Responses: []string{"code"}, Auth: authNone}
	if known, ok := grants.SelfRegistered(id); ok {
		out.Name = known.Name // as it will be shown
	}
	if reg.Refresh {
		out.Grants = append(out.Grants, grantRefresh)
	}
	s.figures.answered("register", "ok")
	httpx.WriteJSON(w, r, http.StatusCreated, out)
}
