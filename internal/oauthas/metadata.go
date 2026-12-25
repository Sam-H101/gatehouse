package oauthas

import (
	"context"
	"encoding/json"
	"net/http"
)

// describe writes what clients can read about this server (RFC 8414). It never changes while the process runs.
func (s *Server) describe() ([]byte, error) {
	m, err := s.provider.NewOAuth2AuthorizationServerMetadata(context.Background())
	if err != nil {
		return nil, err
	}
	return json.Marshal(m) // the types of the library know only this package
}

func (s *Server) showMetadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(s.metadata)
}
