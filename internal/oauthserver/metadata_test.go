package oauthserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMetadataEndpointsAreTheServedOnes(t *testing.T) {
	s := newTestServer(t)
	mux := http.NewServeMux()
	s.RegisterDiscovery(mux)
	get := func(path string) map[string]any {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		doc := map[string]any{}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d, %v", path, rec.Code, err)
		}
		return doc
	}
	server := get(serverMetaPath)
	if _, advertised := server["registration_endpoint"]; advertised {
		t.Error("discovery advertises dynamic client registration")
	}
	for field, want := range map[string]any{"authorization_endpoint": s.cfg.BaseURL + "/oauth/authorize",
		"token_endpoint": s.cfg.BaseURL + "/oauth/token", "authorization_response_iss_parameter_supported": true} {
		if server[field] != want {
			t.Errorf("%s = %v, want %v", field, server[field], want)
		}
	}
	if got := get(resourceMetaPath)["resource"]; got != s.cfg.BaseURL+resourcePath {
		t.Errorf("resource %v", got)
	}
	if got, want := s.ResourceMetadataURL(t.Context()), s.cfg.BaseURL+resourceMetaPath+resourcePath; got != want {
		t.Errorf("metadata address %q, want %q", got, want)
	}
	if err := s.store.PruneOAuthClients(t.Context(), []string{}, s.now()); err != nil {
		t.Fatal(err)
	}
	if got := s.ResourceMetadataURL(t.Context()); got != "" {
		t.Errorf("without clients the 401 answer names %q", got)
	}
}
