package oauthserver

import (
	"encoding/json"
	"net/http"
)

const (
	resourcePath     = "/mcp"
	resourceMetaPath = "/.well-known/oauth-protected-resource"
	serverMetaPath   = "/.well-known/oauth-authorization-server"
)

// RegisterDiscovery serves the metadata that lets an MCP client find this
// server (RFC 9728 and RFC 8414). Without registered clients nobody can use the
// flow, so there is nothing to find.
func (s *Server) RegisterDiscovery(mux *http.ServeMux) {
	if !s.discoverable() {
		return
	}
	resource := publicJSON(map[string]any{
		"resource":                 s.cfg.BaseURL + resourcePath,
		"resource_name":            "mcp-auth-proxy",
		"authorization_servers":    []string{s.cfg.BaseURL},
		"bearer_methods_supported": []string{"header"},
	})
	mux.Handle("GET "+resourceMetaPath, resource)
	mux.Handle("GET "+resourceMetaPath+resourcePath, resource)
	mux.Handle("GET "+serverMetaPath, publicJSON(map[string]any{
		"issuer":                                s.cfg.BaseURL,
		"authorization_endpoint":                s.cfg.BaseURL + "/oauth/authorize",
		"token_endpoint":                        s.cfg.BaseURL + "/oauth/token",
		"response_types_supported":              []string{"code"},
		"response_modes_supported":              []string{"query"},
		"grant_types_supported":                 []string{"authorization_code"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		// Every redirect names the issuer (RFC 9207).
		"authorization_response_iss_parameter_supported": true,
	}))
}

// ResourceMetadataURL is for the WWW-Authenticate header of /mcp, or empty.
func (s *Server) ResourceMetadataURL() string {
	if !s.discoverable() {
		return ""
	}
	return s.cfg.BaseURL + resourceMetaPath + resourcePath
}

func (s *Server) discoverable() bool { return len(s.cfg.OAuth.Clients) > 0 }

// publicJSON answers with doc, also to scripts of other sites: MCP clients can
// run in a browser, and the document has nothing private.
func publicJSON(doc map[string]any) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})
}
