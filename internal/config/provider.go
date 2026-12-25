package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Provider identifies the server behind a name: whose it is, and a fingerprint
// of its name and its address or command. It changes when any of them does, so
// what an owner allowed for one server never passes to a replacement. Headers
// and OAuth settings are not part of it: a new token is still the same server.
// upstream.ProviderOf adds the link of a user at a server with oauth.
func (u *UpstreamConfig) Provider() string {
	kind := "config"
	if u.OwnID != "" {
		kind = "own:" + u.OwnID
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%q %q %q", u.Name, u.URL, u.Command))
	return kind + ":" + hex.EncodeToString(sum[:16])
}
