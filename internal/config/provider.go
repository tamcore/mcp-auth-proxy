package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Provider identifies the server behind a name and the account that the proxy
// uses there: whose server it is, and a fingerprint of its name, its address or
// command, and its headers. It changes when any of them does, so what an owner
// allowed for one server or account never passes to another one. The proxy cannot
// know whether a new credential is for the same account, so it counts as another.
// upstream.ProviderOf adds the link of a user at a server with oauth.
func (u *UpstreamConfig) Provider() string {
	kind := "config"
	if u.OwnID != "" {
		kind = "own:" + u.OwnID
	}
	// fmt prints a map in the order of its keys.
	sum := sha256.Sum256(fmt.Appendf(nil, "%q %q %q %q", u.Name, u.URL, u.Command, u.Headers))
	return kind + ":" + hex.EncodeToString(sum[:16])
}
