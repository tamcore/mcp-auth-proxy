package config

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// providerPurpose separates these identifiers from other uses of the same key.
const providerPurpose = "upstream-provider\x00"

// WithProviders returns the configured upstreams with their Provider. It is a
// keyed hash of the name, the address or command, and the headers: it changes
// when any of them does, and tells nothing about a credential in a header
// without the key. The proxy cannot know whether a new credential is for the
// same account, so it counts as another one.
func WithProviders(ups []UpstreamConfig, key []byte) []UpstreamConfig {
	out := make([]UpstreamConfig, len(ups))
	for i, u := range ups {
		mac := hmac.New(sha256.New, key)
		// fmt prints a map in the order of its keys.
		_, _ = fmt.Fprintf(mac, "%s%q %q %q %q", providerPurpose, u.Name, u.URL, u.Command, u.Headers)
		u.KeyedID = "config:" + hex.EncodeToString(mac.Sum(nil))
		out[i] = u
	}
	return out
}

// Provider identifies the server behind a name and the account that the proxy
// uses there. For an own server it is the row ID. A URL edit moves saved
// grants to the new ID and leaves pending approvals on the old one. A configured
// server without WithProviders has an empty provider and matches nothing.
// upstream.ProviderOf adds the link of a user at a server with oauth.
func (u *UpstreamConfig) Provider() string {
	if u.OwnID != "" {
		return "own:" + u.OwnID
	}
	return u.KeyedID
}
