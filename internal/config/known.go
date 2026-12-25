package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
)

const (
	keyUsers          = "users"
	keyAdmins         = "admins"
	keyEgressAllow    = "egress_allow"
	keyTrustedProxies = "trusted_proxies"
	keyUpstreams      = "upstreams"
	keyOAuthClients   = "oauth.clients"
	// legacySection was removed; Config.LegacyNtfy reports it.
	legacySection = "ntfy"
)

// refuseUnknown names every key of the file that is not a setting. A setting
// is what has a default.
func refuseUnknown(v *viper.Viper) error {
	defaults := viper.New()
	setDefaults(defaults)
	known := defaults.AllKeys()
	var unknown []string
	for _, key := range v.AllKeys() {
		if key == legacySection || strings.HasPrefix(key, legacySection+".") || slices.Contains(known, key) ||
			isSection(known, key) {
			continue
		}
		unknown = append(unknown, key)
	}
	return unknownSettings(unknown)
}

// isSection reports whether key has settings below it; without any it is a key
// of its own.
func isSection(known []string, key string) bool {
	return slices.ContainsFunc(known, func(k string) bool { return strings.HasPrefix(k, key+".") })
}

func unknownSettings(keys []string) error {
	errs := make([]error, 0, len(keys))
	for _, key := range slices.Sorted(slices.Values(keys)) {
		errs = append(errs, fmt.Errorf("config: unknown setting %q", key))
	}
	return errors.Join(errs...)
}

// unmarshalSlice reads a list and refuses unknown keys in its entries.
func unmarshalSlice[T any](v *viper.Viper, key string, out *[]T) error {
	var read mapstructure.Metadata
	err := v.UnmarshalKey(key, out, func(c *mapstructure.DecoderConfig) { c.Metadata = &read })
	if err != nil {
		return fmt.Errorf("config: decode %s: %w", key, err)
	}
	unknown := make([]string, 0, len(read.Unused))
	for _, name := range read.Unused {
		unknown = append(unknown, key+name) // name starts with the index, for example [0].user
	}
	return unknownSettings(unknown)
}
