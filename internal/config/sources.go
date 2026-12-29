package config

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// readSources reads the defaults, the file at path (may be empty) and the environment.
func readSources(path string) (*viper.Viper, error) {
	v := viper.New()
	v.SetEnvPrefix("MCP_PROXY")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	setDefaults(v)
	if path != "" {
		v.SetConfigFile(path)
		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("config: read %s: %w", path, err)
		}
	} else if env := v.GetString("config"); env != "" {
		v.SetConfigFile(env)
		if err := v.ReadInConfig(); err != nil {
			return nil, fmt.Errorf("config: read %s: %w", env, err)
		}
	}
	return v, nil
}

// setDefaults names every setting; refuseUnknown refuses all others.
func setDefaults(v *viper.Viper) {
	for _, list := range []string{keyUsers, keyAdmins, keyEgressAllow, keyTrustedProxies, keyUpstreams, keyOAuthClients} {
		v.SetDefault(list, []string{})
	}
	v.SetDefault("base_url", DefaultBaseURL)
	v.SetDefault("listen_addr", DefaultListenAddr)
	v.SetDefault("ops_listen_addr", DefaultOpsListenAddr)
	v.SetDefault("state_dir", DefaultStateDir)
	v.SetDefault("session_ttl", DefaultSessionTTL)
	v.SetDefault(keyApprovalDurations, []string{"1h", "4h", "8h", "24h"})
	v.SetDefault(keyEgressRestrict, false)
	v.SetDefault("otp.digits", DefaultOTPDigits)
	v.SetDefault("otp.expiry", DefaultOTPExpiry)
	v.SetDefault("otp.attempts", DefaultOTPAttempts)
	v.SetDefault("otp.renotify_floor", DefaultOTPRenotifyFloor)
	v.SetDefault(keyAuditEnabled, true)
	v.SetDefault(keyAuditLogResponses, false)
	v.SetDefault("audit.retention", DefaultAuditRetention)
	v.SetDefault("oauth.token_ttl", DefaultOAuthTokenTTL)
	v.SetDefault("oauth.authorize_code_ttl", DefaultAuthorizeCodeTTL)
}
