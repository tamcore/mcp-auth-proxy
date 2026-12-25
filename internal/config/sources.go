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

func setDefaults(v *viper.Viper) {
	v.SetDefault("base_url", DefaultBaseURL)
	v.SetDefault("listen_addr", DefaultListenAddr)
	v.SetDefault("ops_listen_addr", DefaultOpsListenAddr)
	v.SetDefault("state_dir", DefaultStateDir)
	v.SetDefault("session_ttl", DefaultSessionTTL)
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

func unmarshalSlice[T any](v *viper.Viper, key string, out *[]T) error {
	if err := v.UnmarshalKey(key, out); err != nil {
		return fmt.Errorf("config: decode %s: %w", key, err)
	}
	return nil
}
