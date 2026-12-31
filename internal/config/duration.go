package config

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// minDurations has the smallest useful value of each duration setting.
func minDurations() map[string]time.Duration {
	return map[string]time.Duration{
		"session_ttl":              time.Second,
		"otp.expiry":               time.Second,
		"otp.renotify_floor":       0,
		"audit.retention":          time.Minute,
		"oauth.token_ttl":          time.Second,
		"oauth.authorize_code_ttl": time.Second,
	}
}

func readDurations(v *viper.Viper) (map[string]time.Duration, error) {
	out := map[string]time.Duration{}
	var errs []error
	for key, least := range minDurations() {
		d, err := parseDuration(v.Get(key))
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("config: %s: %w", key, err))
		case d < least:
			errs = append(errs, fmt.Errorf("config: %s must be at least %s", key, least))
		}
		out[key] = d
	}
	return out, errors.Join(errs...)
}

var errNoUnit = errors.New(`needs a duration with a unit, for example "90s", "30m" or "720h"`)

// parseDuration refuses a plain number, which would count as nanoseconds, and
// also zero without a unit.
func parseDuration(raw any) (time.Duration, error) {
	switch value := raw.(type) {
	case time.Duration: // a default
		return value, nil
	case string:
		d, err := time.ParseDuration(value)
		if err != nil || strings.TrimLeft(value, "+-") == "0" { // the only number that ParseDuration takes
			return 0, errNoUnit
		}
		return d, nil
	}
	return 0, errNoUnit
}

const (
	keyApprovalDurations = "approval_durations"
	MinKeyTTL            = time.Minute
	MaxKeyTTL            = 7 * 24 * time.Hour
)

// ValidKeyTTL bounds explicit session lengths, including one-off approvals.
func ValidKeyTTL(d time.Duration) bool {
	return d >= MinKeyTTL && d <= MaxKeyTTL && d%time.Second == 0
}

func readApprovalDurations(v *viper.Viper) ([]time.Duration, error) {
	values := v.GetStringSlice(keyApprovalDurations)
	if values == nil {
		return nil, fmt.Errorf("config: %s must be a list of durations", keyApprovalDurations)
	}
	out := make([]time.Duration, 0, len(values))
	seen := make(map[time.Duration]bool, len(values))
	for _, value := range values {
		d, err := parseDuration(value)
		if err != nil || !ValidKeyTTL(d) || seen[d] {
			return nil, fmt.Errorf("config: %s must contain distinct durations in whole seconds from 1m to 168h",
				keyApprovalDurations)
		}
		seen[d] = true
		out = append(out, d)
	}
	return out, nil
}
