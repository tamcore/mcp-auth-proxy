package config

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/spf13/viper"
)

const (
	keyEgressRestrict    = "egress_restrict"
	keyAuditEnabled      = "audit.enabled"
	keyAuditLogResponses = "audit.log_responses"
)

func booleanKeys() []string {
	return []string{keyEgressRestrict, keyAuditEnabled, keyAuditLogResponses}
}

// readBooleans refuses what viper would silently read as false.
func readBooleans(v *viper.Viper) (map[string]bool, error) {
	out := map[string]bool{}
	var errs []error
	for _, key := range booleanKeys() {
		value, err := strconv.ParseBool(fmt.Sprint(v.Get(key)))
		if err != nil {
			errs = append(errs, fmt.Errorf("config: %s must be true or false", key))
		}
		out[key] = value
	}
	return out, errors.Join(errs...)
}
