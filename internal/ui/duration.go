package ui

import (
	"fmt"
	"strings"
	"time"
)

// FormatDuration renders a duration without zero parts (8h, 1h30m, 1h5s), in a form
// that time.ParseDuration reads back exactly.
func FormatDuration(d time.Duration) string {
	var b strings.Builder
	for _, u := range []struct {
		size time.Duration
		name string
	}{{time.Hour, "h"}, {time.Minute, "m"}} {
		if n := d / u.size; n > 0 {
			fmt.Fprintf(&b, "%d%s", n, u.name)
		}
		d %= u.size
	}
	if d > 0 || b.Len() == 0 {
		b.WriteString(d.String()) // seconds, with their fraction if any
	}
	return b.String()
}
