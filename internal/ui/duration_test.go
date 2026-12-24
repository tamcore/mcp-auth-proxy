package ui

import (
	"testing"
	"time"
)

func TestFormatDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "0s", 90 * time.Second: "1m30s", 70 * time.Second: "1m10s", time.Minute: "1m", 90 * time.Minute: "1h30m",
		8 * time.Hour: "8h", time.Hour + 5*time.Second: "1h5s", time.Hour + 20*time.Minute + 50*time.Second: "1h20m50s",
		168 * time.Hour: "168h", 720 * time.Hour: "720h", 1500 * time.Millisecond: "1.5s",
		500 * time.Millisecond: "500ms", 8*time.Hour + 250*time.Millisecond: "8h250ms", 61500 * time.Millisecond: "1m1.5s",
	} {
		got := FormatDuration(d)
		if got != want {
			t.Errorf("FormatDuration(%v) = %q, want %q", d, got, want)
		}
		if back, err := time.ParseDuration(got); err != nil || back != d {
			t.Errorf("%q reads back as %v, %v; want %v", got, back, err, d)
		}
	}
}
