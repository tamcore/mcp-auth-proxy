package webui

import (
	"testing"
	"time"
)

func TestFormatTTL(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "0s", 90 * time.Second: "1m30s", 70 * time.Second: "1m10s", time.Minute: "1m", 90 * time.Minute: "1h30m",
		8 * time.Hour: "8h", time.Hour + 5*time.Second: "1h5s", time.Hour + 20*time.Minute + 50*time.Second: "1h20m50s",
		168 * time.Hour: "168h", 720 * time.Hour: "720h", 1500 * time.Millisecond: "1s",
	} {
		if got := formatTTL(d); got != want {
			t.Errorf("formatTTL(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestEverySupportedTTLRoundTrips(t *testing.T) {
	for d := minKeyTTL; d <= maxKeyTTL; d += time.Second {
		s := formatTTL(d)
		if got, err := parseKeyTTL(s); err != nil || got != int64(d/time.Second) {
			t.Fatalf("%v renders as %q, which reads as %d, %v", d, s, got, err)
		}
	}
}

func TestFractionalSecondsAreRefused(t *testing.T) {
	for _, in := range []string{"90.5s", "1m0.001s"} {
		if got, err := parseKeyTTL(in); err == nil {
			t.Errorf("parseKeyTTL(%q) = %d, want an error", in, got)
		}
	}
	if got, err := parseKeyTTL("1.5h"); err != nil || got != 5400 {
		t.Errorf("parseKeyTTL(1.5h) = %d, %v; want 5400", got, err)
	}
}
