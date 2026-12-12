package schedule

import (
	"testing"
	"time"
)

func TestParseWindow(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		tz   string
		ok   bool
		want string
	}{
		{"default", "02:00-04:00", "Asia/Yekaterinburg", true, "02:00-04:00"},
		{"utc", "00:00-23:59", "UTC", true, "00:00-23:59"},
		{"bad format", "02:00", "UTC", false, ""},
		{"bad clock", "aa:bb-04:00", "UTC", false, ""},
		{"inverted", "04:00-02:00", "UTC", false, ""},
		{"equal", "02:00-02:00", "UTC", false, ""},
		{"bad timezone", "02:00-04:00", "Mars/Olympus", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			window, err := ParseWindow(tt.raw, tt.tz)
			if tt.ok && err != nil {
				t.Fatalf("ParseWindow: %v", err)
			}
			if !tt.ok && err == nil {
				t.Fatal("expected error")
			}
			if tt.ok && window.String() != tt.want {
				t.Errorf("window = %q, want %q", window.String(), tt.want)
			}
		})
	}
}

func TestWindowContains(t *testing.T) {
	window, err := ParseWindow("02:00-04:00", "Asia/Yekaterinburg")
	if err != nil {
		t.Fatalf("ParseWindow: %v", err)
	}

	tests := []struct {
		name string
		t    time.Time
		want bool
	}{
		{"start is inclusive", time.Date(2026, 1, 15, 2, 0, 0, 0, window.Location()), true},
		{"inside", time.Date(2026, 1, 15, 3, 30, 0, 0, window.Location()), true},
		{"last minute", time.Date(2026, 1, 15, 3, 59, 0, 0, window.Location()), true},
		{"end is exclusive", time.Date(2026, 1, 15, 4, 0, 0, 0, window.Location()), false},
		{"before", time.Date(2026, 1, 15, 1, 59, 0, 0, window.Location()), false},
		{"after", time.Date(2026, 1, 15, 12, 0, 0, 0, window.Location()), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := window.Contains(tt.t); got != tt.want {
				t.Errorf("Contains(%v) = %v, want %v", tt.t, got, tt.want)
			}
		})
	}
}

func TestWindowContainsDifferentZones(t *testing.T) {
	window, err := ParseWindow("02:00-04:00", "Asia/Yekaterinburg")
	if err != nil {
		t.Fatalf("ParseWindow: %v", err)
	}

	// 21:00 UTC = 02:00 +05:00 — внутри окна.
	insideUTC := time.Date(2026, 1, 15, 21, 0, 0, 0, time.UTC)
	if !window.Contains(insideUTC) {
		t.Error("21:00 UTC must be inside 02:00-04:00 Asia/Yekaterinburg")
	}

	// Тот же момент, представленный в другой таймзоне, остаётся внутри окна.
	newYork, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatalf("LoadLocation: %v", err)
	}
	if !window.Contains(insideUTC.In(newYork)) {
		t.Error("the same instant must stay inside the window regardless of its location")
	}

	// Окно с теми же границами в UTC для этого момента уже закрыто.
	utcWindow, err := ParseWindow("02:00-04:00", "UTC")
	if err != nil {
		t.Fatalf("ParseWindow UTC: %v", err)
	}
	if utcWindow.Contains(insideUTC) {
		t.Error("21:00 UTC must be outside the UTC window")
	}

	// 07:00 UTC = 02:00 America/New_York — граница окна в этой зоне.
	nyWindow, err := ParseWindow("02:00-04:00", "America/New_York")
	if err != nil {
		t.Fatalf("ParseWindow New York: %v", err)
	}
	if !nyWindow.Contains(time.Date(2026, 1, 15, 7, 0, 0, 0, time.UTC)) {
		t.Error("07:00 UTC must be inside 02:00-04:00 America/New_York")
	}
	if nyWindow.Contains(time.Date(2026, 1, 15, 21, 0, 0, 0, time.UTC)) {
		t.Error("21:00 UTC must be outside 02:00-04:00 America/New_York")
	}
}

func TestWindowNextStart(t *testing.T) {
	window, err := ParseWindow("02:00-04:00", "Asia/Yekaterinburg")
	if err != nil {
		t.Fatalf("ParseWindow: %v", err)
	}
	loc := window.Location()

	tests := []struct {
		name string
		t    time.Time
		want time.Time
	}{
		{
			name: "before window stays today",
			t:    time.Date(2026, 1, 15, 1, 0, 0, 0, loc),
			want: time.Date(2026, 1, 15, 2, 0, 0, 0, loc),
		},
		{
			name: "inside window starts immediately",
			t:    time.Date(2026, 1, 15, 3, 0, 0, 0, loc),
			want: time.Date(2026, 1, 15, 3, 0, 0, 0, loc),
		},
		{
			name: "after window crosses midnight",
			t:    time.Date(2026, 1, 15, 23, 30, 0, 0, loc),
			want: time.Date(2026, 1, 16, 2, 0, 0, 0, loc),
		},
		{
			name: "at end goes to next day",
			t:    time.Date(2026, 1, 15, 4, 0, 0, 0, loc),
			want: time.Date(2026, 1, 16, 2, 0, 0, 0, loc),
		},
		{
			name: "UTC input converts to window zone",
			t:    time.Date(2026, 1, 15, 20, 0, 0, 0, time.UTC),
			want: time.Date(2026, 1, 16, 2, 0, 0, 0, loc),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := window.NextStart(tt.t); !got.Equal(tt.want) {
				t.Errorf("NextStart(%v) = %v, want %v", tt.t, got, tt.want)
			}
		})
	}
}

func TestWindowEmpty(t *testing.T) {
	var window Window
	now := time.Now()
	if window.Contains(now) {
		t.Error("zero window must not contain anything")
	}
	if got := window.NextStart(now); !got.Equal(now) {
		t.Errorf("zero window NextStart = %v, want input time", got)
	}
	if window.String() != "" {
		t.Errorf("zero window String = %q, want empty", window.String())
	}
}
