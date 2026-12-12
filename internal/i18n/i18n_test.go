package i18n

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestT проверяет русский, английский и fallback-поведение.
func TestT(t *testing.T) {
	if got := T(RU, "nav.dashboard"); got != "Обзор" {
		t.Errorf("T(RU, nav.dashboard) = %q", got)
	}
	if got := T(EN, "nav.dashboard"); got != "Overview" {
		t.Errorf("T(EN, nav.dashboard) = %q", got)
	}
	if got := T(Lang("de"), "nav.dashboard"); got != "Обзор" {
		t.Errorf("T(unknown lang) = %q, want RU fallback", got)
	}
	if got := T(EN, "missing.key"); got != "missing.key" {
		t.Errorf("T(missing) = %q, want key", got)
	}
}

// TestFromRequest проверяет cookie, Accept-Language и значение по умолчанию.
func TestFromRequest(t *testing.T) {
	tests := []struct {
		name   string
		cookie string
		accept string
		want   Lang
	}{
		{name: "default", want: RU},
		{name: "cookie en", cookie: "en", accept: "ru", want: EN},
		{name: "invalid cookie falls back to accept", cookie: "de", accept: "en-US,en;q=0.9", want: EN},
		{name: "accept ru", accept: "ru-RU,ru;q=0.9,en;q=0.8", want: RU},
		{name: "accept q order", accept: "en;q=0.4,ru;q=0.9", want: RU},
		{name: "zero q skipped", accept: "ru;q=0,en;q=0.5", want: EN},
		{name: "unknown", accept: "de-DE", want: RU},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			if tt.cookie != "" {
				r.AddCookie(&http.Cookie{Name: LangCookie, Value: tt.cookie})
			}
			if tt.accept != "" {
				r.Header.Set("Accept-Language", tt.accept)
			}
			if got := FromRequest(r); got != tt.want {
				t.Errorf("FromRequest = %q, want %q", got, tt.want)
			}
		})
	}
}
