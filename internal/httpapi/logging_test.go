package httpapi

import "testing"

func TestRedactPath(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"/invite/abc123", "/invite/{token}"},
		{"/invite/abc123/", "/invite/{token}"},
		{"/members", "/members"},
		{"/api/v1/invitations", "/api/v1/invitations"},
	}
	for _, tc := range tests {
		if got := redactPath(tc.in); got != tc.want {
			t.Errorf("redactPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
