package settings

import "testing"

func TestEffectiveOIDCRedirectURL(t *testing.T) {
	tests := []struct {
		name string
		g    Global
		want string
	}{
		{
			name: "explicit redirect wins",
			g:    Global{OIDCRedirectURL: "https://auth.example.com/callback", PublicBaseURL: "https://cms.example.com"},
			want: "https://auth.example.com/callback",
		},
		{
			name: "derived from public base",
			g:    Global{PublicBaseURL: "https://cms.example.com/"},
			want: "https://cms.example.com/auth/callback",
		},
		{
			name: "empty",
			g:    Global{},
			want: "",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.g.EffectiveOIDCRedirectURL(); got != test.want {
				t.Errorf("EffectiveOIDCRedirectURL() = %q, want %q", got, test.want)
			}
		})
	}
}
