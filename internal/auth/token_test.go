package auth

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// TestGenerateTokenFormat проверяет префикс, длину и состав токена.
func TestGenerateTokenFormat(t *testing.T) {
	raw, hash, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}

	if !strings.HasPrefix(raw, Prefix) {
		t.Fatalf("token %q does not start with %q", raw, Prefix)
	}
	if len(raw) != tokenLength {
		t.Fatalf("token length = %d, want %d", len(raw), tokenLength)
	}
	if strings.Contains(raw, "=") {
		t.Fatalf("token %q contains base64 padding", raw)
	}

	payload := strings.TrimPrefix(raw, Prefix)
	decoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatalf("token payload is not base64url: %v", err)
	}
	if len(decoded) != tokenBytes {
		t.Fatalf("decoded token length = %d, want %d", len(decoded), tokenBytes)
	}

	if len(hash) != 32 {
		t.Fatalf("hash length = %d, want 32", len(hash))
	}
	if !bytes.Equal(hash, HashToken(raw)) {
		t.Fatal("GenerateToken hash differs from HashToken(raw)")
	}
}

// TestHashTokenDeterministic проверяет, что хеш зависит только от токена.
func TestHashTokenDeterministic(t *testing.T) {
	const raw = Prefix + "fixed-token-value"

	first := HashToken(raw)
	second := HashToken(raw)
	if !bytes.Equal(first, second) {
		t.Fatal("HashToken is not deterministic")
	}
	if len(first) != 32 {
		t.Fatalf("hash length = %d, want 32", len(first))
	}
	if bytes.Equal(first, HashToken(raw+"x")) {
		t.Fatal("different tokens produced the same hash")
	}
}

// TestGenerateTokenUnique проверяет, что генератор не повторяет токены.
func TestGenerateTokenUnique(t *testing.T) {
	seen := make(map[string]struct{}, 128)
	for i := 0; i < 128; i++ {
		raw, _, err := GenerateToken()
		if err != nil {
			t.Fatalf("GenerateToken #%d: %v", i, err)
		}
		if _, ok := seen[raw]; ok {
			t.Fatalf("GenerateToken returned duplicate token %q", raw)
		}
		seen[raw] = struct{}{}
	}
}
