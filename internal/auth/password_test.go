package auth

import (
	"strings"
	"testing"
)

const testPassword = "correct horse battery staple"

// TestHashAndVerify проверяет формат, успешную проверку и отказ для неверного
// пароля.
func TestHashAndVerify(t *testing.T) {
	hash, err := HashPassword(testPassword)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("hash has unexpected format: %q", hash)
	}
	if !VerifyPassword(hash, testPassword) {
		t.Error("VerifyPassword rejected the correct password")
	}
	if VerifyPassword(hash, "correct horse battery stapl3") {
		t.Error("VerifyPassword accepted a wrong password")
	}
	if VerifyPassword("", testPassword) {
		t.Error("VerifyPassword accepted an empty hash")
	}
	if VerifyPassword("not-a-hash", testPassword) {
		t.Error("VerifyPassword accepted a malformed hash")
	}
}

// TestHashPasswordValidation проверяет границы длины пароля.
func TestHashPasswordValidation(t *testing.T) {
	tests := []struct {
		name     string
		password string
		wantErr  bool
	}{
		{name: "empty", password: "", wantErr: true},
		{name: "too short", password: strings.Repeat("a", MinPasswordLength-1), wantErr: true},
		{name: "minimum", password: strings.Repeat("a", MinPasswordLength)},
		{name: "maximum", password: strings.Repeat("a", MaxPasswordLength)},
		{name: "too long", password: strings.Repeat("a", MaxPasswordLength+1), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := HashPassword(tt.password)
			if tt.wantErr && err == nil {
				t.Fatal("HashPassword accepted invalid password")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("HashPassword: %v", err)
			}
		})
	}
}

// TestHashPasswordUniqueSalt проверяет, что одинаковые пароли дают разные хеши,
// но оба проходят проверку.
func TestHashPasswordUniqueSalt(t *testing.T) {
	first, err := HashPassword(testPassword)
	if err != nil {
		t.Fatalf("HashPassword first: %v", err)
	}
	second, err := HashPassword(testPassword)
	if err != nil {
		t.Fatalf("HashPassword second: %v", err)
	}
	if first == second {
		t.Fatal("hashes of the same password are equal; salt is not random")
	}
	if !VerifyPassword(first, testPassword) || !VerifyPassword(second, testPassword) {
		t.Fatal("one of the hashes does not verify")
	}
}
