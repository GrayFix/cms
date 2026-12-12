package keystore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testKEK возвращает детерминированный 32-байтный ключ для тестов.
func testKEK(seed byte) []byte {
	kek := make([]byte, KeySize)
	for i := range kek {
		kek[i] = seed + byte(i)
	}
	return kek
}

func TestRoundTrip(t *testing.T) {
	ks, err := New(testKEK(1), "local-v1")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	plaintext := []byte("-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----")
	ciphertext, dekEnc, kekID, err := ks.Encrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if kekID != "local-v1" {
		t.Errorf("kekID = %q, want local-v1", kekID)
	}
	if bytes.Contains(ciphertext, plaintext) {
		t.Fatal("ciphertext contains plaintext")
	}
	if bytes.Equal(ciphertext, plaintext) {
		t.Fatal("ciphertext equals plaintext")
	}

	got, err := ks.Decrypt(context.Background(), ciphertext, dekEnc, kekID)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt = %q, want %q", got, plaintext)
	}
}

func TestEncryptUsesFreshDEK(t *testing.T) {
	ks, err := New(testKEK(2), "local-v1")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	plaintext := []byte("same key")
	firstCT, firstDEK, _, err := ks.Encrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("Encrypt first: %v", err)
	}
	secondCT, secondDEK, _, err := ks.Encrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("Encrypt second: %v", err)
	}

	if bytes.Equal(firstCT, secondCT) || bytes.Equal(firstDEK, secondDEK) {
		t.Fatal("two encryptions reused DEK or nonce")
	}
}

func TestWrongKEK(t *testing.T) {
	first, err := New(testKEK(3), "local-v1")
	if err != nil {
		t.Fatalf("New first: %v", err)
	}
	second, err := New(testKEK(4), "local-v1")
	if err != nil {
		t.Fatalf("New second: %v", err)
	}

	ciphertext, dekEnc, kekID, err := first.Encrypt(context.Background(), []byte("key"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := second.Decrypt(context.Background(), ciphertext, dekEnc, kekID); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("Decrypt with wrong KEK error = %v, want ErrInvalidCiphertext", err)
	}
}

func TestUnknownKEKID(t *testing.T) {
	ks, err := New(testKEK(5), "local-v1")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ciphertext, dekEnc, _, err := ks.Encrypt(context.Background(), []byte("key"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := ks.Decrypt(context.Background(), ciphertext, dekEnc, "local-v2"); !errors.Is(err, ErrUnknownKEK) {
		t.Fatalf("Decrypt with unknown kek id error = %v, want ErrUnknownKEK", err)
	}
}

func TestCorruptedCiphertext(t *testing.T) {
	ks, err := New(testKEK(6), "local-v1")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ciphertext, dekEnc, kekID, err := ks.Encrypt(context.Background(), []byte("key"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	tests := []struct {
		name       string
		ciphertext []byte
		dekEnc     []byte
	}{
		{"short key ciphertext", []byte("short"), dekEnc},
		{"tampered key ciphertext", flipLast(ciphertext), dekEnc},
		{"tampered DEK", ciphertext, flipLast(dekEnc)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ks.Decrypt(context.Background(), tt.ciphertext, tt.dekEnc, kekID); !errors.Is(err, ErrInvalidCiphertext) {
				t.Fatalf("Decrypt error = %v, want ErrInvalidCiphertext", err)
			}
		})
	}
}

func TestNewInvalidKEK(t *testing.T) {
	for _, size := range []int{0, 16, 31, 33} {
		if _, err := New(make([]byte, size), "local-v1"); !errors.Is(err, ErrInvalidKEK) {
			t.Errorf("New(%d bytes) error = %v, want ErrInvalidKEK", size, err)
		}
	}
	if _, err := New(testKEK(7), ""); err == nil {
		t.Error("New with empty kek id returned nil error")
	}
}

func TestNewFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kek")
	if err := os.WriteFile(path, testKEK(8), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	ks, err := NewFromFile(path, "local-v1")
	if err != nil {
		t.Fatalf("NewFromFile: %v", err)
	}
	plaintext := []byte("key")
	ciphertext, dekEnc, kekID, err := ks.Encrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	got, err := ks.Decrypt(context.Background(), ciphertext, dekEnc, kekID)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt = %q, %v", got, err)
	}
}

func TestNewFromFileInvalidLength(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kek")
	if err := os.WriteFile(path, make([]byte, 31), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := NewFromFile(path, "local-v1"); !errors.Is(err, ErrInvalidKEK) {
		t.Fatalf("NewFromFile error = %v, want ErrInvalidKEK", err)
	}
}

func TestNewFromFileMissing(t *testing.T) {
	if _, err := NewFromFile(filepath.Join(t.TempDir(), "missing"), "local-v1"); err == nil {
		t.Fatal("NewFromFile(missing) returned nil error")
	}
}

func TestErrorDoesNotLeakKey(t *testing.T) {
	kek := testKEK(9)
	ks, err := New(kek, "local-v1")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	plaintext := []byte("super-secret-private-key")
	ciphertext, dekEnc, kekID, err := ks.Encrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	_, err = ks.Decrypt(context.Background(), flipLast(ciphertext), dekEnc, kekID)
	if err == nil {
		t.Fatal("Decrypt should fail")
	}
	if strings.Contains(err.Error(), string(plaintext)) {
		t.Fatalf("error leaks plaintext: %v", err)
	}
	if strings.Contains(err.Error(), string(kek)) {
		t.Fatalf("error leaks KEK: %v", err)
	}
}

func TestAccountKeyRoundTrip(t *testing.T) {
	ks, err := New(testKEK(10), "local-v1")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	plaintext := []byte("account-key")
	ciphertext, kekID, err := EncryptAccountKey(context.Background(), ks, plaintext)
	if err != nil {
		t.Fatalf("EncryptAccountKey: %v", err)
	}
	if kekID != "local-v1" {
		t.Errorf("kekID = %q, want local-v1", kekID)
	}

	got, err := DecryptAccountKey(context.Background(), ks, ciphertext, kekID)
	if err != nil {
		t.Fatalf("DecryptAccountKey: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("DecryptAccountKey = %q, want %q", got, plaintext)
	}

	if _, err := DecryptAccountKey(context.Background(), ks, ciphertext, "local-v2"); !errors.Is(err, ErrUnknownKEK) {
		t.Fatalf("DecryptAccountKey with unknown kek id error = %v, want ErrUnknownKEK", err)
	}
}

// flipLast портит последний байт, не меняя длину.
func flipLast(b []byte) []byte {
	out := append([]byte(nil), b...)
	if len(out) > 0 {
		out[len(out)-1] ^= 0xff
	}
	return out
}
