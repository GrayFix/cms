package sshconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestValidateKeyMaterial(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	privatePEM := string(pem.EncodeToMemory(block))
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	publicKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))

	got, err := validateKeyMaterial(privatePEM, "", "")
	if err != nil {
		t.Fatalf("validate private key: %v", err)
	}
	if got != publicKey {
		t.Errorf("derived public key = %q, want %q", got, publicKey)
	}
	if _, err := validateKeyMaterial(privatePEM, "", publicKey); err != nil {
		t.Errorf("matching public key rejected: %v", err)
	}
	if _, err := validateKeyMaterial("not a key", "", ""); err == nil {
		t.Error("invalid private key accepted")
	}
	if _, err := validateKeyMaterial(privatePEM, "", "ssh-ed25519 AAAA"); err == nil {
		t.Error("invalid public key accepted")
	}
}

func TestValidateKeyMaterialPasswordOnly(t *testing.T) {
	if _, err := validateKeyMaterial("", "secret", ""); err != nil {
		t.Fatalf("password-only key rejected: %v", err)
	}
	if _, err := validateKeyMaterial("", "", ""); err == nil {
		t.Error("empty key material accepted")
	}
}
