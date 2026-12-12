package deploy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"cms/internal/domain"
)

func TestParseSSHCommands(t *testing.T) {
	config := validSSHConfig()
	config["pre_commands"] = `[["nginx","-t"],["systemctl","reload","nginx"]]`
	config["post_commands"] = `[["echo","done"]]`

	cfg, err := parseSSHConfig(config)
	if err != nil {
		t.Fatalf("parseSSHConfig: %v", err)
	}
	if len(cfg.PreCommands) != 2 || cfg.PreCommands[0][0] != "nginx" {
		t.Errorf("pre commands = %v", cfg.PreCommands)
	}
	if len(cfg.PostCommands) != 1 || cfg.PostCommands[0][1] != "done" {
		t.Errorf("post commands = %v", cfg.PostCommands)
	}
	if cfg.Port != 2222 || cfg.User != "deployer" {
		t.Errorf("config = %+v", cfg)
	}
}

func TestParseSSHPortDefaultsTo22(t *testing.T) {
	config := validSSHConfig()
	delete(config, "port")
	cfg, err := parseSSHConfig(config)
	if err != nil {
		t.Fatalf("parseSSHConfig: %v", err)
	}
	if cfg.Port != 22 {
		t.Errorf("port = %d, want 22", cfg.Port)
	}
}

func TestSSHHostKeyFingerprintCallback(t *testing.T) {
	_, firstKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	first, err := ssh.NewSignerFromKey(firstKey)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	_, secondKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	second, err := ssh.NewSignerFromKey(secondKey)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	callback := hostKeyFingerprintCallback(ssh.FingerprintSHA256(first.PublicKey()), false)
	if err := callback("example.com", nil, first.PublicKey()); err != nil {
		t.Errorf("matching fingerprint rejected: %v", err)
	}

	err = callback("example.com", nil, second.PublicKey())
	if err == nil {
		t.Fatal("mismatched fingerprint accepted")
	}
	if !strings.Contains(err.Error(), "mismatch") {
		t.Errorf("error = %v", err)
	}
	// Р’ РѕС€РёР±РєРµ РїСѓР±Р»РёС‡РЅС‹Рµ РѕС‚РїРµС‡Р°С‚РєРё, Р° РЅРµ РєР»СЋС‡РµРІРѕР№ РјР°С‚РµСЂРёР°Р».
	if strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Errorf("error leaks key material: %v", err)
	}

	if err := hostKeyFingerprintCallback("", false)("example.com", nil, first.PublicKey()); err == nil {
		t.Error("empty fingerprint accepted")
	}
}

func TestParseSSHConfigAllowsIgnoredHostKey(t *testing.T) {
	config := validSSHConfig()
	delete(config, "host_key_fingerprint")
	config["host_key_ignore"] = "true"
	cfg, err := parseSSHConfig(config)
	if err != nil {
		t.Fatalf("parseSSHConfig: %v", err)
	}
	if !cfg.HostKeyIgnore {
		t.Error("HostKeyIgnore = false, want true")
	}
	if cfg.HostKeyFingerprint != "" {
		t.Errorf("fingerprint = %q, want empty", cfg.HostKeyFingerprint)
	}
}

func TestSSHFilesUseKeyMode0600(t *testing.T) {
	cfg, err := parseSSHConfig(validSSHConfig())
	if err != nil {
		t.Fatalf("parseSSHConfig: %v", err)
	}
	target := &sshTarget{cfg: cfg}
	files := target.files(Bundle{CertPEM: "CERT", ChainPEM: "CHAIN", KeyPEM: "KEY"})
	if len(files) != 3 {
		t.Fatalf("files = %d, want 3", len(files))
	}

	modes := make(map[string]uint32, len(files))
	for _, file := range files {
		modes[file.path] = uint32(file.mode.Perm())
		if !strings.HasPrefix(file.path, "/etc/nginx/ssl/") {
			t.Errorf("path = %q", file.path)
		}
	}
	if modes["/etc/nginx/ssl/site.key"] != 0o600 {
		t.Errorf("key mode = %o, want 600", modes["/etc/nginx/ssl/site.key"])
	}
	if modes["/etc/nginx/ssl/site.crt"] != 0o644 {
		t.Errorf("cert mode = %o, want 644", modes["/etc/nginx/ssl/site.crt"])
	}

	// Р¦РµРїРѕС‡РєР° РЅРµ Р·Р°РґР°РЅР° вЂ” С„Р°Р№Р» РЅРµ Р·Р°РіСЂСѓР¶Р°РµС‚СЃСЏ.
	cfg.RemoteChain = ""
	target = &sshTarget{cfg: cfg}
	if files := target.files(Bundle{CertPEM: "CERT", KeyPEM: "KEY"}); len(files) != 2 {
		t.Errorf("files = %d, want 2", len(files))
	}
}

func TestSSHDeliverWrapsDialErrorWithoutSecret(t *testing.T) {
	target, err := newSSHTarget(validSSHConfig(), []byte(`{"password":"topsecret"}`))
	if err != nil {
		t.Fatalf("newSSHTarget: %v", err)
	}
	sshTarget, ok := target.(*sshTarget)
	if !ok {
		t.Fatalf("target type = %T", target)
	}
	sshTarget.dial = func(context.Context, sshConfig, []ssh.AuthMethod, ssh.HostKeyCallback) (*ssh.Client, error) {
		return nil, errors.New("connection refused")
	}

	err = target.Deliver(context.Background(), Bundle{CertPEM: "CERT", KeyPEM: "KEY"})
	if err == nil {
		t.Fatal("Deliver accepted failed dial")
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("error = %v", err)
	}
	if strings.Contains(err.Error(), "topsecret") {
		t.Errorf("error leaks secret: %v", err)
	}
}

func TestSSHTargetRejectsEmptySecret(t *testing.T) {
	target, err := newSSHTarget(validSSHConfig(), nil)
	if err == nil && target != nil {
		t.Fatal("newSSHTarget accepted empty secret")
	}
	if !errors.Is(err, domain.ErrValidation) {
		t.Errorf("error = %v, want validation", err)
	}

	_, err = newSSHTarget(validSSHConfig(), []byte(`{}`))
	if !errors.Is(err, domain.ErrValidation) {
		t.Errorf("empty object error = %v, want validation", err)
	}

	_, err = newSSHTarget(validSSHConfig(), []byte(`not-json`))
	if !errors.Is(err, domain.ErrValidation) {
		t.Errorf("broken secret error = %v, want validation", err)
	}
}
