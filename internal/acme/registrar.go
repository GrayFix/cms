package acme

import "context"

const (
	// LetsEncryptDirectoryURL — production directory Let's Encrypt.
	LetsEncryptDirectoryURL = "https://acme-v02.api.letsencrypt.org/directory"
	// LetsEncryptStagingDirectoryURL — staging directory Let's Encrypt.
	LetsEncryptStagingDirectoryURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// DirectoryURL возвращает directory URL Let's Encrypt для нужного режима.
func DirectoryURL(staging bool) string {
	if staging {
		return LetsEncryptStagingDirectoryURL
	}
	return LetsEncryptDirectoryURL
}

// Registrar регистрирует ACME-аккаунт. Интерфейс позволяет тестировать
// инициализацию issuer без сети.
type Registrar interface {
	Register(ctx context.Context, email string, keyPEM []byte, directoryURL string) (registrationURL string, err error)
}

// LegoRegistrar — Registrar на lego v5.
type LegoRegistrar struct {
	Config Config
}

// Register регистрирует аккаунт и возвращает его URL. Пустой directoryURL
// означает URL из Config.
func (r LegoRegistrar) Register(ctx context.Context, email string, keyPEM []byte, directoryURL string) (string, error) {
	cfg := r.Config
	if directoryURL != "" {
		cfg.DirectoryURL = directoryURL
	}
	return RegisterAccount(ctx, cfg, email, keyPEM)
}
