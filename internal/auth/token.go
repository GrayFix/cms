package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

const (
	// Prefix — обязательный префикс персонального токена.
	Prefix = "cms_"
	// tokenBytes — количество случайных байт в токене.
	tokenBytes = 32
	// tokenLength — длина токена: префикс и 32 байта в base64url без padding.
	tokenLength = len(Prefix) + 43
)

// GenerateToken создаёт новый персональный токен и его SHA-256 хеш. Возвращённый
// raw — единственная копия полного токена: в базе хранится только hash.
func GenerateToken() (raw string, hash []byte, err error) {
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, fmt.Errorf("generate token: %w", err)
	}

	raw = Prefix + base64.RawURLEncoding.EncodeToString(buf)
	return raw, HashToken(raw), nil
}

// HashToken вычисляет SHA-256 хеш полного токена. Хеш детерминирован и всегда
// имеет длину 32 байта.
func HashToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}
