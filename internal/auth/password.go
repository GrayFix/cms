package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"cms/internal/domain"
)

// Параметры argon2id. Они зафиксированы в формате хеша и проверяются при
// верификации, чтобы повреждённый хеш не вызвал неконтролируемый расход памяти.
const (
	argonMemory      uint32 = 64 * 1024 // 64 MiB
	argonIterations  uint32 = 3
	argonParallelism uint8  = 2
	argonSaltLength         = 16
	argonKeyLength          = 32
)

// Ограничения длины пароля.
const (
	// MinPasswordLength — минимальная длина пароля в символах.
	MinPasswordLength = 12
	// MaxPasswordLength — максимальная длина пароля в символах.
	MaxPasswordLength = 256
)

// HashPassword хеширует пароль argon2id со случайной солью. Возвращённая
// строка содержит все параметры и может быть проверена VerifyPassword.
func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}

	salt := make([]byte, argonSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}

	key := argon2.IDKey([]byte(password), salt, argonIterations, argonMemory, argonParallelism, argonKeyLength)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonIterations,
		argonParallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// ValidatePassword проверяет длину пароля. Ошибка имеет категорию validation и
// поле password.
func ValidatePassword(password string) error {
	length := utf8.RuneCountInString(password)
	if length < MinPasswordLength {
		return domain.Validation(domain.FieldError{
			Field:   "password",
			Message: fmt.Sprintf("password must contain at least %d characters", MinPasswordLength),
		})
	}
	if length > MaxPasswordLength {
		return domain.Validation(domain.FieldError{
			Field:   "password",
			Message: fmt.Sprintf("password must contain at most %d characters", MaxPasswordLength),
		})
	}
	return nil
}

// VerifyPassword проверяет пароль по хешу в формате argon2id. Любая ошибка
// формата, неверный пароль и неподдерживаемые параметры дают false.
func VerifyPassword(hash, password string) bool {
	if hash == "" || password == "" || utf8.RuneCountInString(password) > MaxPasswordLength {
		return false
	}

	params, salt, expected, ok := parsePasswordHash(hash)
	if !ok {
		return false
	}

	actual := argon2.IDKey([]byte(password), salt, params.iterations, params.memory, params.parallelism, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// argonParams — параметры argon2id, прочитанные из хеша.
type argonParams struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
}

// parsePasswordHash разбирает строку вида
// $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>.
func parsePasswordHash(hash string) (argonParams, []byte, []byte, bool) {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return argonParams{}, nil, nil, false
	}
	if parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return argonParams{}, nil, nil, false
	}

	var params argonParams
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &params.memory, &params.iterations, &params.parallelism); err != nil {
		return argonParams{}, nil, nil, false
	}
	if params.memory != argonMemory || params.iterations != argonIterations || params.parallelism != argonParallelism {
		return argonParams{}, nil, nil, false
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return argonParams{}, nil, nil, false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return argonParams{}, nil, nil, false
	}
	if len(salt) != argonSaltLength || len(expected) != argonKeyLength {
		return argonParams{}, nil, nil, false
	}
	return params, salt, expected, true
}
