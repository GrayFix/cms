// Package keystore шифрует приватные ключи CMS схемой DEK/KEK.
//
// Каждый приватный ключ шифруется отдельным 256-битным DEK; DEK шифруется
// мастер-ключом KEK. В БД попадают только шифротексты и идентификатор версии
// KEK. Ключи никогда не включаются в тексты ошибок.
package keystore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
)

// KeySize — длина KEK и DEK в байтах (AES-256).
const KeySize = 32

// nonceSize — длина nonce AES-GCM; nonce хранится префиксом шифротекста.
const nonceSize = 12

// Ошибки пакета не содержат ключевого материала.
var (
	// ErrInvalidKEK возвращается, если KEK не равен 32 байтам.
	ErrInvalidKEK = errors.New("keystore: KEK must be exactly 32 bytes")
	// ErrUnknownKEK возвращается при расшифровке ключом другой версии.
	ErrUnknownKEK = errors.New("keystore: unknown KEK id")
	// ErrInvalidCiphertext возвращается для повреждённого шифротекста.
	ErrInvalidCiphertext = errors.New("keystore: invalid ciphertext")
)

// KeyStore шифрует и расшифровывает приватные ключи.
type KeyStore interface {
	// Encrypt возвращает шифротекст ключа, зашифрованный DEK, и kek_id.
	Encrypt(ctx context.Context, plaintext []byte) (ciphertext []byte, dekEnc []byte, kekID string, err error)
	// Decrypt расшифровывает ключ, используя DEK и версию KEK.
	Decrypt(ctx context.Context, ciphertext, dekEnc []byte, kekID string) ([]byte, error)
}

// AESKeyStore — реализация KeyStore на AES-256-GCM.
type AESKeyStore struct {
	kek   []byte
	kekID string
}

// NewFromFile читает KEK из файла и создаёт хранилище. Файл должен содержать
// ровно 32 байта; иначе возвращается ошибка запуска.
func NewFromFile(path, kekID string) (KeyStore, error) {
	if path == "" {
		return nil, errors.New("keystore: KEK file path is empty")
	}
	raw, err := os.ReadFile(path) //nolint:gosec // KEK path comes from trusted configuration.
	if err != nil {
		return nil, fmt.Errorf("keystore: read KEK file: %w", err)
	}
	return New(raw, kekID)
}

// New создаёт хранилище из готового KEK. Ключ копируется, чтобы вызывающий код
// не мог изменить его после создания.
func New(kek []byte, kekID string) (KeyStore, error) {
	if len(kek) != KeySize {
		return nil, ErrInvalidKEK
	}
	if kekID == "" {
		return nil, errors.New("keystore: KEK id is empty")
	}
	key := make([]byte, KeySize)
	copy(key, kek)
	return &AESKeyStore{kek: key, kekID: kekID}, nil
}

// Encrypt шифрует ключ одноразовым DEK и упаковывает DEK под KEK.
func (s *AESKeyStore) Encrypt(_ context.Context, plaintext []byte) ([]byte, []byte, string, error) {
	dek := make([]byte, KeySize)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, "", fmt.Errorf("keystore: generate DEK: %w", err)
	}

	keyEnc, err := seal(dek, plaintext)
	if err != nil {
		return nil, nil, "", fmt.Errorf("keystore: encrypt key: %w", err)
	}
	dekEnc, err := seal(s.kek, dek)
	if err != nil {
		return nil, nil, "", fmt.Errorf("keystore: encrypt DEK: %w", err)
	}

	return keyEnc, dekEnc, s.kekID, nil
}

// Decrypt расшифровывает DEK под KEK, затем сам ключ.
func (s *AESKeyStore) Decrypt(_ context.Context, ciphertext, dekEnc []byte, kekID string) ([]byte, error) {
	if kekID != s.kekID {
		return nil, ErrUnknownKEK
	}

	dek, err := open(s.kek, dekEnc)
	if err != nil {
		return nil, fmt.Errorf("keystore: decrypt DEK: %w", err)
	}

	plaintext, err := open(dek, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("keystore: decrypt key: %w", err)
	}
	return plaintext, nil
}

// EncryptAccountKey шифрует ключ ACME-аккаунта напрямую KEK: у acme_accounts
// нет отдельной колонки для DEK.
func (s *AESKeyStore) EncryptAccountKey(_ context.Context, plaintext []byte) ([]byte, string, error) {
	ciphertext, err := seal(s.kek, plaintext)
	if err != nil {
		return nil, "", fmt.Errorf("keystore: encrypt account key: %w", err)
	}
	return ciphertext, s.kekID, nil
}

// DecryptAccountKey расшифровывает ключ ACME-аккаунта, зашифрованный напрямую KEK.
func (s *AESKeyStore) DecryptAccountKey(_ context.Context, ciphertext []byte, kekID string) ([]byte, error) {
	if kekID != s.kekID {
		return nil, ErrUnknownKEK
	}
	plaintext, err := open(s.kek, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("keystore: decrypt account key: %w", err)
	}
	return plaintext, nil
}

// accountKeyStore — необязательная возможность хранилища для ключей ACME-аккаунта.
type accountKeyStore interface {
	EncryptAccountKey(ctx context.Context, plaintext []byte) ([]byte, string, error)
	DecryptAccountKey(ctx context.Context, ciphertext []byte, kekID string) ([]byte, error)
}

// EncryptAccountKey шифрует ключ ACME-аккаунта напрямую KEK.
func EncryptAccountKey(ctx context.Context, ks KeyStore, plaintext []byte) ([]byte, string, error) {
	store, ok := ks.(accountKeyStore)
	if !ok {
		return nil, "", errors.New("keystore: account key encryption is not supported")
	}
	return store.EncryptAccountKey(ctx, plaintext)
}

// DecryptAccountKey расшифровывает ключ ACME-аккаунта, зашифрованный напрямую KEK.
func DecryptAccountKey(ctx context.Context, ks KeyStore, ciphertext []byte, kekID string) ([]byte, error) {
	store, ok := ks.(accountKeyStore)
	if !ok {
		return nil, errors.New("keystore: account key decryption is not supported")
	}
	return store.DecryptAccountKey(ctx, ciphertext, kekID)
}

// seal шифрует plaintext ключом key и возвращает nonce||ciphertext.
func seal(key, plaintext []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	// nonce идёт префиксом, поэтому итоговый буфер сразу содержит нужный формат.
	out := make([]byte, nonceSize, nonceSize+len(plaintext)+gcm.Overhead())
	copy(out, nonce)
	return gcm.Seal(out, nonce, plaintext, nil), nil
}

// open расшифровывает nonce||ciphertext.
func open(key, data []byte) ([]byte, error) {
	if len(data) < nonceSize+16 {
		return nil, ErrInvalidCiphertext
	}

	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	return plaintext, nil
}

// newGCM создаёт AES-256-GCM.
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm, nil
}
