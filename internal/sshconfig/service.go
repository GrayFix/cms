// Package sshconfig хранит справочники SSH-ключей и мест хранения сертификатов.
package sshconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ssh"

	"cms/internal/domain"
)

// Key — SSH-ключ из справочника (без секрета).
type Key struct {
	ID        uuid.UUID
	Name      string
	PublicKey string
	CreatedAt time.Time
}

// Location — место хранения файлов и команды перезагрузки.
type Location struct {
	ID           uuid.UUID
	Name         string
	RemoteCert   string
	RemoteKey    string
	RemoteChain  string
	PreCommands  [][]string
	PostCommands [][]string
	CreatedAt    time.Time
}

// KeyStore — шифрование секретов SSH-ключей.
type KeyStore interface {
	Encrypt(ctx context.Context, plaintext []byte) ([]byte, []byte, string, error)
	Decrypt(ctx context.Context, ciphertext, dekEnc []byte, kekID string) ([]byte, error)
}

// Service — операции со справочниками.
type Service struct {
	pool *pgxpool.Pool
	keys KeyStore
}

// NewService создаёт сервис справочников.
func NewService(pool *pgxpool.Pool, keys KeyStore) *Service {
	return &Service{pool: pool, keys: keys}
}

// ListKeys возвращает SSH-ключи.
func (s *Service) ListKeys(ctx context.Context) ([]Key, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, public_key, created_at FROM ssh_keys ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list ssh keys: %w", err)
	}
	defer rows.Close()
	var items []Key
	for rows.Next() {
		var item Key
		if err := rows.Scan(&item.ID, &item.Name, &item.PublicKey, &item.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan ssh key: %w", err)
		}
		item.CreatedAt = item.CreatedAt.UTC()
		items = append(items, item)
	}
	return items, rows.Err()
}

// CreateKey создаёт SSH-ключ. Секрет шифруется и не возвращается.
func (s *Service) CreateKey(ctx context.Context, name, privateKey, password, publicKey string) (Key, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 128 {
		return Key{}, domain.Validation(domain.FieldError{Field: "name", Message: "name must be 1..128 characters"})
	}
	privateKey = strings.TrimSpace(privateKey)
	password = strings.TrimSpace(password)
	publicKey, err := validateKeyMaterial(privateKey, password, publicKey)
	if err != nil {
		return Key{}, err
	}
	secret, err := json.Marshal(map[string]string{"private_key": privateKey, "password": password})
	if err != nil {
		return Key{}, err
	}
	secretEnc, dekEnc, kekID, err := s.keys.Encrypt(ctx, secret)
	if err != nil {
		return Key{}, fmt.Errorf("encrypt ssh key: %w", err)
	}
	var item Key
	err = s.pool.QueryRow(ctx, `
		INSERT INTO ssh_keys (name, public_key, secret_enc, dek_enc, kek_id)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, name, public_key, created_at`, name, publicKey, secretEnc, dekEnc, kekID).
		Scan(&item.ID, &item.Name, &item.PublicKey, &item.CreatedAt)
	if err != nil {
		return Key{}, fmt.Errorf("create ssh key: %w", err)
	}
	item.CreatedAt = item.CreatedAt.UTC()
	return item, nil
}

// validateKeyMaterial проверяет ключ и возвращает публичную часть.
func validateKeyMaterial(privateKey, password, publicKey string) (string, error) {
	privateKey = strings.TrimSpace(privateKey)
	publicKey = strings.TrimSpace(publicKey)
	if privateKey == "" && password == "" {
		return "", domain.Validation(domain.FieldError{Field: "secret", Message: "private key or password is required"})
	}

	var signer ssh.Signer
	if privateKey != "" {
		parsed, err := ssh.ParsePrivateKey([]byte(privateKey))
		if err != nil {
			return "", domain.Validation(domain.FieldError{Field: "private_key", Message: "invalid SSH private key"})
		}
		signer = parsed
	}

	if publicKey != "" {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
		if err != nil {
			return "", domain.Validation(domain.FieldError{Field: "public_key", Message: "invalid SSH public key"})
		}
		if signer != nil && !bytes.Equal(pub.Marshal(), signer.PublicKey().Marshal()) {
			return "", domain.Validation(domain.FieldError{Field: "public_key", Message: "public key does not match private key"})
		}
	}
	if publicKey == "" && signer != nil {
		publicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	}
	return publicKey, nil
}

// DeleteKey удаляет SSH-ключ.
func (s *Service) DeleteKey(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM ssh_keys WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete ssh key: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.NotFound("ssh_key_not_found", "ssh key not found")
	}
	return nil
}

// KeySecret возвращает расшифрованный секрет SSH-ключа.
func (s *Service) KeySecret(ctx context.Context, id uuid.UUID) ([]byte, error) {
	var secretEnc, dekEnc []byte
	var kekID string
	err := s.pool.QueryRow(ctx, `
		SELECT secret_enc, dek_enc, kek_id FROM ssh_keys WHERE id = $1`, id).
		Scan(&secretEnc, &dekEnc, &kekID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.NotFound("ssh_key_not_found", "ssh key not found")
		}
		return nil, fmt.Errorf("get ssh key: %w", err)
	}
	secret, err := s.keys.Decrypt(ctx, secretEnc, dekEnc, kekID)
	if err != nil {
		return nil, fmt.Errorf("decrypt ssh key: %w", err)
	}
	return secret, nil
}

// ListLocations возвращает места хранения.
func (s *Service) ListLocations(ctx context.Context) ([]Location, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, remote_cert, remote_key, remote_chain,
		       pre_commands, post_commands, created_at
		FROM ssh_locations ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list ssh locations: %w", err)
	}
	defer rows.Close()
	var items []Location
	for rows.Next() {
		item, err := scanLocation(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// CreateLocation создаёт место хранения.
func (s *Service) CreateLocation(ctx context.Context, item Location) (Location, error) {
	if strings.TrimSpace(item.Name) == "" || len(item.Name) > 128 {
		return Location{}, domain.Validation(domain.FieldError{Field: "name", Message: "name must be 1..128 characters"})
	}
	if err := validateLocation(item); err != nil {
		return Location{}, err
	}
	pre, _ := json.Marshal(item.PreCommands)
	post, _ := json.Marshal(item.PostCommands)
	var created Location
	var preRaw, postRaw []byte
	err := s.pool.QueryRow(ctx, `
		INSERT INTO ssh_locations (name, remote_cert, remote_key, remote_chain, pre_commands, post_commands)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id, name, remote_cert, remote_key, remote_chain, pre_commands, post_commands, created_at`,
		strings.TrimSpace(item.Name), item.RemoteCert, item.RemoteKey, item.RemoteChain, pre, post).
		Scan(&created.ID, &created.Name, &created.RemoteCert, &created.RemoteKey, &created.RemoteChain,
			&preRaw, &postRaw, &created.CreatedAt)
	if err != nil {
		return Location{}, fmt.Errorf("create ssh location: %w", err)
	}
	_ = json.Unmarshal(preRaw, &created.PreCommands)
	_ = json.Unmarshal(postRaw, &created.PostCommands)
	created.CreatedAt = created.CreatedAt.UTC()
	return created, nil
}

// UpdateLocation изменяет место хранения.
func (s *Service) UpdateLocation(ctx context.Context, id uuid.UUID, item Location) (Location, error) {
	if strings.TrimSpace(item.Name) == "" || len(item.Name) > 128 {
		return Location{}, domain.Validation(domain.FieldError{Field: "name", Message: "name must be 1..128 characters"})
	}
	if err := validateLocation(item); err != nil {
		return Location{}, err
	}
	pre, _ := json.Marshal(item.PreCommands)
	post, _ := json.Marshal(item.PostCommands)
	var updated Location
	var preRaw, postRaw []byte
	err := s.pool.QueryRow(ctx, `
		UPDATE ssh_locations
		SET name = $2, remote_cert = $3, remote_key = $4, remote_chain = $5,
		    pre_commands = $6, post_commands = $7
		WHERE id = $1
		RETURNING id, name, remote_cert, remote_key, remote_chain, pre_commands, post_commands, created_at`,
		id, strings.TrimSpace(item.Name), item.RemoteCert, item.RemoteKey, item.RemoteChain, pre, post).
		Scan(&updated.ID, &updated.Name, &updated.RemoteCert, &updated.RemoteKey, &updated.RemoteChain,
			&preRaw, &postRaw, &updated.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Location{}, domain.NotFound("ssh_location_not_found", "ssh location not found")
	}
	if err != nil {
		return Location{}, fmt.Errorf("update ssh location: %w", err)
	}
	_ = json.Unmarshal(preRaw, &updated.PreCommands)
	_ = json.Unmarshal(postRaw, &updated.PostCommands)
	updated.CreatedAt = updated.CreatedAt.UTC()
	return updated, nil
}

// DeleteLocation удаляет место хранения.
func (s *Service) DeleteLocation(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM ssh_locations WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete ssh location: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.NotFound("ssh_location_not_found", "ssh location not found")
	}
	return nil
}

// Location возвращает место хранения.
func (s *Service) Location(ctx context.Context, id uuid.UUID) (Location, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, name, remote_cert, remote_key, remote_chain,
		       pre_commands, post_commands, created_at
		FROM ssh_locations WHERE id = $1`, id)
	item, err := scanLocation(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Location{}, domain.NotFound("ssh_location_not_found", "ssh location not found")
		}
		return Location{}, err
	}
	return item, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanLocation(row scanner) (Location, error) {
	var item Location
	var pre, post []byte
	if err := row.Scan(&item.ID, &item.Name, &item.RemoteCert, &item.RemoteKey, &item.RemoteChain,
		&pre, &post, &item.CreatedAt); err != nil {
		return Location{}, err
	}
	_ = json.Unmarshal(pre, &item.PreCommands)
	_ = json.Unmarshal(post, &item.PostCommands)
	item.CreatedAt = item.CreatedAt.UTC()
	return item, nil
}

func validateLocation(item Location) error {
	for field, value := range map[string]string{
		"remote_cert": item.RemoteCert, "remote_key": item.RemoteKey, "remote_chain": item.RemoteChain,
	} {
		if value == "" {
			if field == "remote_chain" {
				continue
			}
			return domain.Validation(domain.FieldError{Field: field, Message: field + " is required"})
		}
		if !strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") ||
			strings.Contains(value, "..") || strings.Contains(value, "//") ||
			strings.ContainsAny(value, "\x00\r\n") {
			return domain.Validation(domain.FieldError{Field: field, Message: "remote path must be absolute and must not contain '..' or '//'"})
		}
	}
	for _, commands := range [][][]string{item.PreCommands, item.PostCommands} {
		for i, argv := range commands {
			if len(argv) == 0 {
				return domain.Validation(domain.FieldError{Field: "commands", Message: fmt.Sprintf("command %d is empty", i+1)})
			}
		}
	}
	return nil
}
