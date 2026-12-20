package repository

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/domain"
	"cms/internal/store"
)

// UserRepository — репозиторий локальных пользователей.
type UserRepository struct {
	queries *store.Queries
}

// NewUserRepository создаёт репозиторий пользователей.
func NewUserRepository(pool *pgxpool.Pool) *UserRepository {
	return &UserRepository{queries: store.New(pool)}
}

// Create создаёт локального пользователя с хешем пароля. Пустой хеш сохраняется
// как NULL — такой пользователь не может войти по паролю.
func (r *UserRepository) Create(ctx context.Context, email, displayName, passwordHash string, platformAdmin bool) (store.User, error) {
	var hash *string
	if passwordHash != "" {
		hash = &passwordHash
	}
	user, err := r.queries.CreateUser(ctx, store.CreateUserParams{
		Email:           email,
		DisplayName:     displayName,
		PasswordHash:    hash,
		IsPlatformAdmin: platformAdmin,
	})
	if err != nil {
		return store.User{}, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

// ListDirectoryUsers возвращает активных ADFS-пользователей и администраторов
// платформы для общего списка участников.
func (r *UserRepository) ListDirectoryUsers(ctx context.Context) ([]store.User, error) {
	users, err := r.queries.ListDirectoryUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("list directory users: %w", err)
	}
	return users, nil
}

// GetByEmail возвращает пользователя по email без учёта регистра (citext).
func (r *UserRepository) GetByEmail(ctx context.Context, email string) (store.User, error) {
	user, err := r.queries.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.User{}, domain.NotFound("user_not_found", "user not found")
		}
		return store.User{}, fmt.Errorf("get user by email: %w", err)
	}
	return user, nil
}

// GetByID возвращает пользователя по идентификатору.
func (r *UserRepository) GetByID(ctx context.Context, id uuid.UUID) (store.User, error) {
	user, err := r.queries.GetUserByID(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.User{}, domain.NotFound("user_not_found", "user not found")
		}
		return store.User{}, fmt.Errorf("get user by id: %w", err)
	}
	return user, nil
}

// GetByOIDCSubject возвращает пользователя по subject OIDC-провайдера.
func (r *UserRepository) GetByOIDCSubject(ctx context.Context, subject string) (store.User, error) {
	user, err := r.queries.GetUserByOIDCSubject(ctx, &subject)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.User{}, domain.NotFound("user_not_found", "user not found")
		}
		return store.User{}, fmt.Errorf("get user by oidc subject: %w", err)
	}
	return user, nil
}

// CreateOIDCUser создаёт пользователя, вошедшего через OIDC. Пароль не задаётся,
// platform_admin по email или домену не выдаётся.
func (r *UserRepository) CreateOIDCUser(ctx context.Context, email, displayName, subject string) (store.User, error) {
	user, err := r.queries.CreateOIDCUser(ctx, store.CreateOIDCUserParams{
		Email:       email,
		DisplayName: displayName,
		OidcSubject: &subject,
	})
	if err != nil {
		return store.User{}, fmt.Errorf("create oidc user: %w", err)
	}
	return user, nil
}

// UpdateOIDCProfile синхронизирует профиль пользователя с claims провайдера.
func (r *UserRepository) UpdateOIDCProfile(ctx context.Context, userID uuid.UUID, email, displayName, subject string) (store.User, error) {
	user, err := r.queries.UpdateUserOIDCProfile(ctx, store.UpdateUserOIDCProfileParams{
		ID:          userID,
		OidcSubject: &subject,
		Email:       email,
		DisplayName: displayName,
	})
	if err != nil {
		return store.User{}, fmt.Errorf("update oidc profile: %w", err)
	}
	return user, nil
}
