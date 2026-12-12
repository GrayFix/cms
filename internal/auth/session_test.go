package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"cms/internal/domain"
)

// sessionNow — фиксированное время тестов сессий.
var sessionNow = time.Date(2026, time.February, 3, 10, 0, 0, 0, time.UTC)

// fakeSessionRepository — in-memory реализация SessionRepository.
type fakeSessionRepository struct {
	mu       sync.Mutex
	byHash   map[string]Session
	touches  []uuid.UUID
	deleted  []uuid.UUID
	touchErr error
	now      func() time.Time
}

func newFakeSessionRepository() *fakeSessionRepository {
	return &fakeSessionRepository{
		byHash: make(map[string]Session),
		now:    func() time.Time { return sessionNow },
	}
}

func (f *fakeSessionRepository) currentTime() time.Time {
	if f.now != nil {
		return f.now()
	}
	return sessionNow
}

func (f *fakeSessionRepository) CreateSession(_ context.Context, p CreateSessionParams) (Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	session := Session{
		ID:         uuid.New(),
		UserID:     p.UserID,
		CSRF:       p.CSRF,
		ExpiresAt:  p.ExpiresAt,
		LastSeenAt: f.currentTime(),
	}
	f.byHash[string(p.TokenHash)] = session
	return session, nil
}

func (f *fakeSessionRepository) GetSessionByTokenHash(_ context.Context, hash []byte) (Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	session, ok := f.byHash[string(hash)]
	if !ok {
		return Session{}, domain.NotFound("session_not_found", "session not found")
	}
	return session, nil
}

func (f *fakeSessionRepository) TouchSession(_ context.Context, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.touchErr != nil {
		return f.touchErr
	}
	f.touches = append(f.touches, id)
	for key, session := range f.byHash {
		if session.ID == id {
			session.LastSeenAt = f.currentTime()
			f.byHash[key] = session
		}
	}
	return nil
}

func (f *fakeSessionRepository) DeleteSession(_ context.Context, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.deleted = append(f.deleted, id)
	for key, session := range f.byHash {
		if session.ID == id {
			delete(f.byHash, key)
		}
	}
	return nil
}

func (f *fakeSessionRepository) touchCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.touches)
}

func (f *fakeSessionRepository) storedHashes() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make([][]byte, 0, len(f.byHash))
	for key := range f.byHash {
		out = append(out, []byte(key))
	}
	return out
}

func newTestSessionService(t *testing.T) (*SessionService, *fakeSessionRepository) {
	t.Helper()

	repo := newFakeSessionRepository()
	svc := NewSessionService(repo, time.Hour)
	svc.now = func() time.Time { return sessionNow }
	repo.now = func() time.Time { return svc.now() }
	return svc, repo
}

// TestSessionCreateAndAuthenticate проверяет создание, хеширование токена,
// CSRF и аутентификацию.
func TestSessionCreateAndAuthenticate(t *testing.T) {
	svc, repo := newTestSessionService(t)
	ctx := context.Background()
	userID := uuid.New()

	raw, session, err := svc.Create(ctx, userID, "192.0.2.10", "go-test")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(raw) != 43 {
		t.Errorf("raw token length = %d, want 43", len(raw))
	}
	if session.CSRF == "" || len(session.CSRF) != 43 {
		t.Errorf("csrf = %q, want a 43-character token", session.CSRF)
	}
	if session.UserID != userID {
		t.Errorf("session user_id = %s, want %s", session.UserID, userID)
	}
	if !session.ExpiresAt.Equal(sessionNow.Add(time.Hour)) {
		t.Errorf("expires_at = %v, want %v", session.ExpiresAt, sessionNow.Add(time.Hour))
	}

	hashes := repo.storedHashes()
	if len(hashes) != 1 {
		t.Fatalf("stored hashes = %d, want 1", len(hashes))
	}
	wantHash := sha256.Sum256([]byte(raw))
	if !bytes.Equal(hashes[0], wantHash[:]) {
		t.Error("repository does not store SHA-256 of the raw token")
	}
	if bytes.Contains(hashes[0], []byte(raw)) {
		t.Error("repository stores the raw token")
	}

	got, err := svc.Authenticate(ctx, raw)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if got.ID != session.ID || got.UserID != userID || got.CSRF != session.CSRF {
		t.Errorf("authenticated session = %+v, want %+v", got, session)
	}
	if repo.touchCount() != 0 {
		t.Error("fresh session was touched before the 5-minute interval")
	}
}

// TestSessionTouchInterval проверяет, что last_seen_at обновляется не чаще раза
// в пять минут и ошибка touch не ломает аутентификацию.
func TestSessionTouchInterval(t *testing.T) {
	svc, repo := newTestSessionService(t)
	ctx := context.Background()

	raw, _, err := svc.Create(ctx, uuid.New(), "", "")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	svc.now = func() time.Time { return sessionNow.Add(5*time.Minute + time.Second) }
	if _, err := svc.Authenticate(ctx, raw); err != nil {
		t.Fatalf("Authenticate after 5 minutes: %v", err)
	}
	if repo.touchCount() != 1 {
		t.Fatalf("touch count = %d, want 1", repo.touchCount())
	}

	svc.now = func() time.Time { return sessionNow.Add(6 * time.Minute) }
	if _, err := svc.Authenticate(ctx, raw); err != nil {
		t.Fatalf("Authenticate after 6 minutes: %v", err)
	}
	if repo.touchCount() != 1 {
		t.Errorf("touch count = %d, want still 1", repo.touchCount())
	}

	repo.touchErr = errors.New("database is down")
	svc.now = func() time.Time { return sessionNow.Add(20 * time.Minute) }
	if _, err := svc.Authenticate(ctx, raw); err != nil {
		t.Errorf("Authenticate failed because TouchSession failed: %v", err)
	}
}

// TestSessionExpired проверяет отказ и удаление просроченной сессии.
func TestSessionExpired(t *testing.T) {
	svc, repo := newTestSessionService(t)
	ctx := context.Background()

	raw, session, err := svc.Create(ctx, uuid.New(), "", "")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	svc.now = func() time.Time { return sessionNow.Add(2 * time.Hour) }

	if _, err := svc.Authenticate(ctx, raw); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("Authenticate(expired) error = %v, want domain.ErrUnauthorized", err)
	}
	if len(repo.deleted) != 1 || repo.deleted[0] != session.ID {
		t.Errorf("expired session was not deleted: %v", repo.deleted)
	}
}

// TestSessionDestroy проверяет удаление и необратимость выхода.
func TestSessionDestroy(t *testing.T) {
	svc, _ := newTestSessionService(t)
	ctx := context.Background()

	raw, _, err := svc.Create(ctx, uuid.New(), "", "")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := svc.Destroy(ctx, raw); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := svc.Authenticate(ctx, raw); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("Authenticate after destroy error = %v, want domain.ErrUnauthorized", err)
	}
	if err := svc.Destroy(ctx, raw); err != nil {
		t.Errorf("repeated Destroy: %v", err)
	}
}

// TestSessionUnknownToken проверяет отказ для неизвестного и пустого токена.
func TestSessionUnknownToken(t *testing.T) {
	svc, _ := newTestSessionService(t)
	for _, raw := range []string{"", "unknown"} {
		if _, err := svc.Authenticate(context.Background(), raw); !errors.Is(err, domain.ErrUnauthorized) {
			t.Errorf("Authenticate(%q) error = %v, want domain.ErrUnauthorized", raw, err)
		}
	}
}
