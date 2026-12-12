package settings

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/config"
	"cms/internal/db"
	"cms/internal/keystore"
	"cms/internal/migrate"
	"cms/internal/rbac"
)

func settingsTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	pool, err := db.Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestSettingsRepositoryRoundTrip(t *testing.T) {
	pool := settingsTestPool(t)
	ctx := context.Background()
	keys, err := keystore.New(make([]byte, keystore.KeySize), "test-kek")
	if err != nil {
		t.Fatalf("keystore: %v", err)
	}
	env := &config.Config{
		SMTPTLSMode: "starttls", OIDCScopes: []string{"openid"}, LocalAdminEnabled: true,
	}
	service := NewService(NewRepository(pool), keys, env)
	actor := rbac.Principal{UserID: uuid.Nil, PlatformAdmin: true}
	changed := []string{KeySMTPAddr, KeySMTPPassword, KeySMTPFrom}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(),
			`DELETE FROM system_settings WHERE key = ANY($1)`, changed)
	})

	if _, err := service.Update(ctx, actor, Patch{
		SMTPAddr:     strPtr("smtp.db:2525"),
		SMTPFrom:     strPtr("db@example.com"),
		SMTPPassword: strPtr("db-secret"),
	}); err != nil {
		t.Fatalf("Update: %v", err)
	}

	var encrypted []byte
	if err := pool.QueryRow(ctx,
		`SELECT value_enc FROM system_settings WHERE key = $1`, KeySMTPPassword).Scan(&encrypted); err != nil {
		t.Fatalf("read encrypted value: %v", err)
	}
	if bytes.Contains(encrypted, []byte("db-secret")) {
		t.Fatal("password is stored as plaintext")
	}

	// Новый сервис читает значения из БД без env-подсказок.
	reloaded := NewService(NewRepository(pool), keys, &config.Config{SMTPTLSMode: "starttls"})
	global, err := reloaded.Load(ctx)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if global.SMTPAddr != "smtp.db:2525" || global.SMTPPassword != "db-secret" || global.SMTPFrom != "db@example.com" {
		t.Errorf("loaded global = %+v", global)
	}
}
