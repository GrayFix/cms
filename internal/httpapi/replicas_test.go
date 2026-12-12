package httpapi

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	"cms/internal/db"
	"cms/internal/migrate"
)

// TestReplicasReadyWithoutLeader проверяет stateless-реплики: лидерства нет
// (ни один Elector не запущен), но обе реплики отвечают 200 на /readyz и
// обслуживают API — sticky sessions не нужны, состояние в PostgreSQL.
func TestReplicasReadyWithoutLeader(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("migrate up: %v", err)
	}

	// Две реплики — два независимых пула и два роутера.
	for replica := 0; replica < 2; replica++ {
		pool, err := db.Open(ctx, dsn, 4)
		if err != nil {
			t.Fatalf("open database: %v", err)
		}
		t.Cleanup(pool.Close)

		handler := New(Deps{Pool: pool})
		if rec := doRequest(t, handler, http.MethodGet, "/readyz"); rec.Code != http.StatusOK {
			t.Errorf("replica %d: /readyz status = %d, want 200 without leader", replica, rec.Code)
		}
		if rec := doRequest(t, handler, http.MethodGet, "/api/v1/openapi.json"); rec.Code != http.StatusOK {
			t.Errorf("replica %d: API status = %d, want 200", replica, rec.Code)
		}
	}
}
