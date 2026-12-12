package db

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestOpenInvalidDSN(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	if _, err := Open(ctx, "://bad", 1); err == nil {
		t.Fatal("expected error for invalid dsn")
	}
}

func TestOpenAndPing(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pool, err := Open(ctx, dsn, 2)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}
