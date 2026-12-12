// Package migrate применяет goose-миграции, встроенные в бинарник.
package migrate

import (
	"context"
	"database/sql"
	"fmt"

	_ "github.com/jackc/pgx/v5/stdlib" // регистрирует драйвер "pgx" для database/sql
	"github.com/pressly/goose/v3"

	"cms/migrations"
)

const (
	// dialect — диалект goose для PostgreSQL.
	dialect = "postgres"
	// migrationsDir — корень встроенной файловой системы миграций.
	migrationsDir = "."
)

// Up применяет все неприменённые миграции.
func Up(ctx context.Context, dsn string) error {
	if err := prepare(); err != nil {
		return err
	}

	return withDB(dsn, func(db *sql.DB) error {
		if err := goose.UpContext(ctx, db, migrationsDir); err != nil {
			return fmt.Errorf("apply migrations: %w", err)
		}
		return nil
	})
}

// Down откатывает последнюю применённую миграцию.
func Down(ctx context.Context, dsn string) error {
	if err := prepare(); err != nil {
		return err
	}

	return withDB(dsn, func(db *sql.DB) error {
		if err := goose.DownContext(ctx, db, migrationsDir); err != nil {
			return fmt.Errorf("roll back migration: %w", err)
		}
		return nil
	})
}

// Status печатает состояние миграций в стандартный вывод goose.
func Status(ctx context.Context, dsn string) error {
	if err := prepare(); err != nil {
		return err
	}

	return withDB(dsn, func(db *sql.DB) error {
		if err := goose.StatusContext(ctx, db, migrationsDir); err != nil {
			return fmt.Errorf("migration status: %w", err)
		}
		version, err := goose.GetDBVersionContext(ctx, db)
		if err != nil {
			return fmt.Errorf("get migration version: %w", err)
		}
		fmt.Printf("current version: %d\n", version)
		return nil
	})
}

// prepare настраивает глобальное состояние goose: встроенную ФС и диалект.
func prepare() error {
	goose.SetBaseFS(migrations.FS)
	if err := goose.SetDialect(dialect); err != nil {
		return fmt.Errorf("set goose dialect: %w", err)
	}
	return nil
}

// withDB открывает соединение database/sql, выполняет fn и закрывает его.
func withDB(dsn string, fn func(*sql.DB) error) (err error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close database: %w", closeErr)
		}
	}()

	return fn(db)
}
