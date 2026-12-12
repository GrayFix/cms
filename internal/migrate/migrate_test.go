package migrate_test

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"cms/internal/migrate"
)

// testTimeout ограничивает одну интеграционную проверку миграций.
const testTimeout = 60 * time.Second

// TestUpStatusIdempotent проверяет status и повторный up на общей тестовой БД.
func TestUpStatusIdempotent(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if err := migrate.Status(ctx, dsn); err != nil {
		t.Fatalf("Status: %v", err)
	}
	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("second Up: %v", err)
	}
	if !tableExists(t, ctx, dsn, "certificates") {
		t.Fatal("table certificates is missing after Up")
	}
}

// TestDownAndUp проверяет обратимость последней миграции: down откатывает head,
// повторный up возвращает его. Конкретные объекты head проверяют отдельные
// тесты миграций, поэтому тест не зависит от номера текущей миграции.
func TestDownAndUp(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_MIGRATE_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_MIGRATE_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	head := appliedVersion(t, ctx, dsn)
	if head == 0 {
		t.Fatal("no applied migrations after Up")
	}

	if err := migrate.Down(ctx, dsn); err != nil {
		t.Fatalf("Down: %v", err)
	}
	if afterDown := appliedVersion(t, ctx, dsn); afterDown >= head {
		t.Fatalf("down did not roll back the head migration: head %d, after down %d", head, afterDown)
	}

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up after Down: %v", err)
	}
	if afterUp := appliedVersion(t, ctx, dsn); afterUp != head {
		t.Fatalf("head after re-applying migrations = %d, want %d", afterUp, head)
	}
}

// appliedVersion возвращает номер последней применённой миграции.
func appliedVersion(t *testing.T, ctx context.Context, dsn string) int64 {
	t.Helper()

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer db.Close()

	var version int64
	if err := db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied`).Scan(&version); err != nil {
		t.Fatalf("read goose_db_version: %v", err)
	}
	return version
}

// TestOIDCGroupsMigrationUp проверяет каталог доменных групп (00021).
func TestOIDCGroupsMigrationUp(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	for _, table := range []string{"domain_groups", "user_domain_groups"} {
		if !tableExists(t, ctx, dsn, table) {
			t.Fatalf("table %s is missing after Up", table)
		}
	}
	if !indexExists(t, ctx, dsn, "user_domain_groups_group_idx") {
		t.Fatal("index user_domain_groups_group_idx is missing after Up")
	}
}

// TestOIDCGroupsMigrationDown проверяет обратимость 00021.
func TestOIDCGroupsMigrationDown(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_MIGRATE_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_MIGRATE_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if err := migrate.Down(ctx, dsn); err != nil {
		t.Fatalf("Down: %v", err)
	}
	for _, table := range []string{"domain_groups", "user_domain_groups"} {
		if tableExists(t, ctx, dsn, table) {
			t.Fatalf("table %s still exists after Down", table)
		}
	}
	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up after Down: %v", err)
	}
}

// TestLocalGroupsMigrationUp проверяет таблицы локальных групп (00022).
func TestLocalGroupsMigrationUp(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	for _, table := range []string{"local_groups", "local_group_grants", "domain_group_links"} {
		if !tableExists(t, ctx, dsn, table) {
			t.Fatalf("table %s is missing after Up", table)
		}
	}
	for _, index := range []string{"local_groups_org_name_uniq", "local_groups_platform_name_uniq", "domain_group_links_local_idx"} {
		if !indexExists(t, ctx, dsn, index) {
			t.Fatalf("index %s is missing after Up", index)
		}
	}
}

// TestLocalGroupsMigrationDown проверяет обратимость 00022.
func TestLocalGroupsMigrationDown(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_MIGRATE_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_MIGRATE_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if err := migrate.Down(ctx, dsn); err != nil {
		t.Fatalf("Down: %v", err)
	}
	for _, table := range []string{"local_groups", "local_group_grants", "domain_group_links"} {
		if tableExists(t, ctx, dsn, table) {
			t.Fatalf("table %s still exists after Down", table)
		}
	}
	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up after Down: %v", err)
	}
}

// TestDeploymentMigrationUp проверяет миграцию 00010 на общей тестовой БД.
func TestDeploymentMigrationUp(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if !tableExists(t, ctx, dsn, "deployment_runs") {
		t.Fatal("table deployment_runs is missing after Up")
	}
	for _, column := range []string{"format"} {
		if !columnExists(t, ctx, dsn, "deployments", column) {
			t.Fatalf("deployments.%s is missing after Up", column)
		}
	}
}

// TestARIMigrationUp проверяет миграцию 00011 на общей тестовой БД.
func TestARIMigrationUp(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	for _, column := range []string{"ari_checked_at", "ari_window_start", "ari_window_end"} {
		if !columnExists(t, ctx, dsn, "certificates", column) {
			t.Fatalf("certificates.%s is missing after Up", column)
		}
	}
	if !indexExists(t, ctx, dsn, "certificates_ari_idx") {
		t.Fatal("index certificates_ari_idx is missing after Up")
	}
}

// TestMonitoringMigrationUp проверяет миграцию 00009 на общей тестовой БД.
func TestMonitoringMigrationUp(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if !tableExists(t, ctx, dsn, "alert_events") {
		t.Fatal("table alert_events is missing after Up")
	}
	for _, column := range []string{"certificate_id", "last_error", "last_downtime_seconds"} {
		if !columnExists(t, ctx, dsn, "probes", column) {
			t.Fatalf("probes.%s is missing after Up", column)
		}
	}
}

// TestDNSAccountMigrationUp проверяет миграцию 00007 на общей тестовой БД.
func TestDNSAccountMigrationUp(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if !tableExists(t, ctx, dsn, "dns_accounts") {
		t.Fatal("table dns_accounts is missing after Up")
	}
	if tableExists(t, ctx, dsn, "dns_credentials") {
		t.Fatal("legacy table dns_credentials still exists after Up")
	}
	if !columnExists(t, ctx, dsn, "domains", "account_id") {
		t.Fatal("domains.account_id is missing after Up")
	}
	if !columnExists(t, ctx, dsn, "certificates", "dns_account_id") {
		t.Fatal("certificates.dns_account_id is missing after Up")
	}
	if !columnExists(t, ctx, dsn, "dns_accounts", "provider_type") {
		t.Fatal("dns_accounts.provider_type is missing after Up")
	}
}

// TestDNSAccountMigrationDown проверяет обратимость 00007 на отдельной БД.
func TestDNSAccountMigrationDown(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_MIGRATE_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_MIGRATE_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	// Откатываем миграции до 00006 включительно: 00007 создаёт dns_accounts,
	// поэтому ориентируемся на исчезновение таблицы, а не на число шагов —
	// тест не зависит от количества миграций после 00007.
	for step := 1; ; step++ {
		if step > 30 {
			t.Fatal("dns_accounts still exists after rolling back 30 migrations")
		}
		if err := migrate.Down(ctx, dsn); err != nil {
			t.Fatalf("Down #%d: %v", step, err)
		}
		if !tableExists(t, ctx, dsn, "dns_accounts") {
			break
		}
	}
	if !tableExists(t, ctx, dsn, "dns_credentials") {
		t.Fatal("dns_credentials is missing after Down")
	}
	if tableExists(t, ctx, dsn, "dns_accounts") {
		t.Fatal("dns_accounts still exists after Down")
	}
	if !columnExists(t, ctx, dsn, "domains", "credential_id") {
		t.Fatal("domains.credential_id is missing after Down")
	}
	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up after Down: %v", err)
	}
	if !tableExists(t, ctx, dsn, "dns_accounts") {
		t.Fatal("dns_accounts is missing after re-applying migration")
	}
}

// TestPushDeploymentMigrationUp проверяет миграцию 00017: секретные поля
// deployment'ов и тип задачи deploy.
func TestPushDeploymentMigrationUp(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	for _, column := range []string{"secret_enc", "dek_enc", "kek_id", "auto_deploy"} {
		if !columnExists(t, ctx, dsn, "deployments", column) {
			t.Fatalf("deployments.%s is missing after Up", column)
		}
	}
	definition := constraintDefinition(t, ctx, dsn, "certificate_jobs", "certificate_jobs_type_check")
	if !strings.Contains(definition, "deploy") {
		t.Fatalf("certificate_jobs_type_check does not allow deploy: %s", definition)
	}
}

// TestPushDeploymentMigrationDown проверяет обратимость 00017 на отдельной БД.
func TestPushDeploymentMigrationDown(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_MIGRATE_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_MIGRATE_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if err := migrate.Down(ctx, dsn); err != nil {
		t.Fatalf("Down: %v", err)
	}
	for _, column := range []string{"secret_enc", "dek_enc", "kek_id", "auto_deploy"} {
		if columnExists(t, ctx, dsn, "deployments", column) {
			t.Fatalf("deployments.%s still exists after rolling back 00017", column)
		}
	}
	definition := constraintDefinition(t, ctx, dsn, "certificate_jobs", "certificate_jobs_type_check")
	if strings.Contains(definition, "deploy") {
		t.Fatalf("certificate_jobs_type_check still allows deploy: %s", definition)
	}

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up after Down: %v", err)
	}
	if !columnExists(t, ctx, dsn, "deployments", "auto_deploy") {
		t.Fatal("deployments.auto_deploy is missing after re-applying migration")
	}
}

// TestDeployJobDedupeMigrationUp проверяет миграцию 00018: активная deploy-задача
// уникальна на deployment, а не на сертификат.
func TestDeployJobDedupeMigrationUp(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_DB_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	definition := indexDefinition(t, ctx, dsn, "certificate_jobs_active_uniq")
	if !strings.Contains(definition, "deployment_id") {
		t.Fatalf("certificate_jobs_active_uniq does not include deployment_id: %s", definition)
	}
}

// TestDeployJobDedupeMigrationDown проверяет обратимость 00018.
func TestDeployJobDedupeMigrationDown(t *testing.T) {
	dsn := os.Getenv("CMS_TEST_MIGRATE_DSN")
	if dsn == "" {
		t.Skip("CMS_TEST_MIGRATE_DSN is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up: %v", err)
	}
	if err := migrate.Down(ctx, dsn); err != nil {
		t.Fatalf("Down: %v", err)
	}
	if definition := indexDefinition(t, ctx, dsn, "certificate_jobs_active_uniq"); strings.Contains(definition, "deployment_id") {
		t.Fatalf("certificate_jobs_active_uniq still includes deployment_id: %s", definition)
	}

	if err := migrate.Up(ctx, dsn); err != nil {
		t.Fatalf("Up after Down: %v", err)
	}
	if definition := indexDefinition(t, ctx, dsn, "certificate_jobs_active_uniq"); !strings.Contains(definition, "deployment_id") {
		t.Fatalf("certificate_jobs_active_uniq does not include deployment_id after re-applying: %s", definition)
	}
}

// indexDefinition возвращает определение индекса в схеме public.
func indexDefinition(t *testing.T, ctx context.Context, dsn, index string) string {
	t.Helper()

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer db.Close()

	var definition string
	err = db.QueryRowContext(ctx,
		`SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND indexname = $1`, index).Scan(&definition)
	if err != nil {
		t.Fatalf("check index %s: %v", index, err)
	}
	if definition == "" {
		t.Fatalf("index %s is missing", index)
	}
	return definition
}

// constraintDefinition возвращает определение CHECK-констрейнта.
func constraintDefinition(t *testing.T, ctx context.Context, dsn, table, constraint string) string {
	t.Helper()

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer db.Close()

	var definition string
	err = db.QueryRowContext(ctx, `
		SELECT pg_get_constraintdef(oid)
		FROM pg_constraint
		WHERE conrelid = $1::regclass AND conname = $2`,
		"public."+table, constraint).Scan(&definition)
	if err != nil {
		t.Fatalf("check constraint %s: %v", constraint, err)
	}
	return definition
}

// tableExists сообщает, существует ли таблица в схеме public.
func tableExists(t *testing.T, ctx context.Context, dsn, table string) bool {
	t.Helper()

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer db.Close()

	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+table).Scan(&exists); err != nil {
		t.Fatalf("check table %s: %v", table, err)
	}
	return exists
}

// columnExists сообщает, существует ли колонка в схеме public.
func columnExists(t *testing.T, ctx context.Context, dsn, table, column string) bool {
	t.Helper()

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer db.Close()

	var exists bool
	err = db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2
		)`, table, column).Scan(&exists)
	if err != nil {
		t.Fatalf("check column %s.%s: %v", table, column, err)
	}
	return exists
}

// indexExists проверяет наличие индекса в схеме public.
func indexExists(t *testing.T, ctx context.Context, dsn, index string) bool {
	t.Helper()

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer db.Close()

	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+index).Scan(&exists); err != nil {
		t.Fatalf("check index %s: %v", index, err)
	}
	return exists
}
