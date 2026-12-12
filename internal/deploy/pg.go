package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"cms/internal/domain"
	"cms/internal/store"
)

// PGRepository — реализация Repository поверх PostgreSQL/sqlc.
type PGRepository struct {
	queries *store.Queries
}

// NewPGRepository создаёт репозиторий deployment'ов.
func NewPGRepository(pool *pgxpool.Pool) *PGRepository {
	return &PGRepository{queries: store.New(pool)}
}

// Create создаёт deployment с несекретной конфигурацией и шифротекстом секрета.
// У pull-deployment'ов секретных полей нет.
func (r *PGRepository) Create(ctx context.Context, req CreateParams) (store.Deployment, error) {
	targetType := req.TargetType
	if targetType == "" {
		targetType = TargetPull
	}
	config := req.Config
	if len(config) == 0 {
		config = []byte("{}")
	}
	var kekID *string
	if req.KEKID != "" {
		value := req.KEKID
		kekID = &value
	}

	created, err := r.queries.CreateDeployment(ctx, store.CreateDeploymentParams{
		OrgID:         req.OrgID,
		CertificateID: req.CertificateID,
		Name:          req.Name,
		TargetType:    targetType,
		Config:        config,
		Format:        req.Format,
		SecretEnc:     req.SecretEnc,
		DekEnc:        req.DekEnc,
		KekID:         kekID,
		AutoDeploy:    req.AutoDeploy,
	})
	if err != nil {
		return store.Deployment{}, fmt.Errorf("create deployment: %w", err)
	}
	return created, nil
}

// Update изменяет deployment, сохраняя текущий секрет, если новый не задан.
// При переходе на pull секретные поля очищаются запросом.
func (r *PGRepository) Update(ctx context.Context, req UpdateParams) (bool, error) {
	config := req.Config
	if len(config) == 0 {
		config = []byte("{}")
	}
	var kekID *string
	if req.HasSecret && req.KEKID != "" {
		value := req.KEKID
		kekID = &value
	}

	_, err := r.queries.UpdateDeployment(ctx, store.UpdateDeploymentParams{
		Name:       req.Name,
		TargetType: req.TargetType,
		Format:     req.Format,
		Config:     config,
		AutoDeploy: req.AutoDeploy,
		Enabled:    req.Enabled,
		SecretEnc:  req.SecretEnc,
		DekEnc:     req.DekEnc,
		KekID:      kekID,
		ID:         req.ID,
		OrgID:      req.OrgID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("update deployment: %w", err)
	}
	return true, nil
}

// DeploymentSecret возвращает шифротекст секрета цели.
func (r *PGRepository) DeploymentSecret(ctx context.Context, orgID, id uuid.UUID) (Secret, error) {
	row, err := r.queries.GetDeploymentSecret(ctx, store.GetDeploymentSecretParams{ID: id, OrgID: orgID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Secret{}, domain.NotFound("deployment_not_found", "deployment not found")
		}
		return Secret{}, fmt.Errorf("get deployment secret: %w", err)
	}
	secret := Secret{SecretEnc: row.SecretEnc, DekEnc: row.DekEnc}
	if row.KekID != nil {
		secret.KekID = *row.KekID
	}
	return secret, nil
}

// ListAutoDeploy возвращает push-deployment'ы сертификата с auto_deploy.
func (r *PGRepository) ListAutoDeploy(ctx context.Context, certificateID uuid.UUID) ([]Deployment, error) {
	rows, err := r.queries.ListAutoDeployDeployments(ctx, certificateID)
	if err != nil {
		return nil, fmt.Errorf("list auto deploy deployments: %w", err)
	}
	items := make([]Deployment, 0, len(rows))
	for _, row := range rows {
		items = append(items, Deployment{Deployment: store.Deployment{
			ID:            row.ID,
			OrgID:         row.OrgID,
			CertificateID: row.CertificateID,
			Name:          row.Name,
			TargetType:    row.TargetType,
			Config:        row.Config,
			Format:        row.Format,
			Enabled:       true,
			AutoDeploy:    true,
		}})
	}
	return items, nil
}

// EnqueueDeployJob ставит deploy-задачу, если активной задачи по сертификату
// ещё нет. Повторная постановка не создаёт дубль.
func (r *PGRepository) EnqueueDeployJob(ctx context.Context, req DeployJobRequest) (DeployJobResult, error) {
	payload, err := json.Marshal(DeployJobPayload{
		DeploymentID:  req.DeploymentID,
		CertificateID: req.CertificateID,
		Manual:        req.Manual,
	})
	if err != nil {
		return DeployJobResult{}, fmt.Errorf("marshal deploy payload: %w", err)
	}
	runAfter := req.RunAfter
	if runAfter.IsZero() {
		runAfter = time.Now().UTC()
	}

	job, err := r.queries.CreateDeployJob(ctx, store.CreateDeployJobParams{
		OrgID:         req.OrgID,
		CertificateID: req.CertificateID,
		Payload:       payload,
		RunAfter:      pgtype.Timestamptz{Time: runAfter.UTC(), Valid: true},
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Активная deploy-задача уже стоит в очереди.
			return DeployJobResult{}, nil
		}
		return DeployJobResult{}, fmt.Errorf("create deploy job: %w", err)
	}
	return DeployJobResult{JobID: job.ID, Created: true}, nil
}

// Get возвращает deployment организации.
func (r *PGRepository) Get(ctx context.Context, orgID, id uuid.UUID) (Deployment, error) {
	row, err := r.queries.GetDeployment(ctx, store.GetDeploymentParams{ID: id, OrgID: orgID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Deployment{}, domain.NotFound("deployment_not_found", "deployment not found")
		}
		return Deployment{}, fmt.Errorf("get deployment: %w", err)
	}
	return deploymentFromGet(row), nil
}

// GetAny возвращает deployment без ограничения организацией.
func (r *PGRepository) GetAny(ctx context.Context, id uuid.UUID) (Deployment, error) {
	row, err := r.queries.GetDeploymentByID(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Deployment{}, domain.NotFound("deployment_not_found", "deployment not found")
		}
		return Deployment{}, fmt.Errorf("get deployment: %w", err)
	}
	return deploymentFromAny(row), nil
}

// List возвращает deployment'ы организации.
func (r *PGRepository) List(ctx context.Context, orgID uuid.UUID, certificateID *uuid.UUID) ([]Deployment, error) {
	rows, err := r.queries.ListDeployments(ctx, store.ListDeploymentsParams{
		OrgID:         orgID,
		CertificateID: nullableUUID(certificateID),
	})
	if err != nil {
		return nil, fmt.Errorf("list deployments: %w", err)
	}
	items := make([]Deployment, 0, len(rows))
	for _, row := range rows {
		items = append(items, deploymentFromList(row))
	}
	return items, nil
}

// ListAll возвращает deployment'ы всех организаций для UI.
func (r *PGRepository) ListAll(ctx context.Context, limit int32) ([]Deployment, error) {
	rows, err := r.queries.ListAllDeployments(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("list all deployments: %w", err)
	}
	items := make([]Deployment, 0, len(rows))
	for _, row := range rows {
		item := deploymentFromAll(row)
		item.OrganizationName = row.OrgName
		items = append(items, item)
	}
	return items, nil
}

// ListByCertificate возвращает deployment'ы сертификата.
func (r *PGRepository) ListByCertificate(ctx context.Context, certificateID uuid.UUID) ([]Deployment, error) {
	rows, err := r.queries.ListDeploymentsByCertificate(ctx, certificateID)
	if err != nil {
		return nil, fmt.Errorf("list deployments by certificate: %w", err)
	}
	items := make([]Deployment, 0, len(rows))
	for _, row := range rows {
		items = append(items, deploymentFromCertificate(row))
	}
	return items, nil
}

// Delete удаляет deployment организации.
func (r *PGRepository) Delete(ctx context.Context, orgID, id uuid.UUID) (bool, error) {
	deleted, err := r.queries.DeleteDeployment(ctx, store.DeleteDeploymentParams{ID: id, OrgID: orgID})
	if err != nil {
		return false, fmt.Errorf("delete deployment: %w", err)
	}
	return deleted > 0, nil
}

// RecordRun обновляет last_* и пишет запуск одной транзакцией.
func (r *PGRepository) RecordRun(ctx context.Context, req RecordRunParams) (store.DeploymentRun, error) {
	run, err := r.queries.RecordDeploymentRun(ctx, store.RecordDeploymentRunParams{
		Status:       req.Status,
		Fingerprint:  req.Fingerprint,
		Message:      req.Message,
		LastError:    req.LastError,
		DeploymentID: req.DeploymentID,
		OrgID:        req.OrgID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.DeploymentRun{}, domain.NotFound("deployment_not_found", "deployment not found")
		}
		return store.DeploymentRun{}, fmt.Errorf("record deployment run: %w", err)
	}
	return run, nil
}

// ListRuns возвращает последние запуски deployment.
func (r *PGRepository) ListRuns(ctx context.Context, deploymentID uuid.UUID, limit int32) ([]store.DeploymentRun, error) {
	runs, err := r.queries.ListDeploymentRuns(ctx, store.ListDeploymentRunsParams{
		DeploymentID: deploymentID,
		RowLimit:     limit,
	})
	if err != nil {
		return nil, fmt.Errorf("list deployment runs: %w", err)
	}
	return runs, nil
}

// CertificateOrg возвращает организацию сертификата.
func (r *PGRepository) CertificateOrg(ctx context.Context, certificateID uuid.UUID) (uuid.UUID, error) {
	certificate, err := r.queries.GetCertificateByID(ctx, certificateID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, domain.NotFound("certificate_not_found", "certificate not found")
		}
		return uuid.Nil, fmt.Errorf("get certificate: %w", err)
	}
	return certificate.OrgID, nil
}

// CertificateTeam возвращает команду сертификата.
func (r *PGRepository) CertificateTeam(ctx context.Context, certificateID uuid.UUID) (uuid.UUID, error) {
	certificate, err := r.queries.GetCertificateByID(ctx, certificateID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, domain.NotFound("certificate_not_found", "certificate not found")
		}
		return uuid.Nil, fmt.Errorf("get certificate: %w", err)
	}
	return certificate.TeamID, nil
}

// deploymentFromGet конвертирует строку GetDeployment.
func deploymentFromGet(row store.GetDeploymentRow) Deployment {
	return Deployment{
		Deployment: store.Deployment{
			ID:            row.ID,
			OrgID:         row.OrgID,
			CertificateID: row.CertificateID,
			Name:          row.Name,
			TargetType:    row.TargetType,
			Config:        row.Config,
			Enabled:       row.Enabled,
			LastRunAt:     row.LastRunAt,
			LastStatus:    row.LastStatus,
			LastError:     row.LastError,
			Format:        row.Format,
		},
		CertificateDomain:      row.CertificateDomain,
		CertificateFingerprint: stringValue(row.CertificateFingerprint),
		TeamID:                 row.CertificateTeamID,
	}
}

// deploymentFromAny конвертирует строку GetDeploymentByID.
func deploymentFromAny(row store.GetDeploymentByIDRow) Deployment {
	return Deployment{
		Deployment: store.Deployment{
			ID:            row.ID,
			OrgID:         row.OrgID,
			CertificateID: row.CertificateID,
			Name:          row.Name,
			TargetType:    row.TargetType,
			Config:        row.Config,
			Enabled:       row.Enabled,
			LastRunAt:     row.LastRunAt,
			LastStatus:    row.LastStatus,
			LastError:     row.LastError,
			Format:        row.Format,
		},
		CertificateDomain:      row.CertificateDomain,
		CertificateFingerprint: stringValue(row.CertificateFingerprint),
		TeamID:                 row.CertificateTeamID,
	}
}

// deploymentFromList конвертирует строку ListDeployments.
func deploymentFromList(row store.ListDeploymentsRow) Deployment {
	return Deployment{
		Deployment: store.Deployment{
			ID:            row.ID,
			OrgID:         row.OrgID,
			CertificateID: row.CertificateID,
			Name:          row.Name,
			TargetType:    row.TargetType,
			Config:        row.Config,
			Enabled:       row.Enabled,
			LastRunAt:     row.LastRunAt,
			LastStatus:    row.LastStatus,
			LastError:     row.LastError,
			Format:        row.Format,
		},
		CertificateDomain:      row.CertificateDomain,
		CertificateFingerprint: stringValue(row.CertificateFingerprint),
		TeamID:                 row.CertificateTeamID,
	}
}

// deploymentFromAll конвертирует строку ListAllDeployments.
func deploymentFromAll(row store.ListAllDeploymentsRow) Deployment {
	return Deployment{
		Deployment: store.Deployment{
			ID:            row.ID,
			OrgID:         row.OrgID,
			CertificateID: row.CertificateID,
			Name:          row.Name,
			TargetType:    row.TargetType,
			Config:        row.Config,
			Enabled:       row.Enabled,
			LastRunAt:     row.LastRunAt,
			LastStatus:    row.LastStatus,
			LastError:     row.LastError,
			Format:        row.Format,
		},
		CertificateDomain:      row.CertificateDomain,
		CertificateFingerprint: stringValue(row.CertificateFingerprint),
		TeamID:                 row.CertificateTeamID,
	}
}

// deploymentFromCertificate конвертирует строку ListDeploymentsByCertificate.
func deploymentFromCertificate(row store.ListDeploymentsByCertificateRow) Deployment {
	return deploymentFromList(store.ListDeploymentsRow(row))
}

// nullableUUID конвертирует необязательный UUID в pgtype.UUID.
func nullableUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}

// stringValue разыменовывает необязательную строку.
func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
