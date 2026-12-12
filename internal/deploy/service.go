// Package deploy реализует pull-раздачу сертификатов: карточки deployment,
// сборку бандла для агента и приём отчётов о применении.
package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/certificates"
	"cms/internal/domain"
	"cms/internal/keystore"
	"cms/internal/metrics"
	"cms/internal/rbac"
	"cms/internal/schedule"
	"cms/internal/store"
)

// Форматы бандла.
const (
	FormatPEM = "pem"
	FormatPFX = "pfx"
	FormatJKS = "jks"

	// TargetPull — раздача по запросу агента; остальные типы — push-цели.
	TargetPull = "pull"

	// Статусы запуска deployment в истории и last_status.
	RunSuccess = "success"
	RunFailed  = "failed"

	defaultRunHistory = 20
	// cardRunHistory — сколько запусков показывать в карточке сертификата.
	cardRunHistory    = 5
	maxNameLen        = 128
	maxFingerprintLen = 128
	maxMessageLen     = 2048
)

// Deployment — deployment с доменом сертификата и последними запусками.
type Deployment struct {
	store.Deployment
	// CertificateDomain — primary-домен сертификата.
	CertificateDomain string
	// CertificateFingerprint — SHA-256 текущей версии; используется как ETag.
	CertificateFingerprint string
	// TeamID — команда сертификата, к которому привязан deployment.
	TeamID uuid.UUID
	// OrganizationName заполняется только в общем списке UI.
	OrganizationName string
	// Runs — последние запуски в карточке.
	Runs []store.DeploymentRun
}

// CreateRequest — параметры создания deployment'а. Secret — открытый текст
// секрета цели (SSH-ключ, S3-креды, webhook secret); он шифруется в сервисе и
// дальше не используется. Config — только несекретные поля.
type CreateRequest struct {
	OrgID         uuid.UUID
	CertificateID uuid.UUID
	Name          string
	Format        string
	TargetType    string
	Config        []byte
	Secret        []byte
	AutoDeploy    bool
}

// CreateParams — параметры записи deployment'а в хранилище: несекретная
// конфигурация и шифротекст секрета. Открытый секрет сюда не передаётся.
type CreateParams struct {
	OrgID         uuid.UUID
	CertificateID uuid.UUID
	Name          string
	Format        string
	TargetType    string
	Config        []byte
	SecretEnc     []byte
	DekEnc        []byte
	KEKID         string
	AutoDeploy    bool
}

// UpdateRequest — параметры изменения deployment'а. Nil-указатель означает
// «не менять», пустой Secret — сохранить текущий секрет.
type UpdateRequest struct {
	OrgID        uuid.UUID
	DeploymentID uuid.UUID
	Name         *string
	Format       *string
	TargetType   *string
	Config       []byte
	Secret       []byte
	AutoDeploy   *bool
	Enabled      *bool
}

// UpdateParams — запись изменений deployment'а. HasSecret = false сохраняет
// текущий шифротекст; для pull секретные поля очищаются.
type UpdateParams struct {
	OrgID      uuid.UUID
	ID         uuid.UUID
	Name       string
	Format     string
	TargetType string
	Config     []byte
	AutoDeploy bool
	Enabled    bool
	HasSecret  bool
	SecretEnc  []byte
	DekEnc     []byte
	KEKID      string
}

// Secret — шифротекст секрета цели: DEK на deployment, KEK локальный.
type Secret struct {
	SecretEnc []byte
	DekEnc    []byte
	KekID     string
}

// DeployJobRequest — постановка задачи deploy в очередь.
type DeployJobRequest struct {
	OrgID         uuid.UUID
	CertificateID uuid.UUID
	DeploymentID  uuid.UUID
	RunAfter      time.Time
	Manual        bool
}

// DeployJobResult — результат постановки задачи. Created = false означает, что
// активная deploy-задача уже есть и вторая не создавалась.
type DeployJobResult struct {
	JobID   uuid.UUID
	Created bool
}

// BundleRequest — параметры выдачи бандла.
type BundleRequest struct {
	OrgID        uuid.UUID
	DeploymentID uuid.UUID
	Format       string
	Password     string
}

// AgentBundle — готовый бандл для агента (pull-раздача). Не путать с Bundle:
// Bundle — материалы для push-доставки на цель.
type AgentBundle struct {
	Data        []byte
	ContentType string
	Filename    string
	Format      string
	ETag        string
}

// ReportRequest — отчёт агента о применении.
type ReportRequest struct {
	OrgID        uuid.UUID
	DeploymentID uuid.UUID
	Status       string
	Fingerprint  string
	Message      string
}

// RecordRunParams — запись запуска и обновление last_* одной транзакцией.
type RecordRunParams struct {
	OrgID        uuid.UUID
	DeploymentID uuid.UUID
	Status       string
	Fingerprint  string
	Message      string
	LastError    *string
}

// CertificateSource — материал сертификата, необходимый раздаче.
type CertificateSource interface {
	Download(ctx context.Context, orgID, certificateID uuid.UUID) (certificates.Download, error)
	Export(ctx context.Context, orgID, certificateID uuid.UUID, req certificates.ExportRequest) (certificates.ExportResult, error)
}

// Repository — хранилище deployment'ов.
type Repository interface {
	Create(ctx context.Context, req CreateParams) (store.Deployment, error)
	Get(ctx context.Context, orgID, id uuid.UUID) (Deployment, error)
	GetAny(ctx context.Context, id uuid.UUID) (Deployment, error)
	List(ctx context.Context, orgID uuid.UUID, certificateID *uuid.UUID) ([]Deployment, error)
	ListAll(ctx context.Context, limit int32) ([]Deployment, error)
	ListByCertificate(ctx context.Context, certificateID uuid.UUID) ([]Deployment, error)
	Delete(ctx context.Context, orgID, id uuid.UUID) (bool, error)
	Update(ctx context.Context, req UpdateParams) (bool, error)
	RecordRun(ctx context.Context, req RecordRunParams) (store.DeploymentRun, error)
	ListRuns(ctx context.Context, deploymentID uuid.UUID, limit int32) ([]store.DeploymentRun, error)
	// DeploymentSecret возвращает шифротекст секрета цели.
	DeploymentSecret(ctx context.Context, orgID, id uuid.UUID) (Secret, error)
	// ListAutoDeploy возвращает push-deployment'ы сертификата с auto_deploy.
	ListAutoDeploy(ctx context.Context, certificateID uuid.UUID) ([]Deployment, error)
	// EnqueueDeployJob ставит deploy-задачу, если активной ещё нет.
	EnqueueDeployJob(ctx context.Context, req DeployJobRequest) (DeployJobResult, error)
	// CertificateOrg возвращает организацию сертификата или domain.ErrNotFound.
	CertificateOrg(ctx context.Context, certificateID uuid.UUID) (uuid.UUID, error)
	// CertificateTeam возвращает команду сертификата или domain.ErrNotFound.
	CertificateTeam(ctx context.Context, certificateID uuid.UUID) (uuid.UUID, error)
}

// Service — операции раздачи: pull-бандлы агента и push-доставка на цели.
type Service struct {
	repo     Repository
	certs    CertificateSource
	keys     keystore.KeyStore
	registry *Registry
	window   *schedule.Window
	audit    audit.Writer
	metrics  *metrics.Metrics
	logger   *slog.Logger
	now      func() time.Time
}

// NewService создаёт сервис раздачи. Push-зависимости подключаются сеттерами:
// unit-тесты pull-раздачи не обязаны иметь keystore и очередь.
func NewService(repo Repository, certs CertificateSource) *Service {
	return &Service{
		repo:     repo,
		certs:    certs,
		registry: NewRegistry(),
		logger:   slog.Default(),
		now:      time.Now,
	}
}

// SetKeyStore подключает хранилище DEK/KEK для секретов целей.
func (s *Service) SetKeyStore(keys keystore.KeyStore) {
	s.keys = keys
}

// SetWindow ограничивает автоматическую push-доставку окном обслуживания.
func (s *Service) SetWindow(window *schedule.Window) {
	s.window = window
}

// SetRegistry заменяет набор push-целей. Нужен, чтобы передать allowlist
// webhook из конфигурации сервиса.
func (s *Service) SetRegistry(registry *Registry) {
	if registry != nil {
		s.registry = registry
	}
}

// SetWebhookAllowlist обновляет разрешённые хосты webhook без рестарта.
func (s *Service) SetWebhookAllowlist(hosts []string) {
	if s.registry != nil {
		s.registry.SetWebhookAllowlist(hosts)
	}
}

// SetAudit подключает журнал аудита.
func (s *Service) SetAudit(writer audit.Writer) {
	s.audit = writer
}

// SetMetrics подключает метрики cms_deploy_total.
func (s *Service) SetMetrics(metricSet *metrics.Metrics) {
	s.metrics = metricSet
}

// SetLogger задаёт логгер сервиса.
func (s *Service) SetLogger(logger *slog.Logger) {
	if logger != nil {
		s.logger = logger
	}
}

// SetNow подменяет текущее время в тестах.
func (s *Service) SetNow(now func() time.Time) {
	if now != nil {
		s.now = now
	}
}

// Create проверяет владение сертификатом, валидирует тип цели и создаёт
// deployment. Секрет цели шифруется DEK/KEK и попадает в БД только шифротекстом.
func (s *Service) Create(ctx context.Context, req CreateRequest) (Deployment, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return Deployment{}, domain.Validation(domain.FieldError{
			Field: "name", Message: "name is required",
		})
	}
	if len(name) > maxNameLen {
		return Deployment{}, domain.Validation(domain.FieldError{
			Field: "name", Message: "name must not exceed 128 characters",
		})
	}
	format, err := normalizeFormat(req.Format)
	if err != nil {
		return Deployment{}, err
	}
	if req.OrgID == uuid.Nil || req.CertificateID == uuid.Nil {
		return Deployment{}, domain.Validation(domain.FieldError{
			Field: "certificate_id", Message: "certificate_id is required",
		})
	}
	targetType, config, err := s.validateTarget(req.TargetType, req.Config, req.Secret, false)
	if err != nil {
		return Deployment{}, err
	}

	teamID, err := s.repo.CertificateTeam(ctx, req.CertificateID)
	if err != nil {
		return Deployment{}, err
	}
	if err := auth.Authorize(ctx, rbac.PermDeployRun, req.OrgID, &teamID); err != nil {
		return Deployment{}, err
	}

	orgID, err := s.repo.CertificateOrg(ctx, req.CertificateID)
	if err != nil {
		return Deployment{}, err
	}
	if orgID != req.OrgID {
		return Deployment{}, domain.NotFound("certificate_not_found", "certificate not found")
	}

	params := CreateParams{
		OrgID:         req.OrgID,
		CertificateID: req.CertificateID,
		Name:          name,
		Format:        format,
		TargetType:    targetType,
		Config:        config,
		AutoDeploy:    req.AutoDeploy,
	}
	if len(req.Secret) > 0 {
		secretEnc, dekEnc, kekID, err := s.encryptSecret(ctx, req.Secret)
		if err != nil {
			return Deployment{}, err
		}
		params.SecretEnc = secretEnc
		params.DekEnc = dekEnc
		params.KEKID = kekID
	}

	created, err := s.repo.Create(ctx, params)
	if err != nil {
		return Deployment{}, fmt.Errorf("create deployment: %w", err)
	}
	return s.repo.Get(ctx, req.OrgID, created.ID)
}

// Update изменяет deployment. Пустой секрет сохраняет текущий; при смене типа
// цели секрет обязателен, потому что прежний относится к другому типу.
func (s *Service) Update(ctx context.Context, req UpdateRequest) (Deployment, error) {
	item, err := s.repo.Get(ctx, req.OrgID, req.DeploymentID)
	if err != nil {
		return Deployment{}, err
	}
	if err := auth.Authorize(ctx, rbac.PermDeployRun, req.OrgID, &item.TeamID); err != nil {
		return Deployment{}, err
	}

	name := item.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if name == "" {
		return Deployment{}, domain.Validation(domain.FieldError{
			Field: "name", Message: "name is required",
		})
	}
	if len(name) > maxNameLen {
		return Deployment{}, domain.Validation(domain.FieldError{
			Field: "name", Message: "name must not exceed 128 characters",
		})
	}

	format := item.Format
	if req.Format != nil && strings.TrimSpace(*req.Format) != "" {
		format, err = normalizeFormat(*req.Format)
		if err != nil {
			return Deployment{}, err
		}
	}

	targetType := item.TargetType
	if req.TargetType != nil && strings.TrimSpace(*req.TargetType) != "" {
		targetType = normalizeTargetType(*req.TargetType)
	}
	if targetType != item.TargetType && targetType != TargetPull && len(req.Secret) == 0 {
		return Deployment{}, domain.Validation(domain.FieldError{
			Field:   "secret",
			Message: "secret is required when target_type changes",
		})
	}

	config := item.Config
	if req.Config != nil {
		config = req.Config
	}
	validatedType, validatedConfig, err := s.validateTarget(targetType, config, req.Secret, true)
	if err != nil {
		return Deployment{}, err
	}

	params := UpdateParams{
		OrgID:      req.OrgID,
		ID:         req.DeploymentID,
		Name:       name,
		Format:     format,
		TargetType: validatedType,
		Config:     validatedConfig,
		AutoDeploy: item.AutoDeploy,
		Enabled:    item.Enabled,
	}
	if req.AutoDeploy != nil {
		params.AutoDeploy = *req.AutoDeploy
	}
	if req.Enabled != nil {
		params.Enabled = *req.Enabled
	}
	if len(req.Secret) > 0 {
		secretEnc, dekEnc, kekID, err := s.encryptSecret(ctx, req.Secret)
		if err != nil {
			return Deployment{}, err
		}
		params.HasSecret = true
		params.SecretEnc = secretEnc
		params.DekEnc = dekEnc
		params.KEKID = kekID
	}

	updated, err := s.repo.Update(ctx, params)
	if err != nil {
		return Deployment{}, fmt.Errorf("update deployment: %w", err)
	}
	if !updated {
		return Deployment{}, domain.NotFound("deployment_not_found", "deployment not found")
	}
	return s.repo.Get(ctx, req.OrgID, req.DeploymentID)
}

// validateTarget проверяет тип цели, конфигурацию и секрет. Для pull секрет
// запрещён: бандл отдаётся агенту по API. allowKeepSecret разрешает не
// передавать секрет при изменении deployment'а — тогда сохраняется текущий.
func (s *Service) validateTarget(targetTypeRaw string, configRaw, secret []byte, allowKeepSecret bool) (string, []byte, error) {
	targetType := normalizeTargetType(targetTypeRaw)
	if targetType == "" {
		targetType = TargetPull
	}
	switch targetType {
	case TargetPull:
		if len(secret) > 0 {
			return "", nil, domain.Validation(domain.FieldError{
				Field:   "secret",
				Message: "pull deployments must not have a secret",
			})
		}
		if len(configRaw) == 0 {
			configRaw = []byte("{}")
		}
		if _, err := Config(configRaw); err != nil {
			return "", nil, err
		}
		return targetType, configRaw, nil
	}

	// Неизвестный тип отклоняет registry: единственный источник истины о
	// поддерживаемых push-целях.
	config, err := Config(configRaw)
	if err != nil {
		return "", nil, err
	}
	if err := s.registry.Validate(targetType, config); err != nil {
		return "", nil, err
	}
	if len(secret) == 0 {
		if !allowKeepSecret {
			return "", nil, domain.Validation(domain.FieldError{
				Field:   "secret",
				Message: "secret is required for push deployments",
			})
		}
	} else if _, err := s.registry.Target(targetType, config, secret); err != nil {
		// Конструктор цели проверяет секрет (наличие ключа/пароля, JSON-формат),
		// не раскрывая значений в ошибках.
		return "", nil, err
	}
	if len(configRaw) == 0 {
		configRaw = []byte("{}")
	}
	return targetType, configRaw, nil
}

// encryptSecret шифрует секрет цели схемой DEK/KEK.
func (s *Service) encryptSecret(ctx context.Context, secret []byte) ([]byte, []byte, string, error) {
	if s.keys == nil {
		return nil, nil, "", errors.New("deploy: keystore is not configured")
	}
	secretEnc, dekEnc, kekID, err := s.keys.Encrypt(ctx, secret)
	if err != nil {
		return nil, nil, "", fmt.Errorf("encrypt deployment secret: %w", err)
	}
	return secretEnc, dekEnc, kekID, nil
}

// decryptSecret расшифровывает секрет цели. Вызывается только перед Deliver.
func (s *Service) decryptSecret(ctx context.Context, orgID, deploymentID uuid.UUID) ([]byte, error) {
	if s.keys == nil {
		return nil, errors.New("deploy: keystore is not configured")
	}
	secret, err := s.repo.DeploymentSecret(ctx, orgID, deploymentID)
	if err != nil {
		return nil, err
	}
	if len(secret.SecretEnc) == 0 {
		return nil, domain.NotFound("deployment_secret_missing", "deployment has no secret")
	}
	plaintext, err := s.keys.Decrypt(ctx, secret.SecretEnc, secret.DekEnc, secret.KekID)
	if err != nil {
		return nil, fmt.Errorf("decrypt deployment secret: %w", err)
	}
	return plaintext, nil
}

// List возвращает deployment'ы организации.
func (s *Service) List(ctx context.Context, orgID uuid.UUID, certificateID *uuid.UUID) ([]Deployment, error) {
	if err := auth.AuthorizeAnyOrg(ctx, []rbac.Permission{rbac.PermDeployRead, rbac.PermCertRead}, orgID); err != nil {
		return nil, err
	}
	items, err := s.repo.List(ctx, orgID, certificateID)
	if err != nil {
		return nil, fmt.Errorf("list deployments: %w", err)
	}
	return items, nil
}

// ListAll возвращает deployment'ы всех организаций для UI.
func (s *Service) ListAll(ctx context.Context, limit int32) ([]Deployment, error) {
	if limit <= 0 {
		limit = 200
	}
	items, err := s.repo.ListAll(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("list all deployments: %w", err)
	}
	return items, nil
}

// ListByCertificate возвращает deployment'ы сертификата для карточки вместе с
// последними запусками: карточка показывает историю push-доставок.
func (s *Service) ListByCertificate(ctx context.Context, certificateID uuid.UUID) ([]Deployment, error) {
	items, err := s.repo.ListByCertificate(ctx, certificateID)
	if err != nil {
		return nil, fmt.Errorf("list deployments by certificate: %w", err)
	}
	for i := range items {
		runs, err := s.repo.ListRuns(ctx, items[i].ID, cardRunHistory)
		if err != nil {
			// История не должна ломать карточку сертификата.
			s.logger.Warn("list deployment runs",
				slog.String("deployment_id", items[i].ID.String()),
				slog.String("error", err.Error()),
			)
			continue
		}
		items[i].Runs = runs
	}
	return items, nil
}

// Get возвращает deployment организации с историей запусков.
func (s *Service) Get(ctx context.Context, orgID, id uuid.UUID) (Deployment, error) {
	item, err := s.repo.Get(ctx, orgID, id)
	if err != nil {
		return Deployment{}, err
	}
	if err := auth.AuthorizeAny(ctx, []rbac.Permission{rbac.PermDeployRead, rbac.PermCertRead}, orgID, &item.TeamID); err != nil {
		return Deployment{}, err
	}
	return s.withRuns(ctx, item)
}

// GetAny возвращает deployment без ограничения организацией (UI администратора).
func (s *Service) GetAny(ctx context.Context, id uuid.UUID) (Deployment, error) {
	item, err := s.repo.GetAny(ctx, id)
	if err != nil {
		return Deployment{}, err
	}
	return s.withRuns(ctx, item)
}

// Delete удаляет deployment организации.
func (s *Service) Delete(ctx context.Context, orgID, id uuid.UUID) error {
	item, err := s.repo.Get(ctx, orgID, id)
	if err != nil {
		return err
	}
	if err := auth.Authorize(ctx, rbac.PermDeployRun, orgID, &item.TeamID); err != nil {
		return err
	}
	deleted, err := s.repo.Delete(ctx, orgID, id)
	if err != nil {
		return fmt.Errorf("delete deployment: %w", err)
	}
	if !deleted {
		return domain.NotFound("deployment_not_found", "deployment not found")
	}
	return nil
}

// Bundle собирает PEM-zip, PFX или JKS для агента. Пароль используется только
// в памяти и не сохраняется.
func (s *Service) Bundle(ctx context.Context, req BundleRequest) (AgentBundle, error) {
	if s.certs == nil {
		return AgentBundle{}, errors.New("deploy: certificate source is not configured")
	}
	item, err := s.repo.Get(ctx, req.OrgID, req.DeploymentID)
	if err != nil {
		return AgentBundle{}, err
	}
	if err := auth.Authorize(ctx, rbac.PermDeployRun, req.OrgID, &item.TeamID); err != nil {
		return AgentBundle{}, err
	}

	format := strings.TrimSpace(req.Format)
	if format == "" {
		format = item.Format
	}
	format, err = normalizeFormat(format)
	if err != nil {
		return AgentBundle{}, err
	}

	etag := item.CertificateFingerprint
	switch format {
	case FormatPFX, FormatJKS:
		result, err := s.certs.Export(ctx, req.OrgID, item.CertificateID, certificates.ExportRequest{
			Format:   format,
			Password: req.Password,
			Alias:    aliasFromConfig(item.Config),
		})
		if err != nil {
			return AgentBundle{}, err
		}
		return AgentBundle{
			Data:        result.Data,
			ContentType: result.ContentType,
			Filename:    result.Filename,
			Format:      result.Format,
			ETag:        etag,
		}, nil
	default:
		material, err := s.certs.Download(ctx, req.OrgID, item.CertificateID)
		if err != nil {
			return AgentBundle{}, err
		}
		archive, err := material.Archive()
		if err != nil {
			return AgentBundle{}, fmt.Errorf("build deployment bundle: %w", err)
		}
		return AgentBundle{
			Data:        archive,
			ContentType: certificates.ContentTypePEM,
			Filename:    "deployment-" + item.ID.String() + ".zip",
			Format:      FormatPEM,
			ETag:        etag,
		}, nil
	}
}

// Report записывает отчёт агента: запуск в истории и last_* deployment.
func (s *Service) Report(ctx context.Context, req ReportRequest) (store.DeploymentRun, error) {
	item, err := s.repo.Get(ctx, req.OrgID, req.DeploymentID)
	if err != nil {
		return store.DeploymentRun{}, err
	}
	if err := auth.Authorize(ctx, rbac.PermDeployRun, req.OrgID, &item.TeamID); err != nil {
		return store.DeploymentRun{}, err
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	if status != "success" && status != "failed" {
		return store.DeploymentRun{}, domain.Validation(domain.FieldError{
			Field: "status", Message: "status must be success or failed",
		})
	}
	fingerprint := strings.TrimSpace(req.Fingerprint)
	if len(fingerprint) > maxFingerprintLen {
		return store.DeploymentRun{}, domain.Validation(domain.FieldError{
			Field: "fingerprint", Message: "fingerprint is too long",
		})
	}
	message := strings.TrimSpace(req.Message)
	if len(message) > maxMessageLen {
		return store.DeploymentRun{}, domain.Validation(domain.FieldError{
			Field: "message", Message: "message is too long",
		})
	}

	var lastError *string
	if status == "failed" {
		if message == "" {
			message = "deployment failed"
		}
		lastError = &message
	}

	run, err := s.repo.RecordRun(ctx, RecordRunParams{
		OrgID:        req.OrgID,
		DeploymentID: req.DeploymentID,
		Status:       status,
		Fingerprint:  fingerprint,
		Message:      message,
		LastError:    lastError,
	})
	if err != nil {
		return store.DeploymentRun{}, err
	}
	return run, nil
}

// RunRequest — параметры ручного запуска deployment'а.
type RunRequest struct {
	OrgID        uuid.UUID
	DeploymentID uuid.UUID
}

// RunResult — поставленная задача deploy. Created = false означает, что
// активная deploy-задача уже стоит в очереди.
type RunResult struct {
	JobID   uuid.UUID
	Created bool
}

// Run ставит ручную deploy-задачу. Ручной запуск окном обслуживания не
// ограничен: окно проверяет воркер только для автоматических задач.
func (s *Service) Run(ctx context.Context, req RunRequest) (RunResult, error) {
	item, err := s.repo.Get(ctx, req.OrgID, req.DeploymentID)
	if err != nil {
		return RunResult{}, err
	}
	if err := auth.Authorize(ctx, rbac.PermDeployRun, req.OrgID, &item.TeamID); err != nil {
		return RunResult{}, err
	}
	if item.TargetType == TargetPull {
		return RunResult{}, domain.Conflict("deployment_not_push",
			"pull deployments are delivered by the agent, a job is not required")
	}
	if !item.Enabled {
		return RunResult{}, domain.Conflict("deployment_disabled", "deployment is disabled")
	}

	result, err := s.repo.EnqueueDeployJob(ctx, DeployJobRequest{
		OrgID:         item.OrgID,
		CertificateID: item.CertificateID,
		DeploymentID:  item.ID,
		RunAfter:      s.now().UTC(),
		Manual:        true,
	})
	if err != nil {
		return RunResult{}, fmt.Errorf("enqueue deploy job: %w", err)
	}
	return RunResult{JobID: result.JobID, Created: result.Created}, nil
}

// ScheduleAutoDeploy ставит deploy-задачи для push-deployment'ов сертификата с
// auto_deploy. Вызывается после успешного выпуска или продления; ошибки
// возвращаются вызывающему, но выпуск не отменяют.
func (s *Service) ScheduleAutoDeploy(ctx context.Context, orgID, certificateID uuid.UUID) error {
	items, err := s.repo.ListAutoDeploy(ctx, certificateID)
	if err != nil {
		return fmt.Errorf("list auto deploy deployments: %w", err)
	}
	for _, item := range items {
		if item.OrgID != orgID {
			continue
		}
		result, err := s.repo.EnqueueDeployJob(ctx, DeployJobRequest{
			OrgID:         orgID,
			CertificateID: certificateID,
			DeploymentID:  item.ID,
			RunAfter:      s.now().UTC(),
		})
		if err != nil {
			s.logger.Warn("schedule auto deploy",
				slog.String("deployment_id", item.ID.String()),
				slog.String("error", err.Error()),
			)
			continue
		}
		if !result.Created {
			// Активная deploy-задача уже есть: вторую не ставим.
			s.logger.Info("deploy job already queued",
				slog.String("deployment_id", item.ID.String()),
			)
			continue
		}
		s.writeAudit(ctx, "deployment.run", item, map[string]any{
			"auto_deploy": true,
			"job_id":      result.JobID.String(),
		})
	}
	return nil
}

// writeAudit пишет событие аудита раздачи. Details не содержат секретов:
// вызывающий код передаёт только идентификаторы и флаги.
func (s *Service) writeAudit(ctx context.Context, action string, item Deployment, details map[string]any) {
	if s.audit == nil {
		return
	}
	orgID := item.OrgID
	payload := make(map[string]any, len(details)+3)
	for key, value := range details {
		payload[key] = value
	}
	payload["certificate_id"] = item.CertificateID.String()
	payload["target_type"] = item.TargetType

	err := s.audit.Write(ctx, audit.Event{
		OrgID:        &orgID,
		ActorType:    "system",
		ActorID:      "cms",
		Action:       action,
		ResourceType: "deployment",
		ResourceID:   item.ID.String(),
		Details:      payload,
	})
	if err != nil {
		s.logger.Warn("write deployment audit",
			slog.String("action", action),
			slog.String("deployment_id", item.ID.String()),
			slog.String("error", err.Error()),
		)
	}
}

// withRuns дополняет deployment историей запусков.
func (s *Service) withRuns(ctx context.Context, item Deployment) (Deployment, error) {
	runs, err := s.repo.ListRuns(ctx, item.ID, defaultRunHistory)
	if err != nil {
		return Deployment{}, fmt.Errorf("list deployment runs: %w", err)
	}
	item.Runs = runs
	return item, nil
}

// normalizeFormat проверяет формат и подставляет pem по умолчанию.
func normalizeFormat(raw string) (string, error) {
	format := strings.ToLower(strings.TrimSpace(raw))
	if format == "" {
		return FormatPEM, nil
	}
	switch format {
	case FormatPEM, FormatPFX, FormatJKS:
		return format, nil
	default:
		return "", domain.Validation(domain.FieldError{
			Field: "format", Message: "format must be one of pem, pfx, jks",
		})
	}
}

// aliasFromConfig читает необязательный alias JKS из deployments.config.
func aliasFromConfig(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var config struct {
		Alias string `json:"alias"`
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		return ""
	}
	return strings.TrimSpace(config.Alias)
}
