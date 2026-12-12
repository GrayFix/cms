package certificates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/domain"
	"cms/internal/store"
)

// uniqueViolation — код PostgreSQL для нарушения уникальности.
const uniqueViolation = "23505"

// EnsureCertificate находит сертификат по набору SAN или создаёт pending-запись.
func (r *PGRepository) EnsureCertificate(ctx context.Context, req EnsureCertificateRequest) (uuid.UUID, error) {
	existing, err := r.queries.FindCertificateBySans(ctx, store.FindCertificateBySansParams{
		OrgID:        req.OrgID,
		TeamID:       req.TeamID,
		IssuerID:     pgtype.UUID{Bytes: req.IssuerID, Valid: true},
		Sans:         req.Domains,
		DnsAccountID: pgUUID(req.DNSAccountID),
	})
	if err == nil {
		return existing.ID, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, fmt.Errorf("find certificate: %w", err)
	}

	created, err := r.queries.CreatePendingCertificate(ctx, store.CreatePendingCertificateParams{
		OrgID:         req.OrgID,
		TeamID:        req.TeamID,
		PrimaryDomain: req.PrimaryDomain,
		Sans:          req.Domains,
		IssuerID:      pgtype.UUID{Bytes: req.IssuerID, Valid: true},
		DnsAccountID:  pgUUID(req.DNSAccountID),
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("create pending certificate: %w", err)
	}
	return created.ID, nil
}

// CreateRequested создаёт pending-сертификат и issue-задачу в одной транзакции.
// Идемпотентность обеспечивает уникальный ключ (org_id, key): тот же ключ с тем
// же хешем возвращает существующие идентификаторы, другой хеш — конфликт.
func (r *PGRepository) CreateRequested(ctx context.Context, req CreateRequestedRequest) (RequestResult, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return RequestResult{}, fmt.Errorf("begin request transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := store.New(tx)
	existing, err := q.GetIdempotencyKey(ctx, store.GetIdempotencyKeyParams{
		OrgID: req.OrgID,
		Key:   req.IdempotencyKey,
	})
	switch {
	case err == nil:
		return r.replayRequest(ctx, tx, q, req, existing)
	case !errors.Is(err, pgx.ErrNoRows):
		return RequestResult{}, fmt.Errorf("get idempotency key: %w", err)
	}

	certificateID, err := r.pendingCertificate(ctx, q, req)
	if err != nil {
		return RequestResult{}, err
	}

	jobID, err := r.enqueueIssue(ctx, q, req, certificateID)
	if err != nil {
		return RequestResult{}, err
	}

	if err := q.CreateIdempotencyKey(ctx, store.CreateIdempotencyKeyParams{
		OrgID:         req.OrgID,
		Key:           req.IdempotencyKey,
		RequestHash:   req.RequestHash,
		CertificateID: certificateID,
	}); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
			// Параллельный запрос с тем же ключом успел зафиксироваться.
			raced, raceErr := q.GetIdempotencyKey(ctx, store.GetIdempotencyKeyParams{
				OrgID: req.OrgID,
				Key:   req.IdempotencyKey,
			})
			if raceErr != nil {
				return RequestResult{}, fmt.Errorf("re-read idempotency key: %w", raceErr)
			}
			return r.replayRequest(ctx, tx, q, req, raced)
		}
		return RequestResult{}, fmt.Errorf("create idempotency key: %w", err)
	}

	if err := q.CreateAuditEvent(ctx, store.CreateAuditEventParams{
		OrgID:        pgtype.UUID{Bytes: req.OrgID, Valid: true},
		ActorType:    actorType(req.ActorType),
		ActorID:      actorID(req.ActorID),
		Action:       "certificate.requested",
		ResourceType: "certificate",
		ResourceID:   stringPtr(certificateID.String()),
		Details:      requestedDetails(req, certificateID, jobID),
	}); err != nil {
		return RequestResult{}, fmt.Errorf("create audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return RequestResult{}, fmt.Errorf("commit request transaction: %w", err)
	}
	return RequestResult{CertificateID: certificateID, JobID: jobID}, nil
}

// replayRequest обрабатывает повторный Idempotency-Key.
func (r *PGRepository) replayRequest(ctx context.Context, tx pgx.Tx, q *store.Queries, req CreateRequestedRequest, existing store.IdempotencyKey) (RequestResult, error) {
	if existing.RequestHash != req.RequestHash {
		return RequestResult{}, domain.Conflict("idempotency_conflict",
			"idempotency key was already used with a different request")
	}

	job, err := q.GetLatestJobByCertificate(ctx, store.GetLatestJobByCertificateParams{
		CertificateID: existing.CertificateID,
		Type:          "issue",
	})
	if err != nil {
		return RequestResult{}, fmt.Errorf("get latest issue job: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RequestResult{}, fmt.Errorf("commit replayed request: %w", err)
	}
	return RequestResult{CertificateID: existing.CertificateID, JobID: job.ID}, nil
}

// pendingCertificate переиспользует pending-сертификат с тем же набором SAN,
// чтобы повторная заявка не создавала дубль.
func (r *PGRepository) pendingCertificate(ctx context.Context, q *store.Queries, req CreateRequestedRequest) (uuid.UUID, error) {
	pending, err := q.FindPendingCertificateBySans(ctx, store.FindPendingCertificateBySansParams{
		OrgID:        req.OrgID,
		TeamID:       req.TeamID,
		IssuerID:     pgtype.UUID{Bytes: req.IssuerID, Valid: true},
		Sans:         req.Domains,
		DnsAccountID: pgUUID(req.DNSAccountID),
	})
	if err == nil {
		return pending.ID, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, fmt.Errorf("find pending certificate: %w", err)
	}

	created, err := q.CreatePendingCertificate(ctx, store.CreatePendingCertificateParams{
		OrgID:         req.OrgID,
		TeamID:        req.TeamID,
		PrimaryDomain: req.PrimaryDomain,
		Sans:          req.Domains,
		IssuerID:      pgtype.UUID{Bytes: req.IssuerID, Valid: true},
		DnsAccountID:  pgUUID(req.DNSAccountID),
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("create pending certificate: %w", err)
	}
	return created.ID, nil
}

// enqueueIssue создаёт issue-задачу. Активная задача на этот сертификат
// переиспользуется, а не дублируется.
func (r *PGRepository) enqueueIssue(ctx context.Context, q *store.Queries, req CreateRequestedRequest, certificateID uuid.UUID) (uuid.UUID, error) {
	payload, err := json.Marshal(map[string]string{"key_type": req.KeyType})
	if err != nil {
		return uuid.Nil, fmt.Errorf("marshal job payload: %w", err)
	}

	job, err := q.CreateJob(ctx, store.CreateJobParams{
		OrgID:         req.OrgID,
		CertificateID: certificateID,
		Type:          "issue",
		Payload:       payload,
		RunAfter:      timestamptz(time.Now()),
	})
	if err == nil {
		return job.ID, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, fmt.Errorf("create issue job: %w", err)
	}

	active, err := q.GetActiveJobByCertificate(ctx, store.GetActiveJobByCertificateParams{
		CertificateID: certificateID,
		Type:          "issue",
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("get active issue job: %w", err)
	}
	return active.ID, nil
}

// SaveVersion записывает ключ, версию сертификата и аудит в одной транзакции.
func (r *PGRepository) SaveVersion(ctx context.Context, req SaveVersionRequest) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin version transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := store.New(tx)
	certificate, err := q.GetCertificateByID(ctx, req.CertificateID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.NotFound("certificate_not_found", "certificate not found")
		}
		return fmt.Errorf("get certificate: %w", err)
	}

	privateKey, err := q.CreatePrivateKey(ctx, store.CreatePrivateKeyParams{
		Algorithm: req.Algorithm,
		KeyEnc:    req.KeyEnc,
		DekEnc:    req.DEKEnc,
		KekID:     req.KEKID,
	})
	if err != nil {
		return fmt.Errorf("create private key: %w", err)
	}

	if _, err := q.UpdateCertificateIssued(ctx, store.UpdateCertificateIssuedParams{
		ID:                req.CertificateID,
		Sans:              req.Domains,
		PrimaryDomain:     req.PrimaryDomain,
		NotBefore:         timestamptz(req.NotBefore),
		NotAfter:          timestamptz(req.NotAfter),
		Serial:            stringPtr(req.Serial),
		FingerprintSha256: stringPtr(req.Fingerprint),
		KeyAlgorithm:      stringPtr(req.Algorithm),
		NextRenewalAt:     timestamptz(req.NextRenewalAt),
	}); err != nil {
		return fmt.Errorf("update certificate: %w", err)
	}
	if _, err := tx.Exec(ctx,
		`UPDATE certificates SET revoked_at = NULL, revoke_reason = NULL WHERE id = $1`,
		req.CertificateID); err != nil {
		return fmt.Errorf("clear certificate revocation: %w", err)
	}

	if err := q.ClearCurrentCertificateVersions(ctx, req.CertificateID); err != nil {
		return fmt.Errorf("clear current certificate versions: %w", err)
	}
	if _, err := q.CreateCertificateVersion(ctx, store.CreateCertificateVersionParams{
		CertificateID: req.CertificateID,
		CertPem:       req.CertPEM,
		ChainPem:      stringPtr(req.ChainPEM),
		KeyID:         privateKey.ID,
		OrderUrl:      stringPtr(req.OrderURL),
	}); err != nil {
		return fmt.Errorf("create certificate version: %w", err)
	}

	if err := q.CreateAuditEvent(ctx, store.CreateAuditEventParams{
		OrgID:        pgtype.UUID{Bytes: certificate.OrgID, Valid: true},
		ActorType:    actorType(req.ActorType),
		ActorID:      actorID(req.ActorID),
		Action:       versionAction(req.Action),
		ResourceType: "certificate",
		ResourceID:   stringPtr(req.CertificateID.String()),
		Details:      versionDetails(req.CertificateID, req),
	}); err != nil {
		return fmt.Errorf("create audit event: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit version transaction: %w", err)
	}
	return nil
}

// GetCertificateByID возвращает сертификат без ограничения организацией —
// используется воркером, у которого есть только id из задачи.
func (r *PGRepository) GetCertificateByID(ctx context.Context, certificateID uuid.UUID) (store.Certificate, error) {
	certificate, err := r.queries.GetCertificateByID(ctx, certificateID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Certificate{}, domain.NotFound("certificate_not_found", "certificate not found")
		}
		return store.Certificate{}, fmt.Errorf("get certificate: %w", err)
	}
	return certificate, nil
}

// GetCertificate возвращает сертификат в границах организации.
func (r *PGRepository) GetCertificate(ctx context.Context, orgID, certificateID uuid.UUID) (store.Certificate, error) {
	certificate, err := r.queries.GetCertificateByIDForOrg(ctx, store.GetCertificateByIDForOrgParams{
		ID:    certificateID,
		OrgID: orgID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Certificate{}, domain.NotFound("certificate_not_found", "certificate not found")
		}
		return store.Certificate{}, fmt.Errorf("get certificate: %w", err)
	}
	return certificate, nil
}

// GetIssuerByID возвращает issuer по идентификатору.
func (r *PGRepository) GetIssuerByID(ctx context.Context, issuerID uuid.UUID) (store.Issuer, error) {
	issuer, err := r.queries.GetIssuerByID(ctx, issuerID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.Issuer{}, domain.NotFound("issuer_not_found", "issuer not found")
		}
		return store.Issuer{}, fmt.Errorf("get issuer: %w", err)
	}
	return issuer, nil
}

// ListCertificates возвращает страницу сертификатов организации.
func (r *PGRepository) ListCertificates(ctx context.Context, query ListQuery) ([]store.Certificate, error) {
	params := store.ListCertificatesParams{
		OrgID:    query.OrgID,
		Status:   optionalString(query.Status),
		Source:   optionalString(query.Source),
		Domain:   optionalString(query.Domain),
		RowLimit: query.Limit,
	}
	if query.TeamID != nil {
		params.TeamID = pgtype.UUID{Bytes: *query.TeamID, Valid: true}
	}
	if query.CursorCreatedAt != nil && query.CursorID != nil {
		params.CursorCreatedAt = timestamptz(*query.CursorCreatedAt)
		params.CursorID = pgtype.UUID{Bytes: *query.CursorID, Valid: true}
	}

	records, err := r.queries.ListCertificates(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	return records, nil
}

// CreateRenewJob ставит задачу продления. Активная задача на сертификат даёт
// issue_in_progress.
func (r *PGRepository) CreateRenewJob(ctx context.Context, req CreateRenewJobRequest) (uuid.UUID, error) {
	payload, err := json.Marshal(map[string]any{
		"key_type": req.KeyType,
		"manual":   req.Manual,
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("marshal job payload: %w", err)
	}

	job, err := r.queries.CreateJob(ctx, store.CreateJobParams{
		OrgID:         req.OrgID,
		CertificateID: req.CertificateID,
		Type:          "renew",
		Payload:       payload,
		RunAfter:      timestamptz(req.RunAfter),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, domain.Conflict("issue_in_progress",
				"a renewal for this certificate is already in progress")
		}
		return uuid.Nil, fmt.Errorf("create renew job: %w", err)
	}
	if req.MarkRenewing {
		if _, err := r.pool.Exec(ctx,
			`UPDATE certificates SET status = 'renewing' WHERE id = $1 AND status IN ('active', 'expiring')`,
			req.CertificateID); err != nil {
			return uuid.Nil, fmt.Errorf("mark certificate renewing: %w", err)
		}
	}
	return job.ID, nil
}

// GetJob возвращает задачу в границах организации.
func (r *PGRepository) GetJob(ctx context.Context, orgID, jobID uuid.UUID) (store.CertificateJob, error) {
	job, err := r.queries.GetJobByIDForOrg(ctx, store.GetJobByIDForOrgParams{ID: jobID, OrgID: orgID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.CertificateJob{}, domain.NotFound("job_not_found", "job not found")
		}
		return store.CertificateJob{}, fmt.Errorf("get job: %w", err)
	}
	return job, nil
}

// GetDownload возвращает текущую версию и зашифрованный ключ сертификата.
func (r *PGRepository) GetDownload(ctx context.Context, orgID, certificateID uuid.UUID) (DownloadRecord, error) {
	certificate, err := r.GetCertificate(ctx, orgID, certificateID)
	if err != nil {
		return DownloadRecord{}, err
	}

	version, err := r.queries.GetCurrentCertificateVersion(ctx, certificateID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DownloadRecord{}, domain.NotFound("certificate_not_found", "certificate has no issued version")
		}
		return DownloadRecord{}, fmt.Errorf("get current certificate version: %w", err)
	}

	privateKey, err := r.queries.GetPrivateKeyByID(ctx, version.KeyID)
	if err != nil {
		return DownloadRecord{}, fmt.Errorf("get private key: %w", err)
	}

	return DownloadRecord{Certificate: certificate, Version: version, PrivateKey: privateKey}, nil
}

// requestedDetails сериализует детали события certificate.requested.
func requestedDetails(req CreateRequestedRequest, certificateID, jobID uuid.UUID) string {
	details := map[string]any{
		"certificate_id": certificateID.String(),
		"job_id":         jobID.String(),
		"domains":        req.Domains,
		"issuer_id":      req.IssuerID.String(),
		"key_algorithm":  req.KeyType,
	}
	if req.DNSAccountID != nil {
		details["dns_account_id"] = req.DNSAccountID.String()
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

// versionAction выбирает действие аудита; по умолчанию — выпуск.
func versionAction(action string) string {
	switch action {
	case actionRenewed:
		return actionRenewed
	case actionReissued:
		return actionReissued
	default:
		return actionIssued
	}
}

// optionalString возвращает nil для пустой строки.
func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

// pgUUID конвертирует необязательный UUID в pgtype.UUID.
func pgUUID(id *uuid.UUID) pgtype.UUID {
	if id == nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: *id, Valid: true}
}
