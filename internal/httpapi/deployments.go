package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/deploy"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// DeploymentService — операции раздачи, необходимые HTTP-слою.
type DeploymentService interface {
	Create(ctx context.Context, req deploy.CreateRequest) (deploy.Deployment, error)
	List(ctx context.Context, orgID uuid.UUID, certificateID *uuid.UUID) ([]deploy.Deployment, error)
	Get(ctx context.Context, orgID, id uuid.UUID) (deploy.Deployment, error)
	Delete(ctx context.Context, orgID, id uuid.UUID) error
	Bundle(ctx context.Context, req deploy.BundleRequest) (deploy.AgentBundle, error)
	Report(ctx context.Context, req deploy.ReportRequest) (store.DeploymentRun, error)
	Run(ctx context.Context, req deploy.RunRequest) (deploy.RunResult, error)
	Update(ctx context.Context, req deploy.UpdateRequest) (deploy.Deployment, error)
}

// deploymentRequest — тело POST /deployments. Secret — write-only: он
// шифруется и никогда не возвращается в ответах.
type deploymentRequest struct {
	CertificateID uuid.UUID       `json:"certificate_id"`
	Name          string          `json:"name"`
	Format        string          `json:"format"`
	TargetType    string          `json:"target_type"`
	Config        json.RawMessage `json:"config"`
	Secret        json.RawMessage `json:"secret"`
	AutoDeploy    bool            `json:"auto_deploy"`
}

// bundleRequest — необязательное тело POST /deployments/{id}/bundle.
type bundleRequest struct {
	Format   string `json:"format"`
	Password string `json:"password"`
}

// deploymentUpdateRequest — тело PUT /deployments/{id}. Не переданные поля не
// меняются; пустой secret сохраняет текущий секрет цели.
type deploymentUpdateRequest struct {
	Name       *string         `json:"name"`
	Format     *string         `json:"format"`
	TargetType *string         `json:"target_type"`
	Config     json.RawMessage `json:"config"`
	Secret     json.RawMessage `json:"secret"`
	AutoDeploy *bool           `json:"auto_deploy"`
	Enabled    *bool           `json:"enabled"`
}

// deploymentReportRequest — тело POST /deployments/{id}/report.
type deploymentReportRequest struct {
	Status      string `json:"status"`
	Fingerprint string `json:"fingerprint"`
	Message     string `json:"message"`
}

// deploymentResponse — представление deployment в API. Секретные поля
// (secret_enc, dek_enc, kek_id) сюда не попадают никогда.
type deploymentResponse struct {
	ID                uuid.UUID               `json:"id"`
	OrgID             uuid.UUID               `json:"org_id"`
	CertificateID     uuid.UUID               `json:"certificate_id"`
	CertificateDomain string                  `json:"certificate_domain,omitempty"`
	Name              string                  `json:"name"`
	TargetType        string                  `json:"target_type"`
	Format            string                  `json:"format"`
	Config            json.RawMessage         `json:"config,omitempty"`
	AutoDeploy        bool                    `json:"auto_deploy"`
	Enabled           bool                    `json:"enabled"`
	LastRunAt         *time.Time              `json:"last_run_at,omitempty"`
	LastStatus        *string                 `json:"last_status,omitempty"`
	LastError         *string                 `json:"last_error,omitempty"`
	Runs              []deploymentRunResponse `json:"runs,omitempty"`
}

// deploymentRunJobResponse — поставленная задача deploy.
type deploymentRunJobResponse struct {
	JobID   uuid.UUID `json:"job_id"`
	Status  string    `json:"status"`
	Created bool      `json:"created"`
}

// deploymentRunResponse — представление запуска.
type deploymentRunResponse struct {
	ID          uuid.UUID `json:"id"`
	Status      string    `json:"status"`
	Fingerprint string    `json:"fingerprint"`
	Message     string    `json:"message"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
}

// deploymentListResponse — список deployment'ов.
type deploymentListResponse struct {
	Items []deploymentResponse `json:"items"`
}

// createDeployment создаёт pull-deployment для сертификата организации.
func (h *apiHandlers) createDeployment(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	var req deploymentRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	if req.CertificateID == uuid.Nil {
		WriteError(w, r, domain.Validation(domain.FieldError{
			Field: "certificate_id", Message: "certificate_id is required",
		}))
		return
	}
	item, err := h.deployments.Create(r.Context(), deploy.CreateRequest{
		OrgID:         principal.OrgID,
		CertificateID: req.CertificateID,
		Name:          req.Name,
		Format:        req.Format,
		TargetType:    req.TargetType,
		Config:        req.Config,
		Secret:        req.Secret,
		AutoDeploy:    req.AutoDeploy,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	h.record(r, principal.OrgID, "deployment.created", "deployment", item.ID.String(), map[string]any{
		"certificate_id": item.CertificateID.String(),
		"target_type":    item.TargetType,
		"auto_deploy":    item.AutoDeploy,
		"format":         item.Format,
	})
	writeJSON(w, r, http.StatusCreated, deploymentToResponse(item))
}

// updateDeployment изменяет deployment: не переданные поля не меняются, пустой
// secret сохраняет текущий секрет цели.
func (h *apiHandlers) updateDeployment(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := deploymentIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	item, err := h.deployments.Get(r.Context(), principal.OrgID, id)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	actor, _ := rbacPrincipalFromRequest(r)
	if err := requireTeamAccess(actor, principal.OrgID, item.TeamID, rbac.PermDeployRun); err != nil {
		WriteError(w, r, err)
		return
	}

	var req deploymentUpdateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}

	updated, err := h.deployments.Update(r.Context(), deploy.UpdateRequest{
		OrgID:        principal.OrgID,
		DeploymentID: id,
		Name:         req.Name,
		Format:       req.Format,
		TargetType:   req.TargetType,
		Config:       req.Config,
		Secret:       req.Secret,
		AutoDeploy:   req.AutoDeploy,
		Enabled:      req.Enabled,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	h.record(r, principal.OrgID, "deployment.updated", "deployment", id.String(), map[string]any{
		"certificate_id": updated.CertificateID.String(),
		"target_type":    updated.TargetType,
		"auto_deploy":    updated.AutoDeploy,
	})
	writeJSON(w, r, http.StatusOK, deploymentToResponse(updated))
}

// runDeployment ставит deploy-задачу для push-deployment'а. Проверка deploy.run
// и команды сертификата выполняется до постановки задачи.
func (h *apiHandlers) runDeployment(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := deploymentIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	item, err := h.deployments.Get(r.Context(), principal.OrgID, id)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	actor, _ := rbacPrincipalFromRequest(r)
	if err := requireTeamAccess(actor, principal.OrgID, item.TeamID, rbac.PermDeployRun); err != nil {
		WriteError(w, r, err)
		return
	}

	result, err := h.deployments.Run(r.Context(), deploy.RunRequest{
		OrgID:        principal.OrgID,
		DeploymentID: id,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	h.record(r, principal.OrgID, "deployment.run", "deployment", id.String(), map[string]any{
		"certificate_id": item.CertificateID.String(),
		"target_type":    item.TargetType,
		"manual":         true,
		"created":        result.Created,
	})

	status := "queued"
	if !result.Created {
		status = "already_queued"
	}
	writeJSON(w, r, http.StatusAccepted, deploymentRunJobResponse{
		JobID:   result.JobID,
		Status:  status,
		Created: result.Created,
	})
}

// listDeployments возвращает deployment'ы организации.
func (h *apiHandlers) listDeployments(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	var certificateID *uuid.UUID
	if raw := strings.TrimSpace(r.URL.Query().Get("certificate_id")); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			WriteError(w, r, domain.Validation(domain.FieldError{
				Field: "certificate_id", Message: "certificate_id must be a valid UUID",
			}))
			return
		}
		certificateID = &parsed
	}

	items, err := h.deployments.List(r.Context(), principal.OrgID, certificateID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	actor, _ := rbacPrincipalFromRequest(r)
	items = h.filterDeployments(actor, principal.OrgID, items)
	response := deploymentListResponse{Items: make([]deploymentResponse, 0, len(items))}
	for _, item := range items {
		response.Items = append(response.Items, deploymentToResponse(item))
	}
	writeJSON(w, r, http.StatusOK, response)
}

// getDeployment возвращает карточку deployment с историей запусков.
func (h *apiHandlers) getDeployment(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := deploymentIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	item, err := h.deployments.Get(r.Context(), principal.OrgID, id)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	actor, _ := rbacPrincipalFromRequest(r)
	if err := requireTeamAccess(actor, principal.OrgID, item.TeamID, rbac.PermDeployRead, rbac.PermCertRead); err != nil {
		WriteError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, deploymentToResponse(item))
}

// deleteDeployment удаляет deployment организации.
func (h *apiHandlers) deleteDeployment(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := deploymentIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	item, err := h.deployments.Get(r.Context(), principal.OrgID, id)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	actor, _ := rbacPrincipalFromRequest(r)
	if err := requireTeamAccess(actor, principal.OrgID, item.TeamID, rbac.PermDeployRun); err != nil {
		WriteError(w, r, err)
		return
	}
	if err := h.deployments.Delete(r.Context(), principal.OrgID, id); err != nil {
		WriteError(w, r, err)
		return
	}
	h.record(r, principal.OrgID, "deployment.deleted", "deployment", id.String(), nil)
	w.WriteHeader(http.StatusNoContent)
}

// deploymentBundle отдаёт бандл агенту. ETag — отпечаток текущей версии;
// совпадение If-None-Match даёт 304 без тела и без расшифровки ключа.
func (h *apiHandlers) deploymentBundle(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := deploymentIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	var req bundleRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}

	item, err := h.deployments.Get(r.Context(), principal.OrgID, id)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	actor, _ := rbacPrincipalFromRequest(r)
	if err := requireTeamAccess(actor, principal.OrgID, item.TeamID, rbac.PermDeployRun); err != nil {
		WriteError(w, r, err)
		return
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = item.Format
	}

	etag := item.CertificateFingerprint
	if etag != "" {
		w.Header().Set("ETag", quoteETag(etag))
		w.Header().Set("Cache-Control", "no-store")
		if etagMatches(r.Header.Get("If-None-Match"), etag) {
			h.record(r, principal.OrgID, "deployment.bundle", "deployment", id.String(), map[string]any{
				"format":       format,
				"certificate":  item.CertificateID.String(),
				"not_modified": true,
			})
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	bundle, err := h.deployments.Bundle(r.Context(), deploy.BundleRequest{
		OrgID:        principal.OrgID,
		DeploymentID: id,
		Format:       format,
		Password:     req.Password,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	h.record(r, principal.OrgID, "deployment.bundle", "deployment", id.String(), map[string]any{
		"format":      bundle.Format,
		"certificate": item.CertificateID.String(),
	})

	w.Header().Set("Content-Type", bundle.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", bundle.Filename))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if bundle.ETag != "" {
		w.Header().Set("ETag", quoteETag(bundle.ETag))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bundle.Data)
}

// reportDeployment принимает отчёт агента и обновляет last_*.
func (h *apiHandlers) reportDeployment(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	id, err := deploymentIDFromPath(r)
	if err != nil {
		WriteError(w, r, err)
		return
	}

	var req deploymentReportRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	item, err := h.deployments.Get(r.Context(), principal.OrgID, id)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	actor, _ := rbacPrincipalFromRequest(r)
	if err := requireTeamAccess(actor, principal.OrgID, item.TeamID, rbac.PermDeployRun); err != nil {
		WriteError(w, r, err)
		return
	}

	run, err := h.deployments.Report(r.Context(), deploy.ReportRequest{
		OrgID:        principal.OrgID,
		DeploymentID: id,
		Status:       req.Status,
		Fingerprint:  req.Fingerprint,
		Message:      req.Message,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	h.record(r, principal.OrgID, "deployment.reported", "deployment", id.String(), map[string]any{
		"status":      run.Status,
		"fingerprint": run.Fingerprint,
	})
	writeJSON(w, r, http.StatusOK, deploymentRunToResponse(run))
}

// deploymentToResponse конвертирует deployment в ответ API.
func deploymentToResponse(item deploy.Deployment) deploymentResponse {
	response := deploymentResponse{
		ID:                item.ID,
		OrgID:             item.OrgID,
		CertificateID:     item.CertificateID,
		CertificateDomain: item.CertificateDomain,
		Name:              item.Name,
		TargetType:        item.TargetType,
		Format:            item.Format,
		Config:            json.RawMessage(item.Config),
		AutoDeploy:        item.AutoDeploy,
		Enabled:           item.Enabled,
		LastStatus:        item.LastStatus,
		LastError:         item.LastError,
	}
	if item.LastRunAt.Valid {
		lastRun := item.LastRunAt.Time.UTC()
		response.LastRunAt = &lastRun
	}
	for _, run := range item.Runs {
		response.Runs = append(response.Runs, deploymentRunToResponse(run))
	}
	return response
}

// deploymentRunToResponse конвертирует запуск в ответ API.
func deploymentRunToResponse(run store.DeploymentRun) deploymentRunResponse {
	return deploymentRunResponse{
		ID:          run.ID,
		Status:      run.Status,
		Fingerprint: run.Fingerprint,
		Message:     run.Message,
		StartedAt:   run.StartedAt.Time.UTC(),
		FinishedAt:  run.FinishedAt.Time.UTC(),
	}
}

// filterDeployments оставляет только deployment'ы, доступные principal по
// команде сертификата.
func (h *apiHandlers) filterDeployments(p rbac.Principal, orgID uuid.UUID, items []deploy.Deployment) []deploy.Deployment {
	out := make([]deploy.Deployment, 0, len(items))
	for _, item := range items {
		if requireTeamAccess(p, orgID, item.TeamID, rbac.PermDeployRead, rbac.PermCertRead) == nil {
			out = append(out, item)
		}
	}
	return out
}

// requireTeamAccess проверяет право над командой ресурса. Нулевой team_id
// означает, что команда неизвестна (unit-тесты и старые данные), и проверка
// выполняется на уровне организации.
func requireTeamAccess(p rbac.Principal, orgID, teamID uuid.UUID, perms ...rbac.Permission) error {
	for _, perm := range perms {
		var allowed bool
		if teamID == uuid.Nil {
			allowed = rbac.AllowedOrg(p, perm, orgID)
		} else {
			allowed = rbac.Allowed(p, perm, rbac.Resource{OrgID: orgID, TeamID: &teamID})
		}
		if allowed {
			return nil
		}
	}
	return domain.Forbidden("forbidden", "forbidden")
}

// deploymentIDFromPath разбирает id deployment из пути.
func deploymentIDFromPath(r *http.Request) (uuid.UUID, error) {
	return uuidFromParam(r, "id", "id")
}

// quoteETag оборачивает отпечаток в сильный ETag.
func quoteETag(fingerprint string) string {
	return `"` + fingerprint + `"`
}

// etagMatches проверяет If-None-Match: поддерживает список, weak-теги и *.
func etagMatches(header, fingerprint string) bool {
	if header == "" || fingerprint == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		tag := strings.TrimSpace(part)
		tag = strings.TrimPrefix(tag, "W/")
		tag = strings.Trim(tag, `"`)
		if tag == "*" || tag == fingerprint {
			return true
		}
	}
	return false
}
