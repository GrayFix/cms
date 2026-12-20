package web

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/certificates"
	"cms/internal/deploy"
	"cms/internal/domain"
	"cms/internal/i18n"
	"cms/internal/sshconfig"
)

// deploymentRowView — строка списка раздачи.
type deploymentRowView struct {
	ID                uuid.UUID
	CertificateID     uuid.UUID
	Name              string
	CertificateDomain string
	OrgName           string
	TeamName          string
	TargetType        string
	Format            string
	AutoDeploy        bool
	Enabled           bool
	LastStatus        string
	LastRunAt         *time.Time
	LastError         string
	Runs              []deploymentRunView
}

// deploymentRunView — запись истории запусков deployment'а.
type deploymentRunView struct {
	Status     string
	Message    string
	FinishedAt *time.Time
}

// deploymentConfigView — несекретные поля конфигурации для формы.
type deploymentConfigView struct {
	Host               string
	Port               string
	User               string
	SSHKeyID           string
	SSHLocationID      string
	RemoteCert         string
	RemoteKey          string
	RemoteChain        string
	HostKeyFingerprint string
	HostKeyIgnore      bool
	PreCommands        string
	PostCommands       string
	Endpoint           string
	Region             string
	Bucket             string
	Prefix             string
	PathStyle          bool
	SSE                bool
	URL                string
	WebhookFormat      string
}

// deploymentFormView — состояние формы создания или изменения deployment'а.
type deploymentFormView struct {
	Editing          bool
	ID               uuid.UUID
	Action           string
	CertificateID    string
	CertificateLabel string
	Name             string
	TargetType       string
	Format           string
	AutoDeploy       bool
	Enabled          bool
	Config           deploymentConfigView
}

// deploymentCertificateOption — сертификат в форме создания.
type deploymentCertificateOption struct {
	ID    uuid.UUID
	Label string
}

// deploymentsData — данные страницы раздачи.
type deploymentsData struct {
	Deployments   []deploymentRowView
	Certificates  []deploymentCertificateOption
	Form          deploymentFormView
	SSHKeys       []sshconfig.Key
	SSHLocations  []sshconfig.Location
	Count         int
	FormOnly      bool
	SearchFilter  string
	TypeFilter    string
	FormatFilter  string
	TypeOptions   []string
	FormatOptions []string
}

// listDeployments показывает deployment'ы всех организаций.
func (h *Handler) listDeployments(w http.ResponseWriter, r *http.Request) {
	data, err := h.deploymentPageData(r, nil, false)
	if err != nil {
		h.logError(r, "list deployments", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	h.render(w, r, http.StatusOK, "deployments", data, "")
}

// newDeploymentPage показывает отдельную форму создания раздачи.
func (h *Handler) newDeploymentPage(w http.ResponseWriter, r *http.Request) {
	data, err := h.deploymentPageData(r, nil, true)
	if err != nil {
		h.logError(r, "load deployment form", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	h.render(w, r, http.StatusOK, "deployments", data, "")
}

// editDeployment открывает форму изменения deployment'а.
func (h *Handler) editDeployment(w http.ResponseWriter, r *http.Request) {
	item, err := h.deploymentFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	form := deploymentFormFromItem(item)
	data, err := h.deploymentPageData(r, &form, true)
	if err != nil {
		h.logError(r, "list deployments", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	h.render(w, r, http.StatusOK, "deployments", data, "")
}

// deploymentDetailData — данные страницы просмотра раздачи.
type deploymentDetailData struct {
	Deployment deploy.Deployment
	Config     map[string]string
	Scope      string
	LastStatus string
	LastError  string
	LastRunAt  *time.Time
	Runs       []deploymentRunView
	RunsFrom   string
	RunsTo     string
	Audit      []certificateAuditView
	AuditFrom  string
	AuditTo    string
	AuditZone  string
}

// deploymentPage показывает свойства раздачи и её аудит.
func (h *Handler) deploymentPage(w http.ResponseWriter, r *http.Request) {
	item, err := h.deploymentFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	config, _ := deploy.Config(item.Config)
	teamName := ""
	if h.teams != nil && item.TeamID != uuid.Nil {
		if team, err := h.teams.GetByID(r.Context(), item.TeamID); err == nil {
			teamName = team.Name
		}
	}
	data := deploymentDetailData{Deployment: item, Config: config}
	orgName := item.OrganizationName
	if orgName == "" && h.orgs != nil {
		if org, err := h.orgs.Get(r.Context(), item.OrgID); err == nil {
			orgName = org.Name
		}
	}
	scope := orgName
	if teamName != "" {
		scope += " / " + teamName
	} else {
		scope += " / —"
	}
	data.Scope = scope
	if item.LastStatus != nil {
		data.LastStatus = *item.LastStatus
	}
	if item.LastError != nil {
		data.LastError = *item.LastError
	}
	if item.LastRunAt.Valid {
		lastRun := item.LastRunAt.Time.UTC()
		data.LastRunAt = &lastRun
	}
	runsFrom, runsTo, runsFromStr, runsToStr := dateRange(r, "runs_from", "runs_to")
	data.RunsFrom, data.RunsTo = runsFromStr, runsToStr
	for _, run := range item.Runs {
		if run.FinishedAt.Valid {
			finished := run.FinishedAt.Time
			if finished.Before(runsFrom) || !finished.Before(runsTo) {
				continue
			}
		}
		view := deploymentRunView{Status: run.Status, Message: run.Message}
		if run.FinishedAt.Valid {
			finished := run.FinishedAt.Time.UTC()
			view.FinishedAt = &finished
		}
		data.Runs = append(data.Runs, view)
	}
	if h.auditReader != nil {
		from, to, fromStr, toStr := certificateAuditRange(r)
		data.AuditFrom, data.AuditTo = fromStr, toStr
		data.AuditZone = auditZoneLabel(time.Now())
		events, auditErr := h.auditReader.ListByResource(r.Context(), item.OrgID,
			"deployment", item.ID.String(), from, to, 1000)
		if auditErr != nil {
			h.logError(r, "list deployment audit", auditErr)
		} else {
			lang := i18n.FromRequest(r)
			names := make(map[uuid.UUID]string)
			for _, event := range events {
				created := event.CreatedAt.Time.In(time.Local)
				ip := "—"
				if event.Ip != nil {
					ip = event.Ip.Unmap().String()
				}
				data.Audit = append(data.Audit, certificateAuditView{
					CreatedAt:   created,
					CreatedDate: created.Format("2006-01-02"),
					CreatedTime: created.Format("15:04"),
					ActionLabel: auditActionLabel(lang, event.Action),
					ActorLabel:  h.auditActorLabel(r, lang, event.ActorType, event.ActorID, names),
					IP:          ip,
					Details:     string(event.Details),
				})
			}
		}
	}
	h.render(w, r, http.StatusOK, "deployment_detail", data, "")
}

// exportDeploymentRunsCSV выгружает историю запусков раздачи в CSV.
func (h *Handler) exportDeploymentRunsCSV(w http.ResponseWriter, r *http.Request) {
	item, err := h.deploymentFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	from, to, _, _ := dateRange(r, "runs_from", "runs_to")
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	writer := csv.NewWriter(&buf)
	_ = writer.Write([]string{"time", "status", "message"})
	for _, run := range item.Runs {
		if run.FinishedAt.Valid {
			finished := run.FinishedAt.Time
			if finished.Before(from) || !finished.Before(to) {
				continue
			}
		}
		finished := ""
		if run.FinishedAt.Valid {
			finished = run.FinishedAt.Time.In(time.Local).Format("2006-01-02 15:04:05")
		}
		_ = writer.Write([]string{finished, run.Status, run.Message})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		h.logError(r, "write deployment runs csv", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "deployment-runs-"+item.ID.String()+".csv"))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// exportDeploymentAuditCSV выгружает аудит раздачи в CSV.
func (h *Handler) exportDeploymentAuditCSV(w http.ResponseWriter, r *http.Request) {
	item, err := h.deploymentFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if h.auditReader == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	from, to, _, _ := certificateAuditRange(r)
	events, err := h.auditReader.ListByResource(r.Context(), item.OrgID,
		"deployment", item.ID.String(), from, to, 1000)
	if err != nil {
		h.logError(r, "export deployment audit", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	writer := csv.NewWriter(&buf)
	_ = writer.Write([]string{"time", "action", "actor_type", "actor_id", "ip", "details"})
	lang := i18n.FromRequest(r)
	for _, event := range events {
		ip := ""
		if event.Ip != nil {
			ip = event.Ip.Unmap().String()
		}
		_ = writer.Write([]string{
			event.CreatedAt.Time.In(time.Local).Format("2006-01-02 15:04:05"),
			auditActionLabel(lang, event.Action),
			event.ActorType,
			event.ActorID,
			ip,
			string(event.Details),
		})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		h.logError(r, "write deployment audit csv", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "deployment-audit-"+item.ID.String()+".csv"))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// createDeployment создаёт deployment по форме: pull или push-цель.
func (h *Handler) createDeployment(w http.ResponseWriter, r *http.Request) {
	if h.certs == nil {
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	certificateID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("certificate_id")))
	if err != nil {
		h.renderDeploymentsError(w, r, http.StatusBadRequest, i18n.FromRequest(r), "error.certificate_not_found")
		return
	}

	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			h.renderDeploymentsError(w, r, http.StatusNotFound, i18n.FromRequest(r), "error.certificate_not_found")
			return
		}
		h.logError(r, "get certificate", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	form := deploymentFormFromRequest(r)
	config, err := deploymentConfigFromForm(r, form.TargetType)
	if err != nil {
		h.renderDeploymentsFormError(w, r, form, err)
		return
	}
	secret := deploymentSecretFromForm(r, form.TargetType)
	config, secret, err = h.resolveSSHReferences(r, form, config, secret)
	if err != nil {
		h.renderDeploymentsFormError(w, r, form, err)
		return
	}

	item, err := h.deployments.Create(r.Context(), deploy.CreateRequest{
		OrgID:         card.Certificate.OrgID,
		CertificateID: certificateID,
		Name:          form.Name,
		Format:        form.Format,
		TargetType:    form.TargetType,
		Config:        config,
		Secret:        secret,
		AutoDeploy:    form.AutoDeploy,
	})
	if err != nil {
		h.logError(r, "create deployment", err)
		h.renderDeploymentsFormError(w, r, form, err)
		return
	}

	h.writeDeploymentAudit(r, item.OrgID, "deployment.created", item.ID.String(), map[string]any{
		"certificate_id": item.CertificateID.String(),
		"target_type":    item.TargetType,
		"auto_deploy":    item.AutoDeploy,
		"format":         item.Format,
		"actor_ui":       "web",
	})
	http.Redirect(w, r, "/deployments", http.StatusSeeOther)
}

// updateDeployment изменяет deployment. Пустые секретные поля сохраняют
// текущий секрет цели.
func (h *Handler) updateDeployment(w http.ResponseWriter, r *http.Request) {
	item, err := h.deploymentFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}

	form := deploymentFormFromRequest(r)
	form.Editing = true
	form.ID = item.ID
	form.Action = "/deployments/" + item.ID.String() + "/update"
	form.CertificateID = item.CertificateID.String()
	form.CertificateLabel = item.CertificateDomain

	config, err := deploymentConfigFromForm(r, form.TargetType)
	if err != nil {
		h.renderDeploymentsFormError(w, r, form, err)
		return
	}
	secret := deploymentSecretFromForm(r, form.TargetType)
	config, secret, err = h.resolveSSHReferences(r, form, config, secret)
	if err != nil {
		h.renderDeploymentsFormError(w, r, form, err)
		return
	}

	updated, err := h.deployments.Update(r.Context(), deploy.UpdateRequest{
		OrgID:        item.OrgID,
		DeploymentID: item.ID,
		Name:         &form.Name,
		Format:       &form.Format,
		TargetType:   &form.TargetType,
		Config:       config,
		Secret:       secret,
		AutoDeploy:   &form.AutoDeploy,
		Enabled:      &form.Enabled,
	})
	if err != nil {
		h.logError(r, "update deployment", err)
		h.renderDeploymentsFormError(w, r, form, err)
		return
	}

	h.writeDeploymentAudit(r, updated.OrgID, "deployment.updated", updated.ID.String(), map[string]any{
		"certificate_id": updated.CertificateID.String(),
		"target_type":    updated.TargetType,
		"auto_deploy":    updated.AutoDeploy,
		"enabled":        updated.Enabled,
		"secret_changed": len(secret) > 0,
		"actor_ui":       "web",
	})
	http.Redirect(w, r, "/deployments", http.StatusSeeOther)
}

// runDeployment ставит задачу push-доставки вручную.
func (h *Handler) runDeployment(w http.ResponseWriter, r *http.Request) {
	item, err := h.deploymentFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}

	result, err := h.deployments.Run(r.Context(), deploy.RunRequest{
		OrgID:        item.OrgID,
		DeploymentID: item.ID,
	})
	if err != nil {
		h.logError(r, "run deployment", err)
		h.renderError(w, r, http.StatusBadRequest, formErrorKey(err))
		return
	}

	h.writeDeploymentAudit(r, item.OrgID, "deployment.run", item.ID.String(), map[string]any{
		"certificate_id": item.CertificateID.String(),
		"target_type":    item.TargetType,
		"manual":         true,
		"created":        result.Created,
		"actor_ui":       "web",
	})

	next := localPath(r.PostFormValue("next"))
	if next == "/" {
		next = "/deployments"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// deleteDeployment удаляет deployment.
func (h *Handler) deleteDeployment(w http.ResponseWriter, r *http.Request) {
	item, err := h.deploymentFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if err := h.deployments.Delete(r.Context(), item.OrgID, item.ID); err != nil {
		h.logError(r, "delete deployment", err)
		h.renderError(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	h.writeDeploymentAudit(r, item.OrgID, "deployment.deleted", item.ID.String(), map[string]any{
		"actor_ui": "web",
	})
	http.Redirect(w, r, "/deployments", http.StatusSeeOther)
}

// bundleDeployment выдаёт бандл вручную из UI.
func (h *Handler) bundleDeployment(w http.ResponseWriter, r *http.Request) {
	item, err := h.deploymentFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}

	bundle, err := h.deployments.Bundle(r.Context(), deploy.BundleRequest{
		OrgID:        item.OrgID,
		DeploymentID: item.ID,
		Format:       item.Format,
		Password:     r.PostFormValue("password"),
	})
	if err != nil {
		h.logError(r, "build deployment bundle", err)
		h.renderError(w, r, http.StatusBadRequest, formErrorKey(err))
		return
	}

	h.writeDeploymentAudit(r, item.OrgID, "deployment.bundle", item.ID.String(), map[string]any{
		"format":   bundle.Format,
		"actor_ui": "web",
	})

	w.Header().Set("Content-Type", bundle.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", bundle.Filename))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if bundle.ETag != "" {
		w.Header().Set("ETag", `"`+bundle.ETag+`"`)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bundle.Data)
}

// createSSHKey добавляет SSH-ключ в справочник.
func (h *Handler) createSSHKey(w http.ResponseWriter, r *http.Request) {
	if h.sshConfig == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	_, err := h.sshConfig.CreateKey(r.Context(),
		r.PostFormValue("name"), r.PostFormValue("private_key"), r.PostFormValue("password"), r.PostFormValue("public_key"))
	if err != nil {
		h.renderSettingsSSHError(w, r, "settings_delivery_ssh_keys", err)
		return
	}
	http.Redirect(w, r, "/settings/delivery/ssh-keys?saved=1", http.StatusSeeOther)
}

// deleteSSHKey удаляет SSH-ключ из справочника.
func (h *Handler) deleteSSHKey(w http.ResponseWriter, r *http.Request) {
	if h.sshConfig == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderDeploymentsError(w, r, http.StatusBadRequest, i18n.FromRequest(r), "error.not_found")
		return
	}
	if err := h.sshConfig.DeleteKey(r.Context(), id); err != nil {
		h.renderSettingsSSHError(w, r, "settings_delivery_ssh_keys", err)
		return
	}
	http.Redirect(w, r, "/settings/delivery/ssh-keys?saved=1", http.StatusSeeOther)
}

// createSSHLocation добавляет место хранения в справочник.
func (h *Handler) createSSHLocation(w http.ResponseWriter, r *http.Request) {
	if h.sshConfig == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	location := sshconfig.Location{
		Name:         strings.TrimSpace(r.PostFormValue("name")),
		RemoteCert:   strings.TrimSpace(r.PostFormValue("remote_cert")),
		RemoteKey:    strings.TrimSpace(r.PostFormValue("remote_key")),
		RemoteChain:  strings.TrimSpace(r.PostFormValue("remote_chain")),
		PreCommands:  parseCommandLines(r.PostFormValue("pre_commands")),
		PostCommands: parseCommandLines(r.PostFormValue("post_commands")),
	}
	if _, err := h.sshConfig.CreateLocation(r.Context(), location); err != nil {
		h.renderSettingsSSHError(w, r, "settings_delivery_ssh_locations", err)
		return
	}
	http.Redirect(w, r, "/settings/delivery/ssh-locations?saved=1", http.StatusSeeOther)
}

// updateSSHLocation изменяет место хранения.
func (h *Handler) updateSSHLocation(w http.ResponseWriter, r *http.Request) {
	if h.sshConfig == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderDeploymentsError(w, r, http.StatusBadRequest, i18n.FromRequest(r), "error.not_found")
		return
	}
	location := sshconfig.Location{
		Name:         strings.TrimSpace(r.PostFormValue("name")),
		RemoteCert:   strings.TrimSpace(r.PostFormValue("remote_cert")),
		RemoteKey:    strings.TrimSpace(r.PostFormValue("remote_key")),
		RemoteChain:  strings.TrimSpace(r.PostFormValue("remote_chain")),
		PreCommands:  parseCommandLines(r.PostFormValue("pre_commands")),
		PostCommands: parseCommandLines(r.PostFormValue("post_commands")),
	}
	if _, err := h.sshConfig.UpdateLocation(r.Context(), id, location); err != nil {
		h.renderSettingsSSHError(w, r, "settings_delivery_ssh_locations", err)
		return
	}
	http.Redirect(w, r, "/settings/delivery/ssh-locations?saved=1", http.StatusSeeOther)
}

// deleteSSHLocation удаляет место хранения.
func (h *Handler) deleteSSHLocation(w http.ResponseWriter, r *http.Request) {
	if h.sshConfig == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderDeploymentsError(w, r, http.StatusBadRequest, i18n.FromRequest(r), "error.not_found")
		return
	}
	if err := h.sshConfig.DeleteLocation(r.Context(), id); err != nil {
		h.renderSettingsSSHError(w, r, "settings_delivery_ssh_locations", err)
		return
	}
	http.Redirect(w, r, "/settings/delivery/ssh-locations?saved=1", http.StatusSeeOther)
}

// sshFingerprint получает отпечаток host key для формы раздачи.
func (h *Handler) sshFingerprint(w http.ResponseWriter, r *http.Request) {
	port, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("port")))
	fingerprint, err := deploy.ScanHostKey(r.Context(), r.PostFormValue("host"), port)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"fingerprint": fingerprint})
}

// deploymentPageData загружает список, сертификаты и состояние формы.
func (h *Handler) deploymentPageData(r *http.Request, form *deploymentFormView, formOnly bool) (deploymentsData, error) {
	data := deploymentsData{FormOnly: formOnly}
	if !formOnly {
		items, err := h.deployments.ListAll(r.Context(), pageLimit)
		if err != nil {
			return deploymentsData{}, err
		}
		scope := h.requestScope(r)
		if scope != nil {
			filtered := make([]deploy.Deployment, 0, len(items))
			for _, item := range items {
				if scope.canOrg(item.OrgID) && (scope.canTeamsInOrg(item.OrgID) || scope.canTeam(item.TeamID)) {
					filtered = append(filtered, item)
				}
			}
			items = filtered
		}
		data.Count = len(items)
		data.SearchFilter = strings.TrimSpace(r.URL.Query().Get("q"))
		data.TypeFilter = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
		data.FormatFilter = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		data.TypeOptions = []string{deploy.TargetPull, deploy.TargetSSH, deploy.TargetS3, deploy.TargetWebhook}
		data.FormatOptions = []string{deploy.FormatPEM, deploy.FormatPFX, deploy.FormatJKS}

		teamNames := make(map[uuid.UUID]string)
		data.Deployments = make([]deploymentRowView, 0, len(items))
		for _, item := range items {
			teamName := ""
			if h.teams != nil && item.TeamID != uuid.Nil {
				if cached, ok := teamNames[item.TeamID]; ok {
					teamName = cached
				} else if team, err := h.teams.GetByID(r.Context(), item.TeamID); err == nil {
					teamName = team.Name
					teamNames[item.TeamID] = teamName
				}
			}
			row := deploymentRowWithTeam(item, teamName)
			if !deploymentMatchesFilter(row, data.SearchFilter, data.TypeFilter, data.FormatFilter) {
				continue
			}
			data.Deployments = append(data.Deployments, row)
		}
	}

	if form == nil {
		defaultForm := deploymentFormView{
			Action:     "/deployments",
			TargetType: deploy.TargetPull,
			Format:     deploy.FormatPEM,
			Enabled:    true,
		}
		form = &defaultForm
	}
	data.Form = *form

	if h.sshConfig != nil {
		keys, err := h.sshConfig.ListKeys(r.Context())
		if err != nil {
			return deploymentsData{}, err
		}
		data.SSHKeys = keys
		locations, err := h.sshConfig.ListLocations(r.Context())
		if err != nil {
			return deploymentsData{}, err
		}
		data.SSHLocations = locations
	}

	if h.certs != nil {
		summaries, err := h.certs.ListSummaries(r.Context(), pageLimit)
		if err != nil {
			return deploymentsData{}, err
		}
		if scope := h.requestScope(r); scope != nil {
			filtered := make([]certificates.CertificateSummary, 0, len(summaries))
			for _, summary := range summaries {
				if scope.canCert(summary.OrgID, summary.TeamID) {
					filtered = append(filtered, summary)
				}
			}
			summaries = filtered
		}
		data.Certificates = make([]deploymentCertificateOption, 0, len(summaries))
		for _, summary := range summaries {
			label := summary.PrimaryDomain
			scope := make([]string, 0, 2)
			if summary.OrgName != "" {
				scope = append(scope, summary.OrgName)
			}
			if summary.TeamName != "" {
				scope = append(scope, summary.TeamName)
			}
			if len(scope) > 0 {
				label += " — " + strings.Join(scope, " / ")
			}
			data.Certificates = append(data.Certificates, deploymentCertificateOption{
				ID:    summary.ID,
				Label: label,
			})
		}
	}
	return data, nil
}

// deploymentRow конвертирует deployment в строку списка.
func deploymentRow(item deploy.Deployment) deploymentRowView {
	return deploymentRowWithTeam(item, "")
}

// deploymentRowWithTeam конвертирует deployment в строку с названием команды.
func deploymentRowWithTeam(item deploy.Deployment, teamName string) deploymentRowView {
	row := deploymentRowView{
		ID:                item.ID,
		CertificateID:     item.CertificateID,
		Name:              item.Name,
		CertificateDomain: item.CertificateDomain,
		OrgName:           item.OrganizationName,
		TeamName:          teamName,
		TargetType:        item.TargetType,
		Format:            item.Format,
		AutoDeploy:        item.AutoDeploy,
		Enabled:           item.Enabled,
	}
	if item.LastStatus != nil {
		row.LastStatus = *item.LastStatus
	}
	if item.LastError != nil {
		row.LastError = *item.LastError
	}
	if item.LastRunAt.Valid {
		lastRun := item.LastRunAt.Time.UTC()
		row.LastRunAt = &lastRun
	}
	for _, run := range item.Runs {
		view := deploymentRunView{Status: run.Status, Message: run.Message}
		if run.FinishedAt.Valid {
			finished := run.FinishedAt.Time.UTC()
			view.FinishedAt = &finished
		}
		row.Runs = append(row.Runs, view)
	}
	return row
}

// deploymentMatchesFilter проверяет общий поиск и фильтры типа/формата.
func deploymentMatchesFilter(row deploymentRowView, search, targetType, format string) bool {
	if targetType != "" && row.TargetType != targetType {
		return false
	}
	if format != "" && row.Format != format {
		return false
	}
	search = strings.ToLower(strings.TrimSpace(search))
	if search == "" {
		return true
	}
	for _, value := range []string{row.CertificateDomain, row.Name, row.OrgName, row.TeamName} {
		if strings.Contains(strings.ToLower(value), search) {
			return true
		}
	}
	return false
}

// deploymentFormFromRequest читает форму создания/изменения.
func deploymentFormFromRequest(r *http.Request) deploymentFormView {
	form := deploymentFormView{
		Name:       strings.TrimSpace(r.PostFormValue("name")),
		TargetType: strings.ToLower(strings.TrimSpace(r.PostFormValue("target_type"))),
		Format:     strings.ToLower(strings.TrimSpace(r.PostFormValue("format"))),
		AutoDeploy: r.PostFormValue("auto_deploy") != "",
		Enabled:    r.PostFormValue("enabled") != "",
		Action:     "/deployments",
	}
	if form.TargetType == "" {
		form.TargetType = deploy.TargetPull
	}
	if form.Format == "" {
		form.Format = deploy.FormatPEM
	}
	form.Config = deploymentConfigView{
		Host:               strings.TrimSpace(r.PostFormValue("ssh_host")),
		Port:               strings.TrimSpace(r.PostFormValue("ssh_port")),
		User:               strings.TrimSpace(r.PostFormValue("ssh_user")),
		SSHKeyID:           strings.TrimSpace(r.PostFormValue("ssh_key_id")),
		SSHLocationID:      strings.TrimSpace(r.PostFormValue("ssh_location_id")),
		RemoteCert:         strings.TrimSpace(r.PostFormValue("ssh_remote_cert")),
		RemoteKey:          strings.TrimSpace(r.PostFormValue("ssh_remote_key")),
		RemoteChain:        strings.TrimSpace(r.PostFormValue("ssh_remote_chain")),
		HostKeyFingerprint: strings.TrimSpace(r.PostFormValue("ssh_host_key_fingerprint")),
		HostKeyIgnore:      r.PostFormValue("ssh_host_key_ignore") != "",
		PreCommands:        strings.TrimSpace(r.PostFormValue("ssh_pre_commands")),
		PostCommands:       strings.TrimSpace(r.PostFormValue("ssh_post_commands")),
		Endpoint:           strings.TrimSpace(r.PostFormValue("s3_endpoint")),
		Region:             strings.TrimSpace(r.PostFormValue("s3_region")),
		Bucket:             strings.TrimSpace(r.PostFormValue("s3_bucket")),
		Prefix:             strings.TrimSpace(r.PostFormValue("s3_prefix")),
		PathStyle:          r.PostFormValue("s3_path_style") != "",
		SSE:                r.PostFormValue("s3_sse") != "",
		URL:                strings.TrimSpace(r.PostFormValue("webhook_url")),
		WebhookFormat:      strings.ToLower(strings.TrimSpace(r.PostFormValue("webhook_format"))),
	}
	return form
}

// deploymentFormFromItem заполняет форму текущими значениями deployment'а.
func deploymentFormFromItem(item deploy.Deployment) deploymentFormView {
	form := deploymentFormView{
		Editing:          true,
		ID:               item.ID,
		Action:           "/deployments/" + item.ID.String() + "/update",
		CertificateID:    item.CertificateID.String(),
		CertificateLabel: item.CertificateDomain,
		Name:             item.Name,
		TargetType:       item.TargetType,
		Format:           item.Format,
		AutoDeploy:       item.AutoDeploy,
		Enabled:          item.Enabled,
	}
	if config, err := deploy.Config(item.Config); err == nil {
		form.Config = deploymentConfigViewFromMap(config)
	}
	return form
}

// deploymentConfigViewFromMap разворачивает конфигурацию в поля формы.
func deploymentConfigViewFromMap(config map[string]string) deploymentConfigView {
	return deploymentConfigView{
		Host:               config["host"],
		Port:               config["port"],
		User:               config["user"],
		SSHKeyID:           config["ssh_key_id"],
		SSHLocationID:      config["ssh_location_id"],
		RemoteCert:         config["remote_cert"],
		RemoteKey:          config["remote_key"],
		RemoteChain:        config["remote_chain"],
		HostKeyFingerprint: config["host_key_fingerprint"],
		HostKeyIgnore:      isTrue(config["host_key_ignore"]),
		PreCommands:        commandLinesFromJSON(config["pre_commands"]),
		PostCommands:       commandLinesFromJSON(config["post_commands"]),
		Endpoint:           config["endpoint"],
		Region:             config["region"],
		Bucket:             config["bucket"],
		Prefix:             config["prefix"],
		PathStyle:          isTrue(config["path_style"]),
		SSE:                config["sse"] != "",
		URL:                config["url"],
		WebhookFormat:      config["format"],
	}
}

// deploymentConfigFromForm собирает несекретную конфигурацию цели.
func deploymentConfigFromForm(r *http.Request, targetType string) ([]byte, error) {
	values := make(map[string]any)
	switch targetType {
	case deploy.TargetSSH:
		values["host"] = strings.TrimSpace(r.PostFormValue("ssh_host"))
		values["port"] = strings.TrimSpace(r.PostFormValue("ssh_port"))
		values["user"] = strings.TrimSpace(r.PostFormValue("ssh_user"))
		values["ssh_key_id"] = strings.TrimSpace(r.PostFormValue("ssh_key_id"))
		values["ssh_location_id"] = strings.TrimSpace(r.PostFormValue("ssh_location_id"))
		values["remote_cert"] = strings.TrimSpace(r.PostFormValue("ssh_remote_cert"))
		values["remote_key"] = strings.TrimSpace(r.PostFormValue("ssh_remote_key"))
		values["remote_chain"] = strings.TrimSpace(r.PostFormValue("ssh_remote_chain"))
		values["host_key_fingerprint"] = strings.TrimSpace(r.PostFormValue("ssh_host_key_fingerprint"))
		values["host_key_ignore"] = r.PostFormValue("ssh_host_key_ignore") != ""
		values["pre_commands"] = parseCommandLines(r.PostFormValue("ssh_pre_commands"))
		values["post_commands"] = parseCommandLines(r.PostFormValue("ssh_post_commands"))
	case deploy.TargetS3:
		values["endpoint"] = strings.TrimSpace(r.PostFormValue("s3_endpoint"))
		values["region"] = strings.TrimSpace(r.PostFormValue("s3_region"))
		values["bucket"] = strings.TrimSpace(r.PostFormValue("s3_bucket"))
		values["prefix"] = strings.TrimSpace(r.PostFormValue("s3_prefix"))
		values["path_style"] = r.PostFormValue("s3_path_style") != ""
		values["sse"] = r.PostFormValue("s3_sse") != ""
	case deploy.TargetWebhook:
		values["url"] = strings.TrimSpace(r.PostFormValue("webhook_url"))
		format := strings.ToLower(strings.TrimSpace(r.PostFormValue("webhook_format")))
		if format != "" {
			values["format"] = format
		}
	default:
		return nil, nil
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		return nil, fmt.Errorf("encode deployment config: %w", err)
	}
	return encoded, nil
}

// resolveSSHReferences подставляет выбранные SSH-ключ и место хранения.
func (h *Handler) resolveSSHReferences(r *http.Request, form deploymentFormView, config, secret []byte) ([]byte, []byte, error) {
	if form.TargetType != deploy.TargetSSH || h.sshConfig == nil {
		return config, secret, nil
	}
	if raw := strings.TrimSpace(form.Config.SSHKeyID); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			return nil, nil, domain.Validation(domain.FieldError{Field: "config.ssh_key_id", Message: "ssh_key_id must be a valid UUID"})
		}
		keySecret, err := h.sshConfig.KeySecret(r.Context(), id)
		if err != nil {
			return nil, nil, err
		}
		secret = keySecret
	}
	if raw := strings.TrimSpace(form.Config.SSHLocationID); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			return nil, nil, domain.Validation(domain.FieldError{Field: "config.ssh_location_id", Message: "ssh_location_id must be a valid UUID"})
		}
		location, err := h.sshConfig.Location(r.Context(), id)
		if err != nil {
			return nil, nil, err
		}
		values, err := deploy.Config(config)
		if err != nil {
			return nil, nil, err
		}
		values["remote_cert"] = location.RemoteCert
		values["remote_key"] = location.RemoteKey
		values["remote_chain"] = location.RemoteChain
		if pre, err := json.Marshal(location.PreCommands); err == nil {
			values["pre_commands"] = string(pre)
		}
		if post, err := json.Marshal(location.PostCommands); err == nil {
			values["post_commands"] = string(post)
		}
		form.Config.RemoteCert = location.RemoteCert
		form.Config.RemoteKey = location.RemoteKey
		form.Config.RemoteChain = location.RemoteChain
		form.Config.PreCommands = commandLinesFromJSON(values["pre_commands"])
		form.Config.PostCommands = commandLinesFromJSON(values["post_commands"])
		config, err = json.Marshal(values)
		if err != nil {
			return nil, nil, fmt.Errorf("encode deployment config: %w", err)
		}
	}
	return config, secret, nil
}

// deploymentSecretFromForm собирает write-only секрет цели. Пустой результат
// означает «секрета нет» при создании и «не менять» при изменении.
func deploymentSecretFromForm(r *http.Request, targetType string) []byte {
	values := make(map[string]string)
	switch targetType {
	case deploy.TargetSSH:
		if key := strings.TrimSpace(r.PostFormValue("ssh_private_key")); key != "" {
			values["private_key"] = key
		}
		if password := r.PostFormValue("ssh_password"); password != "" {
			values["password"] = password
		}
	case deploy.TargetS3:
		if accessKey := strings.TrimSpace(r.PostFormValue("s3_access_key")); accessKey != "" {
			values["access_key"] = accessKey
		}
		if secretKey := r.PostFormValue("s3_secret_key"); secretKey != "" {
			values["secret_key"] = secretKey
		}
	case deploy.TargetWebhook:
		if secret := r.PostFormValue("webhook_secret"); secret != "" {
			values["secret"] = secret
		}
	}
	if len(values) == 0 {
		return nil
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		return nil
	}
	return encoded
}

// parseCommandLines превращает строки «argv» в массив аргументов: каждая
// непустая строка — одна команда.
func parseCommandLines(raw string) [][]string {
	lines := strings.Split(raw, "\n")
	commands := make([][]string, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		commands = append(commands, fields)
	}
	return commands
}

// commandLinesFromJSON превращает сохранённые команды обратно в строки формы.
func commandLinesFromJSON(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	var commands [][]string
	if err := json.Unmarshal([]byte(raw), &commands); err != nil {
		return ""
	}
	lines := make([]string, 0, len(commands))
	for _, argv := range commands {
		if len(argv) == 0 {
			continue
		}
		lines = append(lines, strings.Join(argv, " "))
	}
	return strings.Join(lines, "\n")
}

// isTrue разбирает булево значение конфигурации.
func isTrue(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes", "on":
		return true
	default:
		return false
	}
}

// renderDeploymentsError перерисовывает страницу с сообщением об ошибке.
func (h *Handler) renderDeploymentsError(w http.ResponseWriter, r *http.Request, status int, lang i18n.Lang, messageKey string) {
	message := ""
	if messageKey != "" {
		message = i18n.T(lang, messageKey)
	}
	data, err := h.deploymentPageData(r, nil, false)
	if err != nil {
		h.logError(r, "list deployments", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	h.render(w, r, status, "deployments", data, message)
}

// renderDeploymentsFormError перерисовывает страницу с формой и текстом ошибки.
func (h *Handler) renderDeploymentsFormError(w http.ResponseWriter, r *http.Request, form deploymentFormView, cause error) {
	data, err := h.deploymentPageData(r, &form, true)
	if err != nil {
		h.logError(r, "list deployments", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	h.render(w, r, http.StatusBadRequest, "deployments", data, deploymentErrorText(r, cause))
}

// deploymentErrorText выбирает текст ошибки: сначала сообщение поля, затем
// общий ключ категории.
func deploymentErrorText(r *http.Request, err error) string {
	lang := i18n.FromRequest(r)
	var domainErr *domain.Error
	if errors.As(err, &domainErr) && domainErr.Kind == domain.KindValidation && len(domainErr.Fields) > 0 {
		field := domainErr.Fields[0]
		if key := deploymentFieldLabelKey(field.Field); key != "" {
			label := i18n.T(lang, key)
			if strings.Contains(strings.ToLower(field.Message), "required") {
				return label + ": " + i18n.T(lang, "error.field_required")
			}
			return label + ": " + field.Message
		}
		if field.Field != "" {
			return field.Field + ": " + field.Message
		}
		return field.Message
	}
	return i18n.T(lang, formErrorKey(err))
}

// deploymentFieldLabelKey сопоставляет поле валидации с подписью в форме.
func deploymentFieldLabelKey(field string) string {
	switch field {
	case "name":
		return "deployments.name"
	case "config.host":
		return "deployments.host"
	case "config.port":
		return "deployments.port"
	case "config.user":
		return "deployments.user"
	case "config.remote_cert":
		return "deployments.remote_cert"
	case "config.remote_key":
		return "deployments.remote_key"
	case "config.remote_chain":
		return "deployments.remote_chain"
	case "config.host_key_fingerprint":
		return "deployments.host_key_fingerprint"
	case "config.pre_commands":
		return "deployments.pre_commands"
	case "config.post_commands":
		return "deployments.post_commands"
	case "config.endpoint":
		return "deployments.endpoint"
	case "config.region":
		return "deployments.region"
	case "config.bucket":
		return "deployments.bucket"
	case "config.prefix":
		return "deployments.prefix"
	case "config.path_style":
		return "deployments.path_style"
	case "config.sse":
		return "deployments.sse"
	case "config.url":
		return "deployments.url"
	case "config.webhook_format":
		return "deployments.webhook_format"
	case "secret":
		return "deployments.secret_hint"
	default:
		return ""
	}
}

// deploymentFromPath загружает deployment по id из пути.
func (h *Handler) deploymentFromPath(r *http.Request) (deploy.Deployment, error) {
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		return deploy.Deployment{}, domain.Validation(domain.FieldError{
			Field: "id", Message: "id must be a valid UUID",
		})
	}
	return h.deployments.GetAny(r.Context(), id)
}

// writeDeploymentAudit пишет UI-событие раздачи.
func (h *Handler) writeDeploymentAudit(r *http.Request, orgID uuid.UUID, action, resourceID string, details map[string]any) {
	user, ok := userFromContext(r.Context())
	if !ok {
		return
	}
	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      "user:" + user.ID.String(),
		Action:       action,
		ResourceType: "deployment",
		ResourceID:   resourceID,
		Details:      details,
	})
}
