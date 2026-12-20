package web

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/certificates"
	"cms/internal/dnsaccounts"
	"cms/internal/domain"
	"cms/internal/i18n"
	"cms/internal/rbac"
)

// certificateRowView — строка таблицы сертификатов.
type certificateRowView struct {
	ID            uuid.UUID
	Domains       string
	Status        string
	Source        string
	NotAfter      *time.Time
	NextRenewalAt *time.Time
	RenewalPaused bool
	OrgName       string
	TeamName      string
}

// certificatesData — данные страницы списка сертификатов.
type certificatesData struct {
	Certificates  []certificateRowView
	SourceFilter  string
	StatusFilter  string
	SearchFilter  string
	Count         int64
	HasSource     bool
	HasStatus     bool
	SourceOptions []string
	StatusOptions []string
}

// certificateVersionView — версия в карточке сертификата.
type certificateVersionView struct {
	ID        uuid.UUID
	CreatedAt time.Time
	Current   bool
}

// certificateVersionPageData — данные страницы просмотра версии.
type certificateVersionPageData struct {
	CertificateID uuid.UUID
	Domain        string
	Version       certificates.VersionPEM
}

// certificateData — данные карточки сертификата.
type certificateData struct {
	Certificate       certificates.Card
	Domains           string
	Versions          []certificateVersionView
	NotBefore         *time.Time
	NotAfter          *time.Time
	NextRenewalAt     *time.Time
	ARIWindowStart    *time.Time
	ARIWindowEnd      *time.Time
	ARISource         string
	RevokedAt         *time.Time
	Imported          bool
	Deployments       []deploymentRowView
	Paused            bool
	Audit             []certificateAuditView
	AuditFrom         string
	AuditTo           string
	AuditZone         string
	WindowsThumbprint string
	MoveTeams         []teamOption
	RenewalWarning    bool
	RenewalTooEarly   bool
	Action            string
}

// certificateAuditView — строка аудита с человекочитаемыми подписями.
type certificateAuditView struct {
	CreatedAt   time.Time
	CreatedDate string
	CreatedTime string
	ActionLabel string
	ActorLabel  string
	IP          string
	Details     string
}

// teamOption — команда в форме выпуска.
type teamOption struct {
	ID      uuid.UUID
	OrgID   uuid.UUID
	OrgName string
	Name    string
	Label   string
}

// teamGroup — команды организации для optgroup в форме выпуска.
type teamGroup struct {
	OrgName string
	Teams   []teamOption
}

// domainHint — домен команды для подсказок в форме выпуска.
type domainHint struct {
	TeamID  uuid.UUID
	Pattern string
}

// teamDomainHints — подсказки доменов конкретной команды.
type teamDomainHints struct {
	TeamID   uuid.UUID
	Patterns []string
}

// certificateNewData — данные формы выпуска.
type certificateNewData struct {
	Organizations    []organizationView
	Teams            []teamOption
	TeamGroups       []teamGroup
	DomainHints      []domainHint
	TeamDomains      []teamDomainHints
	Issuers          []certificates.IssuerInfo
	OrgID            string
	TeamID           string
	Domains          string
	Issuer           string
	KeyAlgorithm     string
	DNSAccount       string
	DNSAccountID     string
	DNSProvider      string
	DNSAccountGroups []accountGroup
	DNSError         string
}

// listCertificates показывает все сертификаты платформы.
func (h *Handler) listCertificates(w http.ResponseWriter, r *http.Request) {
	summaries, err := h.certs.ListSummaries(r.Context(), pageLimit)
	if err != nil {
		h.logError(r, "list certificates", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	scope := h.requestScope(r)
	if scope != nil {
		filtered := make([]certificates.CertificateSummary, 0, len(summaries))
		for _, summary := range summaries {
			if scope.canCert(summary.OrgID, summary.TeamID) {
				filtered = append(filtered, summary)
			}
		}
		summaries = filtered
	}

	sourceFilter := strings.TrimSpace(r.URL.Query().Get("source"))
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	searchFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	data := certificatesData{
		Certificates:  make([]certificateRowView, 0, len(summaries)),
		SourceFilter:  sourceFilter,
		StatusFilter:  statusFilter,
		SearchFilter:  strings.TrimSpace(r.URL.Query().Get("q")),
		Count:         int64(len(summaries)),
		HasSource:     sourceFilter != "",
		HasStatus:     statusFilter != "",
		SourceOptions: []string{"acme", "import"},
		StatusOptions: []string{"active", "expiring", "renewing", "expired", "revoked", "error", "pending"},
	}
	if scope == nil {
		if counts, countErr := h.certs.CountByStatus(r.Context()); countErr == nil {
			var total int64
			for _, count := range counts {
				total += count
			}
			data.Count = total
		}
	}
	for _, summary := range summaries {
		if sourceFilter != "" && summary.Source != sourceFilter {
			continue
		}
		if statusFilter != "" && summary.Status != statusFilter {
			continue
		}
		if searchFilter != "" {
			haystack := strings.ToLower(strings.Join([]string{
				strings.Join(summary.Sans, " "),
				summary.OrgName,
				summary.TeamName,
			}, " "))
			if !strings.Contains(haystack, searchFilter) {
				continue
			}
		}
		data.Certificates = append(data.Certificates, certificateRowView{
			ID:            summary.ID,
			Domains:       strings.Join(summary.Sans, ", "),
			Status:        summary.Status,
			Source:        summary.Source,
			NotAfter:      summary.NotAfter,
			NextRenewalAt: summary.NextRenewalAt,
			RenewalPaused: summary.RenewalPaused,
			OrgName:       summary.OrgName,
			TeamName:      summary.TeamName,
		})
	}
	h.render(w, r, http.StatusOK, "certificates", data, "")
}

// newCertificatePage показывает форму заявки на выпуск.
func (h *Handler) newCertificatePage(w http.ResponseWriter, r *http.Request) {
	orgID, _ := uuid.Parse(strings.TrimSpace(r.URL.Query().Get("org_id")))
	data, err := h.certificateFormData(r, orgID)
	if err != nil {
		h.logError(r, "load certificate form", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	data.Domains = strings.TrimSpace(r.URL.Query().Get("domains"))
	data.TeamID = strings.TrimSpace(r.URL.Query().Get("team_id"))
	h.render(w, r, http.StatusOK, "certificate_new", data, "")
}

// certificateImportData — данные формы импорта.
type certificateImportData struct {
	Organizations []organizationView
	Teams         []teamOption
	TeamGroups    []teamGroup
	OrgID         string
	TeamID        string
	Password      string
}

// importCertificatePage показывает форму импорта готовой пары.
func (h *Handler) importCertificatePage(w http.ResponseWriter, r *http.Request) {
	data := h.importFormData(r)
	h.render(w, r, http.StatusOK, "certificate_import", data, "")
}

// importCertificate принимает multipart-форму и редиректит на карточку.
func (h *Handler) importCertificate(w http.ResponseWriter, r *http.Request) {
	data := h.importFormData(r)
	data.TeamID = strings.TrimSpace(formValue(r, "team_id"))
	data.Password = formValue(r, "password")

	lang := i18n.FromRequest(r)
	teamID, err := uuid.Parse(data.TeamID)
	if err != nil {
		h.render(w, r, http.StatusBadRequest, "certificate_import", data,
			i18n.T(lang, "error.team_required"))
		return
	}
	team, err := h.teams.GetByID(r.Context(), teamID)
	if err != nil {
		h.render(w, r, http.StatusBadRequest, "certificate_import", data,
			i18n.T(lang, "error.team_not_found"))
		return
	}
	orgID := team.OrgID
	data.OrgID = orgID.String()

	certPEM, err := readFormFile(r, "cert")
	if err != nil {
		h.render(w, r, http.StatusBadRequest, "certificate_import", data,
			i18n.T(lang, "error.invalid_certificate"))
		return
	}
	keyPEM, err := readFormFile(r, "key")
	if err != nil {
		h.render(w, r, http.StatusBadRequest, "certificate_import", data,
			i18n.T(lang, "error.invalid_certificate"))
		return
	}
	chainPEM, err := readFormFile(r, "chain")
	if err != nil {
		h.render(w, r, http.StatusBadRequest, "certificate_import", data,
			i18n.T(lang, "error.invalid_certificate"))
		return
	}

	user, _ := userFromContext(r.Context())
	actorID := "cms"
	if user != nil {
		actorID = "user:" + user.ID.String()
	}

	result, err := h.certs.Import(r.Context(), certificates.ImportRequest{
		OrgID:     orgID,
		TeamID:    teamID,
		CertPEM:   certPEM,
		KeyPEM:    keyPEM,
		ChainPEM:  chainPEM,
		Password:  data.Password,
		ActorType: "user",
		ActorID:   actorID,
	})
	if err != nil {
		h.logError(r, "import certificate", err)
		status := http.StatusBadRequest
		if errors.Is(err, domain.ErrConflict) {
			status = http.StatusConflict
		}
		if errors.Is(err, domain.ErrNotFound) {
			status = http.StatusNotFound
		}
		h.render(w, r, status, "certificate_import", data, formErrorMessage(r, err))
		return
	}

	// Событие certificate.imported записано сервисом в его транзакции.
	http.Redirect(w, r, "/certificates/"+result.Certificate.ID.String(), http.StatusSeeOther)
}

// importFormData загружает организации и команды для формы импорта.
func (h *Handler) importFormData(r *http.Request) certificateImportData {
	data, err := h.certificateFormData(r, uuid.Nil)
	if err != nil {
		h.logError(r, "load import form", err)
		return certificateImportData{}
	}
	return certificateImportData{
		Organizations: data.Organizations,
		Teams:         data.Teams,
		TeamGroups:    data.TeamGroups,
	}
}

// createCertificate создаёт заявку из HTML-формы и редиректит на карточку.
func (h *Handler) createCertificate(w http.ResponseWriter, r *http.Request) {
	data := certificateNewData{}
	teamID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("team_id")))
	if err != nil {
		data, _ = h.certificateFormData(r, uuid.Nil)
		h.render(w, r, http.StatusBadRequest, "certificate_new", data, i18n.T(i18n.FromRequest(r), "error.team_required"))
		return
	}
	team, err := h.teams.GetByID(r.Context(), teamID)
	if err != nil {
		data, _ = h.certificateFormData(r, uuid.Nil)
		h.render(w, r, http.StatusBadRequest, "certificate_new", data, i18n.T(i18n.FromRequest(r), "error.team_not_found"))
		return
	}
	orgID := team.OrgID
	data, err = h.certificateFormData(r, orgID)
	if err != nil {
		h.logError(r, "load certificate form", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	data.OrgID = orgID.String()
	data.TeamID = teamID.String()
	data.Domains = strings.TrimSpace(r.PostFormValue("domains"))
	data.Issuer = strings.TrimSpace(r.PostFormValue("issuer"))
	data.KeyAlgorithm = strings.TrimSpace(r.PostFormValue("key_algorithm"))

	domains := splitDomainList(data.Domains)
	if len(domains) == 0 {
		h.render(w, r, http.StatusBadRequest, "certificate_new", data, i18n.T(i18n.FromRequest(r), "error.domains_required"))
		return
	}

	keyType, err := certcrypto.ToKeyType(orDefault(data.KeyAlgorithm, "ec256"))
	if err != nil {
		h.render(w, r, http.StatusBadRequest, "certificate_new", data, i18n.T(i18n.FromRequest(r), "error.key_algorithm"))
		return
	}

	data.DNSAccountID = strings.TrimSpace(r.PostFormValue("dns_account_id"))
	var dnsAccountID *uuid.UUID
	if data.DNSAccountID != "" {
		if h.dns == nil {
			h.render(w, r, http.StatusBadRequest, "certificate_new", data,
				i18n.T(i18n.FromRequest(r), "error.dns_account_not_found"))
			return
		}
		selected, parseErr := uuid.Parse(data.DNSAccountID)
		if parseErr != nil {
			data.DNSAccountID = ""
			h.render(w, r, http.StatusBadRequest, "certificate_new", data,
				i18n.T(i18n.FromRequest(r), "error.dns_account_not_found"))
			return
		}
		account, getErr := h.dns.Get(r.Context(), orgID, selected)
		if getErr != nil {
			h.render(w, r, http.StatusBadRequest, "certificate_new", data,
				i18n.T(i18n.FromRequest(r), "error.dns_account_not_found"))
			return
		}
		dnsAccountID = &selected
		data.DNSProvider = h.providerTitle(account.ProviderType)
		data.DNSAccount = account.Name + " (" + account.Username + ")"
	} else {
		data.DNSAccount, data.DNSProvider, data.DNSError = h.dnsPreview(r, orgID, domains)
	}

	user, _ := userFromContext(r.Context())
	actorID := "cms"
	if user != nil {
		actorID = "user:" + user.ID.String()
	}

	result, err := h.certs.Request(r.Context(), certificates.Request{
		OrgID:          orgID,
		TeamID:         teamID,
		Issuer:         data.Issuer,
		Domains:        domains,
		KeyType:        keyType,
		DNSAccountID:   dnsAccountID,
		IdempotencyKey: uuid.NewString(),
		ActorType:      "user",
		ActorID:        actorID,
	})
	if err != nil {
		h.logError(r, "request certificate", err)
		h.render(w, r, http.StatusBadRequest, "certificate_new", data,
			i18n.T(i18n.FromRequest(r), formErrorKey(err)))
		return
	}
	http.Redirect(w, r, "/certificates/"+result.CertificateID.String(), http.StatusSeeOther)
}

// certificatePage показывает карточку сертификата.
func (h *Handler) certificatePage(w http.ResponseWriter, r *http.Request) {
	h.renderCertificate(w, r, http.StatusOK, "")
}

// renewCertificate ставит задачу ручного продления.
func (h *Handler) renewCertificate(w http.ResponseWriter, r *http.Request) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}

	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
			return
		}
		h.logError(r, "get certificate", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	if card.Certificate.Source == "acme" && card.Certificate.NextRenewalAt.Valid &&
		time.Now().UTC().Before(card.Certificate.NextRenewalAt.Time.UTC()) &&
		strings.TrimSpace(r.PostFormValue("force")) != "1" {
		h.renderCertificate(w, r, http.StatusConflict, "error.renewal_too_early")
		return
	}

	if _, err := h.certs.Renew(r.Context(), card.Certificate.OrgID, certificateID, ""); err != nil {
		h.logError(r, "renew certificate", err)
		status := http.StatusConflict
		if errors.Is(err, domain.ErrNotFound) {
			status = http.StatusNotFound
		}
		h.renderCertificate(w, r, status, "error.renew_failed")
		return
	}
	http.Redirect(w, r, "/certificates/"+certificateID.String(), http.StatusSeeOther)
}

// revokeCertificate отзывает сертификат (ACME или локально).
func (h *Handler) revokeCertificate(w http.ResponseWriter, r *http.Request) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}

	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
			return
		}
		h.logError(r, "get certificate", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	user, _ := userFromContext(r.Context())
	actorID := "cms"
	if user != nil {
		actorID = "user:" + user.ID.String()
	}

	if _, err := h.certs.RevokeWithActor(r.Context(), card.Certificate.OrgID, certificateID,
		strings.TrimSpace(r.PostFormValue("reason")), "user", actorID); err != nil {
		h.logError(r, "revoke certificate", err)
		status := http.StatusConflict
		if errors.Is(err, domain.ErrNotFound) {
			status = http.StatusNotFound
		}
		if errors.Is(err, domain.ErrBadGateway) {
			status = http.StatusBadGateway
		}
		h.renderCertificate(w, r, status, formErrorKey(err))
		return
	}
	http.Redirect(w, r, "/certificates/"+certificateID.String(), http.StatusSeeOther)
}

// certificateVersionPage показывает PEM выбранной версии сертификата.
func (h *Handler) certificateVersionPage(w http.ResponseWriter, r *http.Request) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	versionID, err := uuid.Parse(chi.URLParam(r, "versionID"))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	version, err := h.certs.GetVersionPEM(r.Context(), card.Certificate.OrgID, certificateID, versionID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	h.render(w, r, http.StatusOK, "certificate_version", certificateVersionPageData{
		CertificateID: certificateID,
		Domain:        card.Certificate.PrimaryDomain,
		Version:       version,
	}, "")
}

// downloadCertificateVersion отдаёт zip выбранной версии.
func (h *Handler) downloadCertificateVersion(w http.ResponseWriter, r *http.Request) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	versionID, err := uuid.Parse(chi.URLParam(r, "versionID"))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	result, err := h.certs.ExportVersion(r.Context(), card.Certificate.OrgID, certificateID, versionID,
		certificates.ExportRequest{Format: certificates.ExportPEM})
	if err != nil {
		h.logError(r, "export certificate version", err)
		h.renderError(w, r, http.StatusBadRequest, formErrorKey(err))
		return
	}
	if user, ok := userFromContext(r.Context()); ok {
		h.writeAudit(r, audit.Event{
			OrgID:        &card.Certificate.OrgID,
			ActorType:    "user",
			ActorID:      "user:" + user.ID.String(),
			Action:       "certificate.downloaded",
			ResourceType: "certificate",
			ResourceID:   certificateID.String(),
			Details: map[string]any{
				"version_id": versionID.String(),
				"archive":    "pem",
			},
		})
	}
	w.Header().Set("Content-Type", result.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", result.Filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(result.Data)
}

// pauseCertificate приостанавливает автоматическое продление.
func (h *Handler) pauseCertificate(w http.ResponseWriter, r *http.Request) {
	h.setCertificatePaused(w, r, true)
}

// resumeCertificate возобновляет автоматическое продление.
func (h *Handler) resumeCertificate(w http.ResponseWriter, r *http.Request) {
	h.setCertificatePaused(w, r, false)
}

func (h *Handler) setCertificatePaused(w http.ResponseWriter, r *http.Request, paused bool) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	user, _ := userFromContext(r.Context())
	actorID := "cms"
	if user != nil {
		actorID = "user:" + user.ID.String()
	}
	if err := h.certs.SetRenewalPaused(r.Context(), card.Certificate.OrgID, certificateID, paused, "user", actorID); err != nil {
		h.renderCertificate(w, r, http.StatusConflict, formErrorKey(err))
		return
	}
	http.Redirect(w, r, "/certificates/"+certificateID.String(), http.StatusSeeOther)
}

// deleteCertificate удаляет отозванный или истёкший сертификат.
func (h *Handler) deleteCertificate(w http.ResponseWriter, r *http.Request) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	user, _ := userFromContext(r.Context())
	actorID := "cms"
	if user != nil {
		actorID = "user:" + user.ID.String()
	}
	if err := h.certs.Delete(r.Context(), card.Certificate.OrgID, certificateID, "user", actorID); err != nil {
		h.renderCertificate(w, r, http.StatusConflict, formErrorKey(err))
		return
	}
	http.Redirect(w, r, "/certificates", http.StatusSeeOther)
}

// reissueCertificate создаёт новую заявку с теми же доменами и issuer.
func (h *Handler) reissueCertificate(w http.ResponseWriter, r *http.Request) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	if card.Certificate.Status != "revoked" {
		h.renderCertificate(w, r, http.StatusConflict, "error.reissue_only_revoked")
		return
	}
	user, _ := userFromContext(r.Context())
	if user == nil {
		h.renderError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	if _, err := h.certs.Reissue(r.Context(), card.Certificate.OrgID, certificateID, ""); err != nil {
		h.renderCertificate(w, r, http.StatusConflict, formErrorKey(err))
		return
	}
	http.Redirect(w, r, "/certificates/"+certificateID.String(), http.StatusSeeOther)
}

// exportCertificateAuditCSV выгружает аудит сертификата в CSV.
func (h *Handler) exportCertificateAuditCSV(w http.ResponseWriter, r *http.Request) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	if h.auditReader == nil {
		h.renderError(w, r, http.StatusNotFound, "error.not_found")
		return
	}

	from, to, _, _ := certificateAuditRange(r)
	events, err := h.auditReader.ListByResource(r.Context(), card.Certificate.OrgID,
		"certificate", certificateID.String(), from, to, 1000)
	if err != nil {
		h.logError(r, "export certificate audit", err)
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
		h.logError(r, "write certificate audit csv", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "certificate-audit-"+certificateID.String()+".csv"))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// moveCertificate переносит импортированный сертификат в другую команду.
func (h *Handler) moveCertificate(w http.ResponseWriter, r *http.Request) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}
	teamID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("team_id")))
	if err != nil {
		h.renderCertificate(w, r, http.StatusBadRequest, "error.team_required")
		return
	}
	user, _ := userFromContext(r.Context())
	actorID := "cms"
	if user != nil {
		actorID = "user:" + user.ID.String()
	}
	if err := h.certs.MoveToTeam(r.Context(), card.Certificate.OrgID, certificateID, teamID, "user", actorID); err != nil {
		h.renderCertificate(w, r, http.StatusConflict, formErrorKey(err))
		return
	}
	http.Redirect(w, r, "/certificates/"+certificateID.String(), http.StatusSeeOther)
}

// exportCertificate отдаёт выбранный формат и пишет аудит.
func (h *Handler) exportCertificate(w http.ResponseWriter, r *http.Request) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}

	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
			return
		}
		h.logError(r, "get certificate", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	result, err := h.certs.Export(r.Context(), card.Certificate.OrgID, certificateID,
		certificates.ExportRequest{
			Format:   strings.TrimSpace(r.PostFormValue("format")),
			Password: r.PostFormValue("password"),
			Alias:    strings.TrimSpace(r.PostFormValue("alias")),
		})
	if err != nil {
		h.logError(r, "export certificate", err)
		h.renderCertificate(w, r, http.StatusBadRequest, formErrorKey(err))
		return
	}

	if user, ok := userFromContext(r.Context()); ok {
		h.writeAudit(r, audit.Event{
			OrgID:        &card.Certificate.OrgID,
			ActorType:    "user",
			ActorID:      "user:" + user.ID.String(),
			Action:       "certificate.downloaded",
			ResourceType: "certificate",
			ResourceID:   certificateID.String(),
			Details: map[string]any{
				"format":   result.Format,
				"filename": result.Filename,
				"actor_ui": "web",
			},
		})
	}

	w.Header().Set("Content-Type", result.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", result.Filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(result.Data)
}

// downloadCertificate отдаёт zip с сертификатом, цепочкой и ключом.
func (h *Handler) downloadCertificate(w http.ResponseWriter, r *http.Request) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}

	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
			return
		}
		h.logError(r, "get certificate", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	material, err := h.certs.Download(r.Context(), card.Certificate.OrgID, certificateID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
			return
		}
		h.logError(r, "download certificate", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	archive, err := material.ArchiveWithPassword("")
	if err != nil {
		h.logError(r, "build certificate archive", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	if user, ok := userFromContext(r.Context()); ok {
		h.writeAudit(r, audit.Event{
			OrgID:        &card.Certificate.OrgID,
			ActorType:    "user",
			ActorID:      "user:" + user.ID.String(),
			Action:       "certificate.downloaded",
			ResourceType: "certificate",
			ResourceID:   certificateID.String(),
			Details: map[string]any{
				"serial":    material.Serial,
				"domains":   material.Domains,
				"archive":   "pem",
				"actor_ui":  "web",
				"not_after": material.NotAfter.UTC().Format(time.RFC3339),
			},
		})
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "certificate-"+certificateID.String()+".zip"))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive)
}

// renderCertificate загружает карточку и версии и рисует страницу.
func (h *Handler) renderCertificate(w http.ResponseWriter, r *http.Request, status int, messageKey string) {
	certificateID, err := certificateIDFromPath(r)
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
		return
	}

	card, err := h.certs.GetByID(r.Context(), certificateID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			h.renderError(w, r, http.StatusNotFound, "error.certificate_not_found")
			return
		}
		h.logError(r, "get certificate", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	versions, err := h.certs.ListVersions(r.Context(), certificateID)
	if err != nil {
		h.logError(r, "list certificate versions", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}

	data := certificateData{
		Certificate:    card,
		Domains:        strings.Join(card.Certificate.Sans, ", "),
		Versions:       make([]certificateVersionView, 0, len(versions)),
		Imported:       card.Certificate.Source == "import",
		Paused:         card.RenewalPaused,
		RenewalWarning: messageKey == "error.renewal_too_early",
		Action:         strings.TrimSpace(r.URL.Query().Get("action")),
	}
	if card.Certificate.Source == "acme" && card.Certificate.NextRenewalAt.Valid &&
		time.Now().UTC().Before(card.Certificate.NextRenewalAt.Time.UTC()) {
		data.RenewalTooEarly = true
	}
	if h.auditReader != nil {
		from, to, fromStr, toStr := certificateAuditRange(r)
		data.AuditFrom = fromStr
		data.AuditTo = toStr
		data.AuditZone = auditZoneLabel(time.Now())
		events, auditErr := h.auditReader.ListByResource(r.Context(), card.Certificate.OrgID,
			"certificate", certificateID.String(), from, to, 1000)
		if auditErr != nil {
			h.logError(r, "list certificate audit", auditErr)
		} else {
			lang := i18n.FromRequest(r)
			names := make(map[uuid.UUID]string)
			for _, event := range events {
				actionLabel := auditActionLabel(lang, event.Action)
				created := event.CreatedAt.Time.In(time.Local)
				ip := "—"
				if event.Ip != nil {
					ip = event.Ip.Unmap().String()
				}
				data.Audit = append(data.Audit, certificateAuditView{
					CreatedAt:   created,
					CreatedDate: created.Format("2006-01-02"),
					CreatedTime: created.Format("15:04"),
					ActionLabel: actionLabel,
					ActorLabel:  h.auditActorLabel(r, lang, event.ActorType, event.ActorID, names),
					IP:          ip,
					Details:     string(event.Details),
				})
			}
		}
	}
	if data.Imported {
		teams, teamsErr := h.teams.List(r.Context(), card.Certificate.OrgID, pageLimit, 0)
		if teamsErr != nil {
			h.logError(r, "list certificate move teams", teamsErr)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		for _, team := range teams {
			data.MoveTeams = append(data.MoveTeams, teamOption{
				ID:      team.ID,
				OrgID:   team.OrgID,
				OrgName: team.Name,
				Name:    team.Name,
				Label:   team.Name,
			})
		}
	}
	if card.Certificate.NotBefore.Valid {
		notBefore := card.Certificate.NotBefore.Time.UTC()
		data.NotBefore = &notBefore
	}
	if card.Certificate.NotAfter.Valid {
		notAfter := card.Certificate.NotAfter.Time.UTC()
		data.NotAfter = &notAfter
	}
	if card.Certificate.NextRenewalAt.Valid {
		nextRenewal := card.Certificate.NextRenewalAt.Time.UTC()
		data.NextRenewalAt = &nextRenewal
	}
	if card.Certificate.AriWindowStart.Valid {
		windowStart := card.Certificate.AriWindowStart.Time.UTC()
		data.ARIWindowStart = &windowStart
	}
	if card.Certificate.AriWindowEnd.Valid {
		windowEnd := card.Certificate.AriWindowEnd.Time.UTC()
		data.ARIWindowEnd = &windowEnd
	}
	switch {
	case data.ARIWindowStart != nil && data.ARIWindowEnd != nil:
		data.ARISource = "ari"
	case card.Certificate.AriCheckedAt.Valid:
		// ARI запрашивали, но окна нет: используется not_after - lifetime/3.
		data.ARISource = "fallback"
	}
	if card.Certificate.RevokedAt.Valid {
		revokedAt := card.Certificate.RevokedAt.Time.UTC()
		data.RevokedAt = &revokedAt
	}
	for _, version := range versions {
		data.Versions = append(data.Versions, certificateVersionView{
			ID:        version.ID,
			CreatedAt: version.CreatedAt.Time.UTC(),
			Current:   version.IsCurrent,
		})
		if version.IsCurrent {
			data.WindowsThumbprint = windowsThumbprint(version.CertPem)
		}
	}
	if h.deployments != nil {
		deployments, err := h.deployments.ListByCertificate(r.Context(), certificateID)
		if err != nil {
			h.logError(r, "list certificate deployments", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		for _, item := range deployments {
			data.Deployments = append(data.Deployments, deploymentRow(item))
		}
	}

	message := ""
	if messageKey != "" {
		message = i18n.T(i18n.FromRequest(r), messageKey)
	}
	h.render(w, r, status, "certificate", data, message)
}

// auditActionLabel возвращает читаемое действие аудита с fallback на код.
func auditActionLabel(lang i18n.Lang, action string) string {
	key := "audit.action." + action
	label := i18n.T(lang, key)
	if label == key {
		return action
	}
	return label
}

// certificateAuditRange разбирает даты аудита; по умолчанию — последний месяц.
func certificateAuditRange(r *http.Request) (from, to time.Time, fromStr, toStr string) {
	return dateRange(r, "audit_from", "audit_to")
}

// dateRange разбирает даты; по умолчанию — последний месяц.
func dateRange(r *http.Request, fromKey, toKey string) (from, to time.Time, fromStr, toStr string) {
	now := time.Now().In(time.Local)
	toDate := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	fromDate := toDate.AddDate(0, -1, 0)

	if raw := strings.TrimSpace(r.URL.Query().Get(fromKey)); raw != "" {
		if parsed, err := time.ParseInLocation("2006-01-02", raw, time.Local); err == nil {
			fromDate = parsed
		}
	}
	if raw := strings.TrimSpace(r.URL.Query().Get(toKey)); raw != "" {
		if parsed, err := time.ParseInLocation("2006-01-02", raw, time.Local); err == nil {
			toDate = parsed
		}
	}
	if fromDate.After(toDate) {
		fromDate, toDate = toDate, fromDate
	}
	return fromDate.UTC(), toDate.AddDate(0, 0, 1).UTC(),
		fromDate.Format("2006-01-02"), toDate.Format("2006-01-02")
}

// localDateTime форматирует время в часовом поясе хоста с явным GMT-смещением.
func localDateTime(at time.Time) string {
	if at.IsZero() {
		return "—"
	}
	return at.In(time.Local).Format("2006-01-02 15:04") + " " + auditZoneLabel(at)
}

// auditZoneLabel возвращает смещение текущего часового пояса в формате GMT±X.
func auditZoneLabel(at time.Time) string {
	_, offset := at.In(time.Local).Zone()
	sign := "+"
	if offset < 0 {
		sign = "-"
		offset = -offset
	}
	hours := offset / 3600
	minutes := (offset % 3600) / 60
	if minutes == 0 {
		return fmt.Sprintf("GMT%s%d", sign, hours)
	}
	return fmt.Sprintf("GMT%s%d:%02d", sign, hours, minutes)
}

// auditActorLabel превращает actor_id в имя пользователя или системную подпись.
func (h *Handler) auditActorLabel(r *http.Request, lang i18n.Lang, actorType, actorID string, names map[uuid.UUID]string) string {
	switch actorType {
	case "user", "oidc":
		raw := strings.TrimPrefix(actorID, "user:")
		id, err := uuid.Parse(raw)
		if err != nil {
			return actorID
		}
		if name, ok := names[id]; ok {
			return name
		}
		if user, err := h.users.GetByID(r.Context(), id); err == nil {
			name := strings.TrimSpace(user.DisplayName)
			if name == "" {
				name = strings.TrimSpace(user.Email)
			}
			if name == "" {
				name = id.String()
			}
			names[id] = name
			return name
		}
		return raw
	case "system", "cms":
		return i18n.T(lang, "audit.actor.system")
	default:
		if actorID != "" {
			return actorID
		}
		return actorType
	}
}

// certificateFormData загружает организации, команды, issuer'ы выбранной
// организации и DNS-учётки для формы выпуска.
func (h *Handler) certificateFormData(r *http.Request, selectedOrgID uuid.UUID) (certificateNewData, error) {
	orgs, err := h.orgs.List(r.Context(), pageLimit, 0)
	if err != nil {
		return certificateNewData{}, fmt.Errorf("list organizations: %w", err)
	}
	orgs = h.filterOrganizations(r, orgs)

	data := certificateNewData{
		Organizations: make([]organizationView, 0, len(orgs)),
		Teams:         make([]teamOption, 0),
		Issuers:       make([]certificates.IssuerInfo, 0),
		Issuer:        "letsencrypt",
		KeyAlgorithm:  "ec256",
	}
	if selectedOrgID == uuid.Nil && len(orgs) > 0 {
		selectedOrgID = orgs[0].ID
	}
	data.OrgID = selectedOrgID.String()
	accountGroups := make(map[string][]accountOption)
	accountGroupOrder := make([]string, 0)
	scope := h.requestScope(r)
	for _, org := range orgs {
		data.Organizations = append(data.Organizations, organizationView{
			ID:        org.ID,
			Name:      org.Name,
			Slug:      org.Slug,
			CreatedAt: org.CreatedAt.Time.UTC(),
		})

		teams, err := h.teams.List(r.Context(), org.ID, pageLimit, 0)
		if err != nil {
			return certificateNewData{}, fmt.Errorf("list teams for %s: %w", org.ID, err)
		}
		group := teamGroup{OrgName: org.Name}
		for _, team := range teams {
			if scope != nil && !scope.canTeamsInOrg(org.ID) && !scope.canTeam(team.ID) {
				continue
			}
			option := teamOption{
				ID:      team.ID,
				OrgID:   org.ID,
				OrgName: org.Name,
				Name:    team.Name,
				Label:   org.Name + " / " + team.Name,
			}
			data.Teams = append(data.Teams, option)
			group.Teams = append(group.Teams, option)
		}
		if len(group.Teams) > 0 {
			data.TeamGroups = append(data.TeamGroups, group)
		}
		if h.domains != nil {
			domains, domainErr := h.domains.List(r.Context(), org.ID)
			if domainErr != nil {
				return certificateNewData{}, fmt.Errorf("list domains for %s: %w", org.ID, domainErr)
			}
			for _, domain := range domains {
				teamID := uuid.Nil
				if domain.TeamID.Valid {
					teamID = uuid.UUID(domain.TeamID.Bytes)
				}
				data.DomainHints = append(data.DomainHints, domainHint{TeamID: teamID, Pattern: domain.Pattern})
			}
		}

		if org.ID == selectedOrgID {
			infos, err := h.certs.ListIssuerInfos(r.Context(), org.ID)
			if err != nil {
				return certificateNewData{}, fmt.Errorf("list issuers for %s: %w", org.ID, err)
			}
			data.Issuers = infos
			if len(infos) > 0 && !hasIssuer(infos, data.Issuer) {
				data.Issuer = infos[0].Name
			}
		}

		if h.dns == nil || !h.hasOrgPermission(r, org.ID, rbac.PermDNSAccountManage) {
			continue
		}
		accounts, err := h.dns.List(r.Context(), org.ID)
		if err != nil {
			return certificateNewData{}, fmt.Errorf("list dns accounts for %s: %w", org.ID, err)
		}
		for _, account := range accounts {
			title := h.providerTitle(account.ProviderType)
			if _, ok := accountGroups[title]; !ok {
				accountGroupOrder = append(accountGroupOrder, title)
			}
			accountGroups[title] = append(accountGroups[title], accountOption{
				ID:            account.ID.String(),
				Label:         org.Name + " / " + account.Name + " (" + account.Username + ")",
				ProviderTitle: title,
			})
		}
	}
	for _, title := range accountGroupOrder {
		data.DNSAccountGroups = append(data.DNSAccountGroups, accountGroup{
			ProviderTitle: title,
			Accounts:      accountGroups[title],
		})
	}
	byTeam := make(map[uuid.UUID][]string)
	orgWide := make([]string, 0)
	for _, hint := range data.DomainHints {
		if hint.TeamID == uuid.Nil {
			orgWide = append(orgWide, hint.Pattern)
			continue
		}
		byTeam[hint.TeamID] = append(byTeam[hint.TeamID], hint.Pattern)
	}
	for _, group := range data.TeamGroups {
		for _, team := range group.Teams {
			patterns := append([]string(nil), byTeam[team.ID]...)
			patterns = append(patterns, orgWide...)
			if len(patterns) > 0 {
				data.TeamDomains = append(data.TeamDomains, teamDomainHints{TeamID: team.ID, Patterns: patterns})
			}
		}
	}
	return data, nil
}

// hasIssuer проверяет наличие issuer'а по имени.
func hasIssuer(issuers []certificates.IssuerInfo, name string) bool {
	for _, issuer := range issuers {
		if issuer.Name == name {
			return true
		}
	}
	return false
}

// certificateIDFromPath разбирает certID из пути.
func certificateIDFromPath(r *http.Request) (uuid.UUID, error) {
	id, err := uuid.Parse(chi.URLParam(r, "certID"))
	if err != nil {
		return uuid.Nil, domain.Validation(domain.FieldError{
			Field:   "certID",
			Message: "certID must be a valid UUID",
		})
	}
	return id, nil
}

// windowsThumbprint возвращает SHA-1 отпечаток DER-сертификата в формате,
// который Windows показывает в атрибуте «Отпечаток» (uppercase hex).
func windowsThumbprint(certPEM string) string {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	sum := sha1.Sum(certificate.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// splitDomainList разбирает домены из textarea: запятые, пробелы, переводы строк.
func splitDomainList(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', ';', ' ', '\t', '\r', '\n':
			return true
		default:
			return false
		}
	})
	domains := make([]string, 0, len(fields))
	for _, field := range fields {
		if value := strings.TrimSpace(field); value != "" {
			domains = append(domains, value)
		}
	}
	return domains
}

// formErrorKey переводит доменную ошибку в ключ сообщения формы.
func formErrorKey(err error) string {
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) {
		return "error.internal"
	}
	switch domainErr.Code {
	case "domain_not_assigned":
		return "error.domain_not_assigned"
	case "team_not_found":
		return "error.team_not_found"
	case "issuer_not_found":
		return "error.issuer_not_found"
	case "dns_account_conflict":
		return "error.dns_account_conflict"
	case "dns_account_missing":
		return "error.dns_account_missing"
	case "idempotency_conflict", "conflict":
		return "error.conflict"
	case "invalid_certificate":
		return "error.invalid_certificate"
	case "certificate_expired":
		return "error.certificate_expired"
	case "certificate_exists":
		return "error.certificate_exists"
	case "certificate_already_revoked":
		return "error.already_revoked"
	case "certificate_not_deletable":
		return "error.certificate_not_deletable"
	case "certificate_version_not_found":
		return "error.certificate_no_version"
	case "certificate_revoked":
		return "error.certificate_revoked"
	case "certificate_not_movable":
		return "error.certificate_not_movable"
	case "certificate_not_revocable":
		return "error.not_revocable"
	case "invalid_password":
		return "error.invalid_password"
	case "deployment_not_found":
		return "error.deployment_not_found"
	case "deployment_not_push":
		return "error.deployment_not_push"
	case "deployment_disabled":
		return "error.deployment_disabled"
	case "acme_failed":
		return "error.acme_failed"
	default:
		if domainErr.Kind == domain.KindValidation {
			return "error.bad_request"
		}
		return "error.internal"
	}
}

// formErrorMessage переводит доменную ошибку в текст для формы.
func formErrorMessage(r *http.Request, err error) string {
	return i18n.T(i18n.FromRequest(r), formErrorKey(err))
}

// formValue возвращает значение поля multipart- или urlencoded-формы.
func formValue(r *http.Request, key string) string {
	if r.MultipartForm != nil {
		if values := r.MultipartForm.Value[key]; len(values) > 0 {
			return values[0]
		}
		return ""
	}
	return r.PostFormValue(key)
}

// readFormFile читает необязательный файл multipart-формы с ограничением 5 MiB.
func readFormFile(r *http.Request, field string) ([]byte, error) {
	file, _, err := r.FormFile(field)
	if err != nil {
		if errors.Is(err, http.ErrMissingFile) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, maxImportFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxImportFileBytes {
		return nil, fmt.Errorf("file %s is too large", field)
	}
	return data, nil
}

// dnsPreview показывает выбранную учётную запись/провайдера или предупреждение.
func (h *Handler) dnsPreview(r *http.Request, orgID uuid.UUID, domains []string) (account, provider, warning string) {
	if h.dns == nil || len(domains) == 0 {
		return "", "", ""
	}
	lang := i18n.FromRequest(r)
	resolved, err := h.dns.ResolveForDomains(r.Context(), orgID, domains)
	if err != nil {
		var domainErr *domain.Error
		if errors.As(err, &domainErr) {
			switch domainErr.Code {
			case "dns_account_conflict":
				return "", "", i18n.T(lang, "certificate_new.dns_warning")
			case "dns_account_missing":
				return "", "", i18n.T(lang, "error.dns_account_missing")
			}
		}
		return "", "", ""
	}
	source := resolved.Source
	if source == dnsaccounts.SourceEnv {
		source = "env (legacy)"
	}
	return fmt.Sprintf("%s (%s)", resolved.Username, source), h.providerTitle(resolved.ProviderType), ""
}

// orDefault возвращает значение или подстановку.
func orDefault(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}
