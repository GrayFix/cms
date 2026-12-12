package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"cms/internal/auth"
	"cms/internal/dnsaccounts"
	"cms/internal/domain"
	"cms/internal/rbac"
	"cms/internal/store"
)

// DNSAccountService — операции с учётными записями DNS-провайдеров.
type DNSAccountService interface {
	Create(ctx context.Context, req dnsaccounts.CreateRequest) (dnsaccounts.Account, error)
	List(ctx context.Context, orgID uuid.UUID) ([]dnsaccounts.Account, error)
	Get(ctx context.Context, orgID, id uuid.UUID) (dnsaccounts.Account, error)
	Update(ctx context.Context, req dnsaccounts.UpdateRequest) (dnsaccounts.Account, error)
	Delete(ctx context.Context, orgID, id uuid.UUID) error
	SetDefault(ctx context.Context, orgID, id uuid.UUID) error
}

// DomainService — операции с доменами, необходимые HTTP-слою.
type DomainService interface {
	List(ctx context.Context, orgID uuid.UUID) ([]store.Domain, error)
	Get(ctx context.Context, orgID, id uuid.UUID) (store.Domain, error)
	Create(ctx context.Context, orgID, teamID uuid.UUID, pattern string, accountID *uuid.UUID) (store.Domain, error)
	SetAccount(ctx context.Context, orgID, id uuid.UUID, accountID *uuid.UUID) (store.Domain, error)
}

// dnsAccountRequest — тело создания и обновления учётной записи.
type dnsAccountRequest struct {
	Name         string `json:"name"`
	ProviderType string `json:"provider_type,omitempty"`
	Username     string `json:"username"`
	Secret       string `json:"secret,omitempty"`
	IsDefault    *bool  `json:"is_default,omitempty"`
}

// dnsAccountResponse — метаданные учётной записи без секрета.
type dnsAccountResponse struct {
	ID           uuid.UUID `json:"id"`
	ProviderType string    `json:"provider_type"`
	Name         string    `json:"name"`
	Username     string    `json:"username"`
	IsDefault    bool      `json:"is_default"`
}

// dnsAccountListResponse — список учётных записей.
type dnsAccountListResponse struct {
	Items []dnsAccountResponse `json:"items"`
}

// dnsProviderFieldResponse — поле провайдера для UI/API.
type dnsProviderFieldResponse struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Secret   bool   `json:"secret"`
	Required bool   `json:"required"`
}

// dnsProviderResponse — тип DNS-провайдера.
type dnsProviderResponse struct {
	Type   string                     `json:"type"`
	Title  string                     `json:"title"`
	Fields []dnsProviderFieldResponse `json:"fields"`
}

// dnsProviderListResponse — список типов провайдеров.
type dnsProviderListResponse struct {
	Items []dnsProviderResponse `json:"items"`
}

// domainResponse — доменный шаблон и привязанная учётная запись.
type domainResponse struct {
	ID        uuid.UUID  `json:"id"`
	OrgID     uuid.UUID  `json:"org_id"`
	TeamID    *uuid.UUID `json:"team_id,omitempty"`
	Pattern   string     `json:"pattern"`
	AccountID *uuid.UUID `json:"account_id"`
	CreatedAt time.Time  `json:"created_at"`
}

// domainListResponse — список доменов.
type domainListResponse struct {
	Items []domainResponse `json:"items"`
}

// domainCreateRequest — тело POST /domains.
type domainCreateRequest struct {
	Pattern   string     `json:"pattern"`
	TeamID    uuid.UUID  `json:"team_id"`
	AccountID *uuid.UUID `json:"account_id,omitempty"`
}

// domainAccountRequest — тело PATCH /domains/{id}.
type domainAccountRequest struct {
	AccountID *uuid.UUID `json:"account_id"`
}

// listDNSProviders возвращает типы DNS-провайдеров и их поля.
func (h *apiHandlers) listDNSProviders(w http.ResponseWriter, r *http.Request) {
	providers := h.providers.List()
	items := make([]dnsProviderResponse, 0, len(providers))
	for _, provider := range providers {
		fields := make([]dnsProviderFieldResponse, 0, len(provider.Fields()))
		for _, field := range provider.Fields() {
			fields = append(fields, dnsProviderFieldResponse{
				Key: field.Key, Label: field.Label, Secret: field.Secret, Required: field.Required,
			})
		}
		items = append(items, dnsProviderResponse{
			Type: provider.Type(), Title: provider.Title(), Fields: fields,
		})
	}
	writeJSON(w, r, http.StatusOK, dnsProviderListResponse{Items: items})
}

// listDNSAccounts возвращает учётные записи организации без секретов.
func (h *apiHandlers) listDNSAccounts(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	accounts, err := h.dns.List(r.Context(), principal.OrgID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	items := make([]dnsAccountResponse, 0, len(accounts))
	for _, account := range accounts {
		items = append(items, dnsAccountToResponse(account))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, dnsAccountListResponse{Items: items})
}

// createDNSAccount создаёт учётную запись. Секрет write-only.
func (h *apiHandlers) createDNSAccount(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	var req dnsAccountRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	isDefault := req.IsDefault != nil && *req.IsDefault
	account, err := h.dns.Create(r.Context(), dnsaccounts.CreateRequest{
		OrgID:        principal.OrgID,
		ProviderType: req.ProviderType,
		Name:         req.Name,
		Username:     req.Username,
		Secret:       req.Secret,
		IsDefault:    isDefault,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	h.record(r, principal.OrgID, "dns_account.created", "dns_account", account.ID.String(), map[string]any{
		"name":          account.Name,
		"provider_type": account.ProviderType,
		"username":      account.Username,
		"is_default":    account.IsDefault,
	})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusCreated, dnsAccountToResponse(account))
}

// getDNSAccount возвращает метаданные учётной записи организации.
func (h *apiHandlers) getDNSAccount(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	accountID, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}

	account, err := h.dns.Get(r.Context(), principal.OrgID, accountID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, dnsAccountToResponse(account))
}

// updateDNSAccount обновляет учётную запись; пустой секрет не меняет сохранённый.
func (h *apiHandlers) updateDNSAccount(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	accountID, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}

	var req dnsAccountRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	account, err := h.dns.Update(r.Context(), dnsaccounts.UpdateRequest{
		OrgID:        principal.OrgID,
		ID:           accountID,
		ProviderType: req.ProviderType,
		Name:         req.Name,
		Username:     req.Username,
		Secret:       req.Secret,
		IsDefault:    req.IsDefault,
	})
	if err != nil {
		WriteError(w, r, err)
		return
	}

	h.record(r, principal.OrgID, "dns_account.updated", "dns_account", account.ID.String(), map[string]any{
		"name":          account.Name,
		"provider_type": account.ProviderType,
		"username":      account.Username,
		"is_default":    account.IsDefault,
		"secret_set":    req.Secret != "",
	})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, dnsAccountToResponse(account))
}

// deleteDNSAccount удаляет учётную запись организации.
func (h *apiHandlers) deleteDNSAccount(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	accountID, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}

	if err := h.dns.Delete(r.Context(), principal.OrgID, accountID); err != nil {
		WriteError(w, r, err)
		return
	}
	h.record(r, principal.OrgID, "dns_account.deleted", "dns_account", accountID.String(), map[string]any{})
	w.WriteHeader(http.StatusNoContent)
}

// setDefaultDNSAccount делает учётную запись default в рамках организации.
func (h *apiHandlers) setDefaultDNSAccount(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	accountID, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}

	if err := h.dns.SetDefault(r.Context(), principal.OrgID, accountID); err != nil {
		WriteError(w, r, err)
		return
	}
	account, err := h.dns.Get(r.Context(), principal.OrgID, accountID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	h.record(r, principal.OrgID, "dns_account.updated", "dns_account", accountID.String(), map[string]any{
		"name":          account.Name,
		"provider_type": account.ProviderType,
		"is_default":    true,
	})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, dnsAccountToResponse(account))
}

// listDomains возвращает доменные шаблоны организации.
func (h *apiHandlers) listDomains(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	domains, err := h.domains.List(r.Context(), principal.OrgID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	items := make([]domainResponse, 0, len(domains))
	actor, _ := rbacPrincipalFromRequest(r)
	for _, domainRow := range domains {
		if !canReadDomain(actor, domainRow) {
			continue
		}
		items = append(items, domainToResponse(domainRow))
	}
	writeJSON(w, r, http.StatusOK, domainListResponse{Items: items})
}

// createDomain создаёт домен организации с необязательной учётной записью.
func (h *apiHandlers) createDomain(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}

	var req domainCreateRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	pattern := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Pattern), "."))
	if pattern == "" {
		WriteError(w, r, domain.Validation(domain.FieldError{
			Field: "pattern", Message: "pattern is required",
		}))
		return
	}
	if req.TeamID == uuid.Nil {
		WriteError(w, r, domain.Validation(domain.FieldError{
			Field: "team_id", Message: "team_id is required",
		}))
		return
	}
	if req.AccountID != nil {
		if _, err := h.dns.Get(r.Context(), principal.OrgID, *req.AccountID); err != nil {
			WriteError(w, r, err)
			return
		}
	}

	domainRow, err := h.domains.Create(r.Context(), principal.OrgID, req.TeamID, pattern, req.AccountID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	h.record(r, principal.OrgID, "domain.created", "domain", domainRow.ID.String(), map[string]any{
		"pattern":    domainRow.Pattern,
		"account_id": accountIDString(req.AccountID),
	})
	writeJSON(w, r, http.StatusCreated, domainToResponse(domainRow))
}

// assignDomainAccount привязывает учётную запись к домену или очищает привязку.
func (h *apiHandlers) assignDomainAccount(w http.ResponseWriter, r *http.Request) {
	principal, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		WriteError(w, r, domain.ErrUnauthorized)
		return
	}
	domainID, err := uuidFromParam(r, "id", "id")
	if err != nil {
		WriteError(w, r, err)
		return
	}

	var req domainAccountRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		WriteError(w, r, err)
		return
	}
	if req.AccountID != nil {
		if _, err := h.dns.Get(r.Context(), principal.OrgID, *req.AccountID); err != nil {
			WriteError(w, r, err)
			return
		}
	}

	domainRow, err := h.domains.SetAccount(r.Context(), principal.OrgID, domainID, req.AccountID)
	if err != nil {
		WriteError(w, r, err)
		return
	}
	h.record(r, principal.OrgID, "domain.account_assigned", "domain", domainRow.ID.String(), map[string]any{
		"pattern":    domainRow.Pattern,
		"account_id": accountIDString(req.AccountID),
	})
	writeJSON(w, r, http.StatusOK, domainToResponse(domainRow))
}

// dnsAccountToResponse конвертирует учётную запись в ответ API без секрета.
func dnsAccountToResponse(account dnsaccounts.Account) dnsAccountResponse {
	return dnsAccountResponse{
		ID:           account.ID,
		ProviderType: account.ProviderType,
		Name:         account.Name,
		Username:     account.Username,
		IsDefault:    account.IsDefault,
	}
}

// canReadDomain проверяет domain.read с учётом команды домена. Общие домены
// организации (team_id = NULL) доступны ролям организации и PAT, но не
// командным ролям, которые видят только домены своих команд.
func canReadDomain(p rbac.Principal, domainRow store.Domain) bool {
	perms := []rbac.Permission{rbac.PermDomainRead, rbac.PermCertRead}
	for _, perm := range perms {
		if domainRow.TeamID.Valid {
			teamID := uuid.UUID(domainRow.TeamID.Bytes)
			if rbac.Allowed(p, perm, rbac.Resource{OrgID: domainRow.OrgID, TeamID: &teamID}) {
				return true
			}
			continue
		}
		if rbac.Allowed(p, perm, rbac.Resource{OrgID: domainRow.OrgID}) {
			return true
		}
	}
	return false
}

// domainToResponse конвертирует домен в ответ API.
func domainToResponse(domainRow store.Domain) domainResponse {
	response := domainResponse{
		ID:        domainRow.ID,
		OrgID:     domainRow.OrgID,
		Pattern:   domainRow.Pattern,
		CreatedAt: domainRow.CreatedAt.Time.UTC(),
	}
	if domainRow.TeamID.Valid {
		teamID := uuid.UUID(domainRow.TeamID.Bytes)
		response.TeamID = &teamID
	}
	if domainRow.AccountID.Valid {
		accountID := uuid.UUID(domainRow.AccountID.Bytes)
		response.AccountID = &accountID
	}
	return response
}

// accountIDString возвращает id учётной записи или nil для аудита.
func accountIDString(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return id.String()
}
