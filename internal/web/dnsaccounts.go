package web

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/dnsaccounts"
	"cms/internal/domain"
	"cms/internal/i18n"
	"cms/internal/rbac"
)

// dnsAccountRow — строка таблицы учётных записей.
type dnsAccountRow struct {
	ID            uuid.UUID
	Name          string
	ProviderType  string
	ProviderTitle string
	Username      string
	IsDefault     bool
}

// dnsAccountOrg — учётные записи одной организации.
type dnsAccountOrg struct {
	Org      organizationView
	Accounts []dnsAccountRow
}

// providerOption — тип провайдера для select.
type providerOption struct {
	Type  string
	Title string
}

// dnsAccountsData — данные страницы учётных записей.
type dnsAccountsData struct {
	Groups        []dnsAccountOrg
	Organizations []organizationView
	Providers     []providerOption
	OrgID         string
	ProviderType  string
	Name          string
	Username      string
	IsDefault     bool
}

// accountOption — вариант select учётной записи.
type accountOption struct {
	ID            string
	Label         string
	ProviderTitle string
	Selected      bool
}

// accountGroup — учётные записи одного провайдера для optgroup.
type accountGroup struct {
	ProviderTitle string
	Accounts      []accountOption
}

// domainRowView — строка таблицы доменов.
type domainRowView struct {
	ID        uuid.UUID
	Pattern   string
	AccountID string
	Groups    []accountGroup
}

// domainsData — данные страницы доменов.
type domainsData struct {
	Organizations   []organizationView
	SelectedOrg     uuid.UUID
	SelectedOrgName string
	OrgID           string
	Teams           []teamOption
	Domains         []domainRowView
	AccountGroups   []accountGroup
	HasAccounts     bool
}

// listDNSAccounts показывает учётные записи доступных организаций и форму создания.
func (h *Handler) listDNSAccounts(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	data, err := h.dnsAccountsData(r, scope)
	if err != nil {
		h.logError(r, "load dns accounts", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	h.render(w, r, http.StatusOK, "dns_accounts", data, "")
}

// createDNSAccount создаёт учётную запись из HTML-формы; секрет write-only.
func (h *Handler) createDNSAccount(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	data, err := h.dnsAccountsData(r, scope)
	if err != nil {
		h.logError(r, "load dns accounts", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	data.OrgID = strings.TrimSpace(r.PostFormValue("org_id"))
	data.ProviderType = strings.TrimSpace(r.PostFormValue("provider_type"))
	data.Name = strings.TrimSpace(r.PostFormValue("name"))
	data.Username = strings.TrimSpace(r.PostFormValue("username"))
	data.IsDefault = r.PostFormValue("is_default") != ""

	orgID, err := uuid.Parse(data.OrgID)
	if err != nil {
		data.OrgID = ""
		h.render(w, r, http.StatusBadRequest, "dns_accounts", data,
			i18n.T(i18n.FromRequest(r), "error.organization_required"))
		return
	}
	if !scope.allows(orgID) {
		h.renderError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	if !h.requireOrgPermission(w, r, orgID, rbac.PermDNSAccountManage) {
		return
	}

	account, err := h.dns.Create(r.Context(), dnsaccounts.CreateRequest{
		OrgID:        orgID,
		ProviderType: data.ProviderType,
		Name:         data.Name,
		Username:     data.Username,
		Secret:       r.PostFormValue("secret"),
		IsDefault:    data.IsDefault,
	})
	if err != nil {
		h.render(w, r, http.StatusBadRequest, "dns_accounts", data, dnsFormError(i18n.FromRequest(r), err))
		return
	}

	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      h.actorID(r),
		Action:       "dns_account.created",
		ResourceType: "dns_account",
		ResourceID:   account.ID.String(),
		Details: map[string]any{
			"name":          account.Name,
			"provider_type": account.ProviderType,
			"username":      account.Username,
			"is_default":    account.IsDefault,
		},
	})
	http.Redirect(w, r, "/settings/pki/accounts", http.StatusSeeOther)
}

// updateDNSAccount изменяет учётную запись; пустой секрет сохраняет текущий.
func (h *Handler) updateDNSAccount(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	orgID, accountID, ok := h.dnsAccountIDs(w, r, scope)
	if !ok {
		return
	}
	if !h.requireOrgPermission(w, r, orgID, rbac.PermDNSAccountManage) {
		return
	}
	data, err := h.dnsAccountsData(r, scope)
	if err != nil {
		h.logError(r, "load dns accounts", err)
		h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	isDefault := r.PostFormValue("is_default") != ""
	account, err := h.dns.Update(r.Context(), dnsaccounts.UpdateRequest{
		OrgID:        orgID,
		ID:           accountID,
		ProviderType: strings.TrimSpace(r.PostFormValue("provider_type")),
		Name:         strings.TrimSpace(r.PostFormValue("name")),
		Username:     strings.TrimSpace(r.PostFormValue("username")),
		Secret:       r.PostFormValue("secret"),
		IsDefault:    &isDefault,
	})
	if err != nil {
		h.render(w, r, http.StatusBadRequest, "dns_accounts", data, dnsFormError(i18n.FromRequest(r), err))
		return
	}

	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      h.actorID(r),
		Action:       "dns_account.updated",
		ResourceType: "dns_account",
		ResourceID:   account.ID.String(),
		Details: map[string]any{
			"name":           account.Name,
			"provider_type":  account.ProviderType,
			"username":       account.Username,
			"is_default":     account.IsDefault,
			"secret_changed": strings.TrimSpace(r.PostFormValue("secret")) != "",
		},
	})
	http.Redirect(w, r, "/settings/pki/accounts", http.StatusSeeOther)
}

// setDefaultDNSAccount делает учётную запись default.
func (h *Handler) setDefaultDNSAccount(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	orgID, accountID, ok := h.dnsAccountIDs(w, r, scope)
	if !ok {
		return
	}
	if !h.requireOrgPermission(w, r, orgID, rbac.PermDNSAccountManage) {
		return
	}
	if err := h.dns.SetDefault(r.Context(), orgID, accountID); err != nil {
		h.logError(r, "set default dns account", err)
		h.renderError(w, r, http.StatusBadRequest, "error.dns_account_update")
		return
	}
	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      h.actorID(r),
		Action:       "dns_account.updated",
		ResourceType: "dns_account",
		ResourceID:   accountID.String(),
		Details:      map[string]any{"is_default": true},
	})
	http.Redirect(w, r, "/settings/pki/accounts", http.StatusSeeOther)
}

// deleteDNSAccount удаляет учётную запись.
func (h *Handler) deleteDNSAccount(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	orgID, accountID, ok := h.dnsAccountIDs(w, r, scope)
	if !ok {
		return
	}
	if !h.requireOrgPermission(w, r, orgID, rbac.PermDNSAccountManage) {
		return
	}
	if err := h.dns.Delete(r.Context(), orgID, accountID); err != nil {
		h.logError(r, "delete dns account", err)
		h.renderError(w, r, http.StatusBadRequest, "error.dns_account_update")
		return
	}
	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      h.actorID(r),
		Action:       "dns_account.deleted",
		ResourceType: "dns_account",
		ResourceID:   accountID.String(),
	})
	http.Redirect(w, r, "/settings/pki/accounts", http.StatusSeeOther)
}

// dnsAccountIDs разбирает org_id и id учётной записи и проверяет права.
func (h *Handler) dnsAccountIDs(w http.ResponseWriter, r *http.Request, scope orgScope) (uuid.UUID, uuid.UUID, bool) {
	orgID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("org_id")))
	if err != nil {
		h.renderError(w, r, http.StatusBadRequest, "error.organization_required")
		return uuid.Nil, uuid.Nil, false
	}
	if !scope.allows(orgID) {
		h.renderError(w, r, http.StatusForbidden, "error.forbidden")
		return uuid.Nil, uuid.Nil, false
	}
	accountID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.dns_account_not_found")
		return uuid.Nil, uuid.Nil, false
	}
	return orgID, accountID, true
}

// dnsAccountsData загружает доступные организации, провайдеров и их учётные записи.
func (h *Handler) dnsAccountsData(r *http.Request, scope orgScope) (dnsAccountsData, error) {
	data := dnsAccountsData{
		Organizations: scope.Organizations,
		Groups:        make([]dnsAccountOrg, 0, len(scope.Organizations)),
		OrgID:         scope.Selected.ID.String(),
	}
	if h.providers != nil {
		for _, provider := range h.providers.List() {
			data.Providers = append(data.Providers, providerOption{Type: provider.Type(), Title: provider.Title()})
		}
	}
	for _, view := range scope.Organizations {
		accounts, err := h.dns.List(r.Context(), view.ID)
		if err != nil {
			return dnsAccountsData{}, fmt.Errorf("list dns accounts: %w", err)
		}
		group := dnsAccountOrg{Org: view, Accounts: make([]dnsAccountRow, 0, len(accounts))}
		for _, account := range accounts {
			group.Accounts = append(group.Accounts, dnsAccountRow{
				ID:            account.ID,
				Name:          account.Name,
				ProviderType:  account.ProviderType,
				ProviderTitle: h.providerTitle(account.ProviderType),
				Username:      account.Username,
				IsDefault:     account.IsDefault,
			})
		}
		data.Groups = append(data.Groups, group)
	}
	return data, nil
}

// listDomains показывает домены организации, форму создания и выбор учётной записи.
func (h *Handler) listDomains(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	data, err := h.domainsData(r, scope)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrValidation):
			h.renderError(w, r, http.StatusBadRequest, "error.bad_request")
		case errors.Is(err, domain.ErrNotFound):
			h.renderError(w, r, http.StatusNotFound, "error.organization_not_found")
		default:
			h.logError(r, "load domains", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
		}
		return
	}
	h.render(w, r, http.StatusOK, "domains", data, "")
}

// createDomain создаёт домен из HTML-формы.
func (h *Handler) createDomain(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	orgID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("org_id")))
	if err != nil {
		h.renderError(w, r, http.StatusBadRequest, "error.organization_required")
		return
	}
	if !scope.allows(orgID) {
		h.renderError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	if !h.requireOrgPermission(w, r, orgID, rbac.PermDomainManage) {
		return
	}
	teamID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("team_id")))
	if err != nil {
		h.renderError(w, r, http.StatusBadRequest, "error.team_required")
		return
	}
	pattern := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.PostFormValue("pattern")), "."))
	if pattern == "" {
		h.renderError(w, r, http.StatusBadRequest, "error.domains_required")
		return
	}

	var accountID *uuid.UUID
	if raw := strings.TrimSpace(r.PostFormValue("account_id")); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			h.renderError(w, r, http.StatusBadRequest, "error.bad_request")
			return
		}
		if _, err := h.dns.Get(r.Context(), orgID, parsed); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				h.renderError(w, r, http.StatusNotFound, "error.dns_account_not_found")
				return
			}
			h.logError(r, "load dns account", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		accountID = &parsed
	}

	domainRow, err := h.domains.Create(r.Context(), orgID, teamID, pattern, accountID)
	if err != nil {
		h.logError(r, "create domain", err)
		switch {
		case errors.Is(err, domain.ErrNotFound):
			h.renderError(w, r, http.StatusNotFound, "error.team_not_found")
		case errors.Is(err, domain.ErrConflict):
			h.renderError(w, r, http.StatusConflict, "error.conflict")
		default:
			h.renderError(w, r, http.StatusBadRequest, "error.bad_request")
		}
		return
	}
	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      h.actorID(r),
		Action:       "domain.created",
		ResourceType: "domain",
		ResourceID:   domainRow.ID.String(),
		Details:      map[string]any{"pattern": domainRow.Pattern, "account_id": accountIDString(accountID)},
	})
	http.Redirect(w, r, "/settings/pki/domains?org="+orgID.String(), http.StatusSeeOther)
}

// assignDomainAccount привязывает учётную запись к домену из формы.
func (h *Handler) assignDomainAccount(w http.ResponseWriter, r *http.Request) {
	scope, ok := h.orgScope(w, r)
	if !ok {
		return
	}
	orgID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("org_id")))
	if err != nil {
		h.renderError(w, r, http.StatusBadRequest, "error.organization_required")
		return
	}
	if !scope.allows(orgID) {
		h.renderError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	if !h.requireOrgPermission(w, r, orgID, rbac.PermDomainManage) {
		return
	}
	domainID, err := uuid.Parse(strings.TrimSpace(r.PostFormValue("domain_id")))
	if err != nil {
		h.renderError(w, r, http.StatusNotFound, "error.domain_not_found")
		return
	}

	var accountID *uuid.UUID
	if raw := strings.TrimSpace(r.PostFormValue("account_id")); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			h.renderError(w, r, http.StatusBadRequest, "error.bad_request")
			return
		}
		if _, err := h.dns.Get(r.Context(), orgID, parsed); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				h.renderError(w, r, http.StatusNotFound, "error.dns_account_not_found")
				return
			}
			h.logError(r, "load dns account", err)
			h.renderError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		accountID = &parsed
	}

	domainRow, err := h.domains.SetAccount(r.Context(), orgID, domainID, accountID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			h.renderError(w, r, http.StatusNotFound, "error.domain_not_found")
			return
		}
		h.logError(r, "assign domain account", err)
		h.renderError(w, r, http.StatusBadRequest, "error.domain_account_update")
		return
	}

	h.writeAudit(r, audit.Event{
		OrgID:        &orgID,
		ActorType:    "user",
		ActorID:      h.actorID(r),
		Action:       "domain.account_assigned",
		ResourceType: "domain",
		ResourceID:   domainRow.ID.String(),
		Details:      map[string]any{"pattern": domainRow.Pattern, "account_id": accountIDString(accountID)},
	})
	http.Redirect(w, r, "/settings/pki/domains?org="+orgID.String(), http.StatusSeeOther)
}

// domainsData загружает домены, команды и учётные записи выбранной организации.
func (h *Handler) domainsData(r *http.Request, scope orgScope) (domainsData, error) {
	data := domainsData{Organizations: scope.Organizations}
	if len(scope.Organizations) == 0 {
		return data, nil
	}

	selected := scope.Selected
	if requested := strings.TrimSpace(r.URL.Query().Get("org")); requested != "" {
		parsed, err := uuid.Parse(requested)
		if err != nil {
			return domainsData{}, domain.Validation(domain.FieldError{Field: "org", Message: "org must be a valid UUID"})
		}
		if !scope.allows(parsed) {
			return domainsData{}, domain.NotFound("organization_not_found", "organization not found")
		}
		for _, org := range scope.Organizations {
			if org.ID == parsed {
				selected = org
				break
			}
		}
	}
	data.SelectedOrg = selected.ID
	data.SelectedOrgName = selected.Name
	data.OrgID = selected.ID.String()

	teams, err := h.teams.List(r.Context(), selected.ID, pageLimit, 0)
	if err != nil {
		return domainsData{}, fmt.Errorf("list teams: %w", err)
	}
	for _, team := range teams {
		data.Teams = append(data.Teams, teamOption{ID: team.ID, Label: team.Name})
	}

	accounts, err := h.dns.List(r.Context(), selected.ID)
	if err != nil {
		return domainsData{}, fmt.Errorf("list dns accounts: %w", err)
	}
	data.HasAccounts = len(accounts) > 0
	data.AccountGroups = h.accountGroups(accounts, nil)

	domains, err := h.domains.List(r.Context(), selected.ID)
	if err != nil {
		return domainsData{}, fmt.Errorf("list domains: %w", err)
	}
	data.Domains = make([]domainRowView, 0, len(domains))
	for _, domainRow := range domains {
		var selected *uuid.UUID
		if domainRow.AccountID.Valid {
			id := uuid.UUID(domainRow.AccountID.Bytes)
			selected = &id
		}
		row := domainRowView{ID: domainRow.ID, Pattern: domainRow.Pattern, Groups: h.accountGroups(accounts, selected)}
		if selected != nil {
			row.AccountID = selected.String()
		}
		data.Domains = append(data.Domains, row)
	}
	return data, nil
}

// accountGroups группирует учётные записи по провайдеру для optgroup.
func (h *Handler) accountGroups(accounts []dnsaccounts.Account, selected *uuid.UUID) []accountGroup {
	byTitle := make(map[string][]accountOption)
	order := make([]string, 0)
	for _, account := range accounts {
		title := h.providerTitle(account.ProviderType)
		if _, ok := byTitle[title]; !ok {
			order = append(order, title)
		}
		option := accountOption{
			ID:            account.ID.String(),
			Label:         account.Name + " (" + account.Username + ")",
			ProviderTitle: title,
		}
		if selected != nil && *selected == account.ID {
			option.Selected = true
		}
		byTitle[title] = append(byTitle[title], option)
	}
	out := make([]accountGroup, 0, len(order))
	for _, title := range order {
		out = append(out, accountGroup{ProviderTitle: title, Accounts: byTitle[title]})
	}
	return out
}

// providerTitle возвращает название типа провайдера.
func (h *Handler) providerTitle(providerType string) string {
	if h.providers != nil {
		if provider, err := h.providers.Get(providerType); err == nil {
			return provider.Title()
		}
	}
	return providerType
}

// actorID возвращает идентификатор текущего пользователя для аудита.
func (h *Handler) actorID(r *http.Request) string {
	user, _ := userFromContext(r.Context())
	if user == nil {
		return "cms"
	}
	return "user:" + user.ID.String()
}

// dnsFormError переводит доменную ошибку в текст формы без секрета.
func dnsFormError(lang i18n.Lang, err error) string {
	var domainErr *domain.Error
	if !errors.As(err, &domainErr) {
		return i18n.T(lang, "error.internal")
	}
	switch domainErr.Code {
	case "dns_account_conflict":
		return i18n.T(lang, "error.dns_account_conflict")
	case "dns_account_not_found":
		return i18n.T(lang, "error.dns_account_not_found")
	case "dns_provider_unknown":
		return i18n.T(lang, "error.dns_provider_unknown")
	default:
		if domainErr.Kind == domain.KindValidation {
			for _, field := range domainErr.Fields {
				if field.Field == "secret" {
					return i18n.T(lang, "error.secret_required")
				}
			}
			return i18n.T(lang, "error.bad_request")
		}
		return i18n.T(lang, "error.internal")
	}
}

// accountIDString возвращает id учётной записи или nil для аудита.
func accountIDString(id *uuid.UUID) any {
	if id == nil {
		return nil
	}
	return id.String()
}
