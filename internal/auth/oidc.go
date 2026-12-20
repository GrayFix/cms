package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"golang.org/x/oauth2"

	"cms/internal/domain"
	"cms/internal/store"
)

// oidcDiscoverySuffix — хвост discovery-URL, который допускается в конфиге.
const oidcDiscoverySuffix = "/.well-known/openid-configuration"

// oidcHTTPTimeout ограничивает запросы к ADFS (discovery, JWKS, token).
const oidcHTTPTimeout = 10 * time.Second

// OIDCConfig — настройки входа через ADFS.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	GroupsClaim  string
}

// OIDCProvider — обнаруженный провайдер и OAuth2-клиент.
type OIDCProvider struct {
	provider           *oidc.Provider
	verifier           *oidc.IDTokenVerifier
	config             oauth2.Config
	client             *http.Client
	endSessionEndpoint string
	groupsClaim        string
}

// OIDCClaims — проверенные claims ID token, необходимые для входа.
type OIDCClaims struct {
	Subject       string
	Email         string
	DisplayName   string
	Groups        []string
	GroupsPresent bool
}

// NormalizeIssuer убирает хвост discovery-документа и завершающий слэш:
// go-oidc сам добавляет /.well-known/openid-configuration.
func NormalizeIssuer(raw string) string {
	issuer := strings.TrimSuffix(strings.TrimSpace(raw), "/")
	issuer = strings.TrimSuffix(issuer, oidcDiscoverySuffix)
	return strings.TrimSuffix(issuer, "/")
}

// NewOIDCProvider выполняет discovery и готовит проверку ID token.
func NewOIDCProvider(ctx context.Context, cfg OIDCConfig) (*OIDCProvider, error) {
	issuer := NormalizeIssuer(cfg.Issuer)
	if issuer == "" {
		return nil, fmt.Errorf("oidc: issuer is required")
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, fmt.Errorf("oidc: client id is required")
	}
	if strings.TrimSpace(cfg.RedirectURL) == "" {
		return nil, fmt.Errorf("oidc: redirect url is required")
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	groupsClaim := strings.TrimSpace(cfg.GroupsClaim)
	if groupsClaim == "" {
		groupsClaim = "groups"
	}

	client := &http.Client{Timeout: oidcHTTPTimeout}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery: %w", err)
	}
	var metadata struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	// Метаданные уже получены при discovery; ошибка разбора не критична.
	_ = provider.Claims(&metadata)

	return &OIDCProvider{
		provider: provider,
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		config: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.RedirectURL,
			Scopes:       scopes,
		},
		client:             client,
		endSessionEndpoint: metadata.EndSessionEndpoint,
		groupsClaim:        groupsClaim,
	}, nil
}

// AuthCodeURL формирует URL авторизации с nonce и PKCE S256.
func (p *OIDCProvider) AuthCodeURL(state, nonce, verifier string) string {
	return p.config.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
}

// Callback обменивает код, проверяет подпись, iss, aud, exp и nonce. Любая
// ошибка проверки оборачивает domain.ErrUnauthorized и не раскрывает детали.
func (p *OIDCProvider) Callback(ctx context.Context, code, verifier, nonce string) (OIDCClaims, error) {
	if code == "" || verifier == "" || nonce == "" {
		return OIDCClaims{}, fmt.Errorf("oidc: incomplete callback: %w", domain.ErrUnauthorized)
	}

	token, err := p.config.Exchange(oidc.ClientContext(ctx, p.client), code, oauth2.VerifierOption(verifier))
	if err != nil {
		return OIDCClaims{}, fmt.Errorf("oidc: exchange code: %w: %w", err, domain.ErrUnauthorized)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return OIDCClaims{}, fmt.Errorf("oidc: id_token is missing: %w", domain.ErrUnauthorized)
	}
	idToken, err := p.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return OIDCClaims{}, fmt.Errorf("oidc: verify id_token: %w: %w", err, domain.ErrUnauthorized)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(nonce)) != 1 {
		return OIDCClaims{}, fmt.Errorf("oidc: nonce mismatch: %w", domain.ErrUnauthorized)
	}
	if strings.TrimSpace(idToken.Subject) == "" {
		return OIDCClaims{}, fmt.Errorf("oidc: subject is missing: %w", domain.ErrUnauthorized)
	}

	var parsed struct {
		Email             string `json:"email"`
		UPN               string `json:"upn"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
		UniqueName        string `json:"unique_name"`
	}
	if err := idToken.Claims(&parsed); err != nil {
		return OIDCClaims{}, fmt.Errorf("oidc: decode claims: %w: %w", err, domain.ErrUnauthorized)
	}
	var raw map[string]any
	if err := idToken.Claims(&raw); err != nil {
		return OIDCClaims{}, fmt.Errorf("oidc: decode claims: %w: %w", err, domain.ErrUnauthorized)
	}
	groups, groupsPresent := claimGroups(raw, p.groupsClaim)
	email := emailFromClaims(parsed.Email, parsed.UPN, parsed.PreferredUsername, parsed.UniqueName)
	if email == "" && token.AccessToken != "" {
		email = p.userInfoEmail(ctx, token.AccessToken)
	}
	return OIDCClaims{
		Subject:       idToken.Subject,
		Email:         email,
		DisplayName:   displayName(email, parsed.Name, parsed.PreferredUsername, parsed.UniqueName),
		Groups:        groups,
		GroupsPresent: groupsPresent,
	}, nil
}

// EndSessionURL возвращает URL RP-initiated logout или пустую строку, если
// провайдер не объявил end_session_endpoint.
func (p *OIDCProvider) EndSessionURL(postLogoutRedirect string) string {
	if p.endSessionEndpoint == "" {
		return ""
	}
	endpoint, err := url.Parse(p.endSessionEndpoint)
	if err != nil {
		return ""
	}
	if postLogoutRedirect != "" {
		query := endpoint.Query()
		query.Set("post_logout_redirect_uri", postLogoutRedirect)
		endpoint.RawQuery = query.Encode()
	}
	return endpoint.String()
}

// postLogoutRedirectURL выводит /login из redirect URL приложения.
func (p *OIDCProvider) postLogoutRedirectURL() string {
	callback, err := url.Parse(p.config.RedirectURL)
	if err != nil || callback.Scheme == "" || callback.Host == "" {
		return ""
	}
	callback.Path = "/login"
	callback.RawQuery = ""
	callback.Fragment = ""
	return callback.String()
}

// userInfoEmail получает email из userinfo endpoint. ADFS может отдавать
// email только там, даже если scope email запрошен.
func (p *OIDCProvider) userInfoEmail(ctx context.Context, accessToken string) string {
	if p.provider == nil || strings.TrimSpace(accessToken) == "" {
		return ""
	}
	info, err := p.provider.UserInfo(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: accessToken}))
	if err != nil {
		return ""
	}
	var claims struct {
		Email             string `json:"email"`
		UPN               string `json:"upn"`
		PreferredUsername string `json:"preferred_username"`
		UniqueName        string `json:"unique_name"`
	}
	if err := info.Claims(&claims); err != nil {
		return ""
	}
	return emailFromClaims(claims.Email, claims.UPN, claims.PreferredUsername, claims.UniqueName)
}

// emailFromClaims выбирает email из стандартного claim или ADFS-аналогов.
// ADFS часто не отдаёт email в ID token, но отдаёт upn/unique_name.
func emailFromClaims(candidates ...string) string {
	for _, candidate := range candidates {
		value := strings.TrimSpace(candidate)
		if value != "" && strings.Contains(value, "@") {
			return value
		}
	}
	return ""
}

// displayName выбирает человекочитаемое имя из claims.
func displayName(email string, candidates ...string) string {
	for _, candidate := range candidates {
		if value := strings.TrimSpace(candidate); value != "" {
			return value
		}
	}
	if local, _, found := strings.Cut(email, "@"); found && local != "" {
		return local
	}
	return email
}

// claimGroups извлекает группы из claims. Второе значение показывает, был ли
// claim вообще: отсутствие claim не должно снимать уже выданные роли.
func claimGroups(raw map[string]any, claim string) ([]string, bool) {
	value, ok := raw[claim]
	if !ok {
		return nil, false
	}
	switch typed := value.(type) {
	case []any:
		groups := make([]string, 0, len(typed))
		for _, item := range typed {
			if name, ok := item.(string); ok {
				if name = strings.TrimSpace(name); name != "" {
					groups = append(groups, name)
				}
			}
		}
		// Массив объектов/чисел не считаем явным списком групп: иначе ошибка
		// настройки ADFS сняла бы все роли.
		if len(typed) > 0 && len(groups) == 0 {
			return nil, false
		}
		return groups, true
	case []string:
		groups := make([]string, 0, len(typed))
		for _, name := range typed {
			if name = strings.TrimSpace(name); name != "" {
				groups = append(groups, name)
			}
		}
		return groups, true
	case string:
		if name := strings.TrimSpace(typed); name != "" {
			return []string{name}, true
		}
		return nil, true
	default:
		return nil, false
	}
}

// OIDCUserStore — пользователи, необходимые входу через OIDC.
type OIDCUserStore interface {
	GetByOIDCSubject(ctx context.Context, subject string) (store.User, error)
	GetByEmail(ctx context.Context, email string) (store.User, error)
	CreateOIDCUser(ctx context.Context, email, displayName, subject string) (store.User, error)
	UpdateOIDCProfile(ctx context.Context, userID uuid.UUID, email, displayName, subject string) (store.User, error)
}

// OIDCService связывает OIDC-провайдера с пользователями CMS.
type OIDCService struct {
	provider *OIDCProvider
	users    OIDCUserStore
	groups   *GroupSyncService
	logger   *slog.Logger
}

// NewOIDCService создаёт сервис входа через OIDC.
func NewOIDCService(provider *OIDCProvider, users OIDCUserStore) *OIDCService {
	return &OIDCService{provider: provider, users: users, logger: slog.Default()}
}

// SetLogger заменяет логгер, которым сервис сообщает об ошибках синхронизации
// профиля. Вызывается при старте, до обработки запросов.
func (s *OIDCService) SetLogger(logger *slog.Logger) {
	if logger != nil {
		s.logger = logger
	}
}

// SetGroupSync подключает синхронизацию групп ADFS. Без него вход работает без
// групповых ролей.
func (s *OIDCService) SetGroupSync(groups *GroupSyncService) {
	s.groups = groups
}

// AuthCodeURL формирует URL авторизации провайдера.
func (s *OIDCService) AuthCodeURL(state, nonce, verifier string) string {
	return s.provider.AuthCodeURL(state, nonce, verifier)
}

// LogoutURL возвращает URL завершения сессии у провайдера.
func (s *OIDCService) LogoutURL() string {
	if s == nil || s.provider == nil {
		return ""
	}
	return s.provider.EndSessionURL(s.provider.postLogoutRedirectURL())
}

// Login проверяет код, находит или создаёт пользователя, синхронизирует
// профиль и групповые членства. Права не выдаются: роли загружаются из членств.
func (s *OIDCService) Login(ctx context.Context, code, verifier, nonce string) (store.User, error) {
	claims, err := s.provider.Callback(ctx, code, verifier, nonce)
	if err != nil {
		return store.User{}, err
	}
	user, err := s.resolve(ctx, claims)
	if err != nil {
		return store.User{}, err
	}
	// Отсутствие claim не снимает роли: иначе ошибка настройки ADFS обнулила
	// бы доступ. Пустой список групп — явное указание снять OIDC-роли.
	if s.groups != nil {
		if err := s.groups.SyncPresent(ctx, user.ID, claims.Groups, claims.GroupsPresent); err != nil {
			return store.User{}, fmt.Errorf("sync oidc groups: %w", err)
		}
	}
	return user, nil
}

// resolve ищет пользователя по subject, затем по email, иначе создаёт нового.
func (s *OIDCService) resolve(ctx context.Context, claims OIDCClaims) (store.User, error) {
	user, err := s.users.GetByOIDCSubject(ctx, claims.Subject)
	switch {
	case err == nil:
		return s.current(ctx, user, claims)
	case !errors.Is(err, domain.ErrNotFound):
		return store.User{}, err
	}

	if claims.Email == "" {
		return store.User{}, fmt.Errorf("oidc: email is required: %w", domain.ErrUnauthorized)
	}
	user, err = s.users.GetByEmail(ctx, claims.Email)
	switch {
	case err == nil:
		return s.current(ctx, user, claims)
	case !errors.Is(err, domain.ErrNotFound):
		return store.User{}, err
	}

	created, err := s.users.CreateOIDCUser(ctx, claims.Email, claims.DisplayName, claims.Subject)
	if err != nil {
		// Параллельный первый вход мог создать этого пользователя раньше.
		if existing, lookupErr := s.users.GetByOIDCSubject(ctx, claims.Subject); lookupErr == nil {
			return existing, nil
		}
		return store.User{}, err
	}
	return created, nil
}

// current проверяет активность и привязку subject, затем синхронизирует профиль.
func (s *OIDCService) current(ctx context.Context, user store.User, claims OIDCClaims) (store.User, error) {
	if !user.IsActive {
		return store.User{}, fmt.Errorf("oidc: user is disabled: %w", domain.ErrForbidden)
	}
	if user.OidcSubject != nil && *user.OidcSubject != claims.Subject {
		return store.User{}, fmt.Errorf("oidc: email is linked to another subject: %w", domain.ErrForbidden)
	}

	email := claims.Email
	if email == "" {
		email = user.Email
	}
	name := claims.DisplayName
	if name == "" {
		name = user.DisplayName
	}
	subject := claims.Subject

	if user.OidcSubject != nil && *user.OidcSubject == subject &&
		strings.EqualFold(user.Email, email) && user.DisplayName == name {
		return user, nil
	}
	updated, err := s.users.UpdateOIDCProfile(ctx, user.ID, email, name, subject)
	if err != nil {
		// Ошибка синхронизации (например, занятый email) не должна запирать
		// пользователя вне системы: вход продолжается с прежним профилем.
		s.logger.Warn("oidc profile sync failed",
			slog.String("user_id", user.ID.String()),
			slog.String("error", err.Error()),
		)
		return user, nil
	}
	return updated, nil
}
