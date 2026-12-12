package probe

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/google/uuid"

	"cms/internal/domain"
	"cms/internal/store"
)

const (
	defaultPort        = 443
	defaultIntervalSec = 3600
	minIntervalSec     = 60
	maxIntervalSec     = 7 * 24 * 3600
	maxHostLen         = 253
)

// CreateRequest — параметры создания пробы.
type CreateRequest struct {
	OrgID         uuid.UUID
	CertificateID *uuid.UUID
	Host          string
	Port          int
	ServerName    string
	IntervalSec   int
}

// CRUDRepository — хранилище проб, необходимое сервису и API/UI.
type CRUDRepository interface {
	CreateProbe(ctx context.Context, req CreateRequest) (store.Probe, error)
	GetProbe(ctx context.Context, orgID, id uuid.UUID) (store.Probe, error)
	ListProbes(ctx context.Context, orgID uuid.UUID, teamID *uuid.UUID) ([]store.ListProbesRow, error)
	ListAllProbes(ctx context.Context, limit int32) ([]store.ListAllProbesRow, error)
	DeleteProbe(ctx context.Context, orgID, id uuid.UUID) (bool, error)
	CountProbeErrors(ctx context.Context) (int64, error)
	// CertificateOrg возвращает организацию сертификата или domain.ErrNotFound.
	CertificateOrg(ctx context.Context, id uuid.UUID) (uuid.UUID, error)
}

// Service управляет пробами: валидация, проверка организации сертификата,
// создание, чтение и удаление.
type Service struct {
	repo         CRUDRepository
	allowPrivate bool
}

// NewService создаёт сервис проб.
func NewService(repo CRUDRepository) *Service {
	return &Service{repo: repo}
}

// SetAllowPrivate разрешает приватные адреса. По умолчанию запрещены (SSRF).
func (s *Service) SetAllowPrivate(allow bool) {
	s.allowPrivate = allow
}

// Create проверяет и создаёт пробу. certificate_id опционален; если задан,
// сертификат должен принадлежать организации.
func (s *Service) Create(ctx context.Context, req CreateRequest) (store.Probe, error) {
	if req.OrgID == uuid.Nil {
		return store.Probe{}, domain.Validation(domain.FieldError{Field: "org_id", Message: "org_id is required"})
	}
	host, err := normalizeHost(req.Host, s.allowPrivate)
	if err != nil {
		return store.Probe{}, err
	}
	port := req.Port
	if port == 0 {
		port = defaultPort
	}
	if port < 1 || port > 65535 {
		return store.Probe{}, domain.Validation(domain.FieldError{
			Field: "port", Message: "port must be between 1 and 65535",
		})
	}
	interval := req.IntervalSec
	if interval == 0 {
		interval = defaultIntervalSec
	}
	if interval < minIntervalSec || interval > maxIntervalSec {
		return store.Probe{}, domain.Validation(domain.FieldError{
			Field: "interval_sec", Message: "interval_sec must be between 60 and 604800",
		})
	}
	serverName, err := normalizeServerName(req.ServerName)
	if err != nil {
		return store.Probe{}, err
	}

	if req.CertificateID != nil {
		orgID, err := s.repo.CertificateOrg(ctx, *req.CertificateID)
		if err != nil {
			return store.Probe{}, err
		}
		if orgID != req.OrgID {
			return store.Probe{}, domain.NotFound("certificate_not_found", "certificate not found")
		}
	}

	probe, err := s.repo.CreateProbe(ctx, CreateRequest{
		OrgID:         req.OrgID,
		CertificateID: cloneUUID(req.CertificateID),
		Host:          host,
		Port:          port,
		ServerName:    serverName,
		IntervalSec:   interval,
	})
	if err != nil {
		return store.Probe{}, fmt.Errorf("create probe: %w", err)
	}
	return probe, nil
}

// List возвращает пробы организации с необязательным фильтром по команде.
func (s *Service) List(ctx context.Context, orgID uuid.UUID, teamID *uuid.UUID) ([]store.ListProbesRow, error) {
	probes, err := s.repo.ListProbes(ctx, orgID, teamID)
	if err != nil {
		return nil, fmt.Errorf("list probes: %w", err)
	}
	return probes, nil
}

// ListAll возвращает пробы всех организаций для UI.
func (s *Service) ListAll(ctx context.Context, limit int32) ([]store.ListAllProbesRow, error) {
	if limit <= 0 {
		limit = 200
	}
	probes, err := s.repo.ListAllProbes(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("list all probes: %w", err)
	}
	return probes, nil
}

// Get возвращает пробу организации.
func (s *Service) Get(ctx context.Context, orgID, id uuid.UUID) (store.Probe, error) {
	return s.repo.GetProbe(ctx, orgID, id)
}

// Delete удаляет пробу организации.
func (s *Service) Delete(ctx context.Context, orgID, id uuid.UUID) error {
	deleted, err := s.repo.DeleteProbe(ctx, orgID, id)
	if err != nil {
		return fmt.Errorf("delete probe: %w", err)
	}
	if !deleted {
		return domain.NotFound("probe_not_found", "probe not found")
	}
	return nil
}

// CountErrors возвращает число проб в статусе error.
func (s *Service) CountErrors(ctx context.Context) (int64, error) {
	count, err := s.repo.CountProbeErrors(ctx)
	if err != nil {
		return 0, fmt.Errorf("count probe errors: %w", err)
	}
	return count, nil
}

// normalizeHost проверяет, что host — имя или IP без схемы, пути и порта.
func normalizeHost(raw string, allowPrivate bool) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return "", domain.Validation(domain.FieldError{Field: "host", Message: "host is required"})
	}
	if len(host) > maxHostLen {
		return "", domain.Validation(domain.FieldError{Field: "host", Message: "host is too long"})
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, "/?#@\\ \t\r\n") {
		return "", domain.Validation(domain.FieldError{
			Field: "host", Message: "host must be a hostname or IP address, not a URL",
		})
	}

	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !allowPrivate && isPrivateIP(ip) {
			return "", domain.Validation(domain.FieldError{
				Field: "host", Message: "private addresses are not allowed",
			})
		}
		return ip.String(), nil
	}
	if strings.Contains(host, ":") {
		return "", domain.Validation(domain.FieldError{Field: "host", Message: "host must not contain a port"})
	}
	if !validDNSName(host) {
		return "", domain.Validation(domain.FieldError{Field: "host", Message: "host is not a valid DNS name"})
	}
	host = strings.ToLower(host)
	if !allowPrivate && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		return "", domain.Validation(domain.FieldError{Field: "host", Message: "private addresses are not allowed"})
	}
	return host, nil
}

// normalizeServerName проверяет необязательный SNI. Пустое значение допустимо:
// тогда используется host.
func normalizeServerName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", nil
	}
	if len(name) > maxHostLen {
		return "", domain.Validation(domain.FieldError{Field: "servername", Message: "servername is too long"})
	}
	if strings.Contains(name, "://") || strings.ContainsAny(name, "/?#@\\ \t\r\n") {
		return "", domain.Validation(domain.FieldError{
			Field: "servername", Message: "servername must be a hostname, not a URL",
		})
	}
	name = strings.TrimPrefix(strings.TrimSuffix(name, "]"), "[")
	if ip := net.ParseIP(name); ip != nil {
		return ip.String(), nil
	}
	if strings.Contains(name, ":") || !validDNSName(name) {
		return "", domain.Validation(domain.FieldError{Field: "servername", Message: "servername is not a valid DNS name"})
	}
	return strings.ToLower(name), nil
}

// validDNSName проверяет имя по упрощённым правилам DNS (без IDN).
func validDNSName(name string) bool {
	if name == "" || len(name) > maxHostLen {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}

// isPrivateIP сообщает, относится ли адрес к приватным или служебным.
func isPrivateIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast()
}

// cloneUUID копирует необязательный идентификатор.
func cloneUUID(id *uuid.UUID) *uuid.UUID {
	if id == nil {
		return nil
	}
	clone := *id
	return &clone
}
