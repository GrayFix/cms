package certificates

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"cms/internal/audit"
	"cms/internal/auth"
	"cms/internal/domain"
	"cms/internal/rbac"
)

const statusExpired = "expired"

// MoveToTeam переносит импортированный сертификат в другую команду той же
// организации.
func (s *Service) MoveToTeam(ctx context.Context, orgID, certificateID, teamID uuid.UUID, actorType, actorID string) error {
	certificate, err := s.deps.Repo.GetCertificate(ctx, orgID, certificateID)
	if err != nil {
		return err
	}
	if certificate.Source != "import" {
		return domain.Conflict("certificate_not_movable", "only imported certificates can be moved")
	}
	if err := auth.Authorize(ctx, rbac.PermCertIssue, orgID, &certificate.TeamID); err != nil {
		return err
	}
	team, err := s.deps.Repo.GetTeam(ctx, orgID, teamID)
	if err != nil {
		return err
	}
	if certificate.TeamID == team.ID {
		return nil
	}
	if err := s.deps.Repo.MoveCertificateTeam(ctx, orgID, certificateID, team.ID); err != nil {
		return fmt.Errorf("move certificate: %w", err)
	}
	if s.audit != nil {
		if err := s.audit.Write(ctx, audit.Event{
			OrgID:        &orgID,
			ActorType:    actorType,
			ActorID:      actorID,
			Action:       "certificate.team_moved",
			ResourceType: "certificate",
			ResourceID:   certificateID.String(),
			Details: map[string]any{
				"from_team_id": certificate.TeamID.String(),
				"to_team_id":   team.ID.String(),
			},
		}); err != nil {
			s.log.Warn("write certificate move audit", "error", err)
		}
	}
	return nil
}

// IsRenewalPaused сообщает, приостановлено ли автопродление сертификата.
func (s *Service) IsRenewalPaused(ctx context.Context, orgID, certificateID uuid.UUID) (bool, error) {
	return s.deps.Repo.RenewalPaused(ctx, orgID, certificateID)
}

// SetRenewalPaused включает или выключает автоматическое продление.
func (s *Service) SetRenewalPaused(ctx context.Context, orgID, certificateID uuid.UUID, paused bool, actorType, actorID string) error {
	certificate, err := s.deps.Repo.GetCertificate(ctx, orgID, certificateID)
	if err != nil {
		return err
	}
	if certificate.Status == statusRevoked {
		return domain.Conflict("certificate_revoked", "revoked certificate cannot be renewed")
	}
	if certificate.Source == "import" {
		return domain.Conflict("certificate_not_renewable", "imported certificates are not renewed")
	}
	if err := s.deps.Repo.SetRenewalPaused(ctx, orgID, certificateID, paused); err != nil {
		return fmt.Errorf("set renewal paused: %w", err)
	}
	if s.audit != nil {
		action := "certificate.renewal_resumed"
		if paused {
			action = "certificate.renewal_paused"
		}
		if err := s.audit.Write(ctx, audit.Event{
			OrgID:        &orgID,
			ActorType:    actorType,
			ActorID:      actorID,
			Action:       action,
			ResourceType: "certificate",
			ResourceID:   certificateID.String(),
		}); err != nil {
			s.log.Warn("write certificate pause audit", "error", err)
		}
	}
	return nil
}

// Delete удаляет сертификат. Разрешено только для отозванных и истёкших.
func (s *Service) Delete(ctx context.Context, orgID, certificateID uuid.UUID, actorType, actorID string) error {
	certificate, err := s.deps.Repo.GetCertificate(ctx, orgID, certificateID)
	if err != nil {
		return err
	}
	if certificate.Status != statusRevoked && certificate.Status != statusExpired {
		return domain.Conflict("certificate_not_deletable",
			"only revoked or expired certificates can be deleted")
	}
	if err := s.deps.Repo.DeleteCertificate(ctx, orgID, certificateID); err != nil {
		return fmt.Errorf("delete certificate: %w", err)
	}
	if s.audit != nil {
		if err := s.audit.Write(ctx, audit.Event{
			OrgID:        &orgID,
			ActorType:    actorType,
			ActorID:      actorID,
			Action:       "certificate.deleted",
			ResourceType: "certificate",
			ResourceID:   certificateID.String(),
			Details:      map[string]any{"status": certificate.Status},
		}); err != nil {
			s.log.Warn("write certificate delete audit", "error", err)
		}
	}
	return nil
}
