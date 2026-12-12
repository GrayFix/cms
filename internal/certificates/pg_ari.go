package certificates

import (
	"context"
	"fmt"
	"time"

	"cms/internal/store"
)

// ListForARICheck возвращает active/expiring ACME-сертификаты, у которых
// ari_checked_at отсутствует или старше staleBefore.
func (r *PGRepository) ListForARICheck(ctx context.Context, now, staleBefore time.Time, limit int32) ([]ARICandidate, error) {
	rows, err := r.queries.ListCertificatesForARICheck(ctx, store.ListCertificatesForARICheckParams{
		Now:         timestamptz(now),
		StaleBefore: timestamptz(staleBefore),
		RowLimit:    limit,
	})
	if err != nil {
		return nil, fmt.Errorf("list certificates for ARI: %w", err)
	}

	candidates := make([]ARICandidate, 0, len(rows))
	for _, row := range rows {
		candidates = append(candidates, ARICandidate{
			ID:            row.ID,
			OrgID:         row.OrgID,
			CertPEM:       row.CertPem,
			NotBefore:     timeOrZero(row.NotBefore),
			NotAfter:      timeOrZero(row.NotAfter),
			NextRenewalAt: timeOrZero(row.NextRenewalAt),
		})
	}
	return candidates, nil
}

// UpdateCertificateARI сохраняет окно и next_renewal_at внутри него.
func (r *PGRepository) UpdateCertificateARI(ctx context.Context, req UpdateCertificateARIRequest) error {
	if _, err := r.queries.UpdateCertificateARI(ctx, store.UpdateCertificateARIParams{
		ID:             req.CertificateID,
		AriCheckedAt:   timestamptz(req.CheckedAt),
		AriWindowStart: timestamptz(req.WindowStart),
		AriWindowEnd:   timestamptz(req.WindowEnd),
		NextRenewalAt:  timestamptz(req.NextRenewalAt),
	}); err != nil {
		return fmt.Errorf("update ARI window: %w", err)
	}
	return nil
}

// ClearCertificateARI сбрасывает окно и ставит резервный срок продления.
func (r *PGRepository) ClearCertificateARI(ctx context.Context, req ClearCertificateARIRequest) error {
	if _, err := r.queries.ClearCertificateARI(ctx, store.ClearCertificateARIParams{
		ID:            req.CertificateID,
		AriCheckedAt:  timestamptz(req.CheckedAt),
		NextRenewalAt: timestamptz(req.NextRenewalAt),
	}); err != nil {
		return fmt.Errorf("clear ARI window: %w", err)
	}
	return nil
}
