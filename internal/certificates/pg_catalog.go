package certificates

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"cms/internal/store"
)

// ListCertificateCards возвращает строки списка сертификатов для UI.
func (r *PGRepository) ListCertificateCards(ctx context.Context, limit int32) ([]CertificateSummary, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT c.id, c.org_id, c.team_id, c.primary_domain, c.sans, c.status, c.source,
		       c.not_after, c.next_renewal_at, c.renewal_paused, c.created_at,
		       o.name AS org_name, t.name AS team_name
		FROM certificates c
		JOIN organizations o ON o.id = c.org_id
		JOIN teams t ON t.id = c.team_id
		ORDER BY c.created_at DESC, c.id DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list certificate cards: %w", err)
	}
	defer rows.Close()

	summaries := make([]CertificateSummary, 0)
	for rows.Next() {
		var summary CertificateSummary
		var notAfter, nextRenewal, createdAt pgtype.Timestamptz
		if err := rows.Scan(&summary.ID, &summary.OrgID, &summary.TeamID, &summary.PrimaryDomain, &summary.Sans,
			&summary.Status, &summary.Source, &notAfter, &nextRenewal, &summary.RenewalPaused,
			&createdAt, &summary.OrgName, &summary.TeamName); err != nil {
			return nil, fmt.Errorf("scan certificate card: %w", err)
		}
		if notAfter.Valid {
			value := notAfter.Time.UTC()
			summary.NotAfter = &value
		}
		if nextRenewal.Valid {
			value := nextRenewal.Time.UTC()
			summary.NextRenewalAt = &value
		}
		summary.CreatedAt = createdAt.Time.UTC()
		summaries = append(summaries, summary)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate certificate cards: %w", err)
	}
	return summaries, nil
}

// ListVersions возвращает версии сертификата.
func (r *PGRepository) ListVersions(ctx context.Context, certificateID uuid.UUID) ([]store.CertificateVersion, error) {
	versions, err := r.queries.ListCertificateVersions(ctx, certificateID)
	if err != nil {
		return nil, fmt.Errorf("list certificate versions: %w", err)
	}
	return versions, nil
}

// ListIssuers возвращает issuer'ы организации.
func (r *PGRepository) ListIssuers(ctx context.Context, orgID uuid.UUID) ([]store.Issuer, error) {
	issuers, err := r.queries.ListIssuersByOrg(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list issuers: %w", err)
	}
	return issuers, nil
}

// CountByStatus возвращает число сертификатов по статусам.
func (r *PGRepository) CountByStatus(ctx context.Context) (map[string]int64, error) {
	rows, err := r.queries.CountCertificatesByStatus(ctx)
	if err != nil {
		return nil, fmt.Errorf("count certificates by status: %w", err)
	}
	counts := make(map[string]int64, len(rows))
	for _, row := range rows {
		counts[row.Status] = row.Count
	}
	return counts, nil
}

// ListDueForRenewal возвращает сертификаты, срок продления которых наступил
// либо открылось окно ARI.
func (r *PGRepository) ListDueForRenewal(ctx context.Context, dueAt, ariNow time.Time, limit int32) ([]store.Certificate, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT c.id
		FROM certificates c
		WHERE c.status IN ('active', 'expiring')
		  AND c.source = 'acme'
		  AND c.issuer_id IS NOT NULL
		  AND NOT c.renewal_paused
		  AND (
		      (c.next_renewal_at IS NOT NULL AND c.next_renewal_at <= $1)
		      OR (c.ari_window_start IS NOT NULL AND c.ari_window_start <= $2)
		  )
		  AND NOT EXISTS (
		      SELECT 1 FROM certificate_jobs j
		      WHERE j.certificate_id = c.id
		        AND j.type = 'renew'
		        AND j.status IN ('queued', 'running')
		  )
		ORDER BY c.next_renewal_at NULLS LAST, c.id
		LIMIT $3`, dueAt.UTC(), ariNow.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("list certificates due for renewal: %w", err)
	}
	defer rows.Close()

	ids := make([]uuid.UUID, 0)
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan due certificate: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list due certificates: %w", err)
	}

	records := make([]store.Certificate, 0, len(ids))
	for _, id := range ids {
		certificate, err := r.GetCertificateByID(ctx, id)
		if err != nil {
			return nil, err
		}
		records = append(records, certificate)
	}
	return records, nil
}
