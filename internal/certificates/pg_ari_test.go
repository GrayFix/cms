package certificates

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"

	"cms/internal/acme"
	"cms/internal/keystore"
	"cms/internal/store"
)

// TestARIPersistAndResetOnRenew проверяет миграцию 00011 в деле: окно ARI
// сохраняется после выпуска, выборка берёт устаревшие сертификаты, а продление
// сбрасывает ari_* и оставляет резервный next_renewal_at.
func TestARIPersistAndResetOnRenew(t *testing.T) {
	pool := certTestPool(t)
	ctx := context.Background()
	q := store.New(pool)

	keys, err := keystore.New(testKEK(), "test-kek")
	if err != nil {
		t.Fatalf("keystore.New: %v", err)
	}
	org, team, _, domainName := flowFixture(t, pool, q, keys)

	certPEM, keyPEM, _ := makeCertificate(t, []string{domainName})
	fake := &fakeACME{result: acme.ObtainResult{
		CertPEM:  certPEM,
		ChainPEM: certPEM,
		KeyPEM:   keyPEM,
		OrderURL: "https://acme.example/order/ari",
	}}
	windowStart := time.Now().UTC().Add(20 * 24 * time.Hour).Truncate(time.Second)
	windowEnd := windowStart.Add(5 * 24 * time.Hour)
	provider := &fakeARIProvider{info: acme.RenewalInfo{Start: windowStart, End: windowEnd}}

	repo := NewPGRepository(pool)
	service := NewService(Deps{
		Repo:     repo,
		ACME:     fake,
		KeyStore: keys,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		ARI:      provider,
	})

	issued, err := service.Issue(ctx, IssueRequest{
		OrgID:   org.ID,
		TeamID:  team.ID,
		Domains: []string{domainName},
		KeyType: certcrypto.EC256,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	certificate, err := repo.GetCertificateByID(ctx, issued.CertificateID)
	if err != nil {
		t.Fatalf("GetCertificateByID: %v", err)
	}
	if !certificate.AriCheckedAt.Valid || !certificate.AriWindowStart.Valid || !certificate.AriWindowEnd.Valid {
		t.Fatalf("ARI fields are not persisted: %+v", certificate)
	}
	if !certificate.AriWindowStart.Time.Equal(windowStart) || !certificate.AriWindowEnd.Time.Equal(windowEnd) {
		t.Errorf("ARI window = %v..%v", certificate.AriWindowStart.Time, certificate.AriWindowEnd.Time)
	}
	if certificate.NextRenewalAt.Time.Before(windowStart) || !certificate.NextRenewalAt.Time.Before(windowEnd) {
		t.Errorf("next_renewal_at %v is outside ARI window", certificate.NextRenewalAt.Time)
	}

	// Свежий ARI не попадает в выборку, устаревший — попадает.
	if _, err := pool.Exec(ctx,
		`UPDATE certificates SET ari_checked_at = now() - interval '7 hours' WHERE id = $1`,
		issued.CertificateID); err != nil {
		t.Fatalf("make ARI stale: %v", err)
	}
	now := time.Now().UTC()
	candidates, err := repo.ListForARICheck(ctx, now, now.Add(-ariCheckInterval), 100)
	if err != nil {
		t.Fatalf("ListForARICheck: %v", err)
	}
	found := false
	for _, candidate := range candidates {
		if candidate.ID == issued.CertificateID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("stale certificate %s is missing from ARI candidates", issued.CertificateID)
	}

	// Продление: SaveVersion сбрасывает ari_*, а ошибка ARI оставляет fallback.
	provider.err = acme.ErrARINotSupported
	if err := service.ProcessRenew(ctx, issued.CertificateID, "EC256"); err != nil {
		t.Fatalf("ProcessRenew: %v", err)
	}
	renewed, err := repo.GetCertificateByID(ctx, issued.CertificateID)
	if err != nil {
		t.Fatalf("GetCertificateByID after renew: %v", err)
	}
	if renewed.AriCheckedAt.Valid || renewed.AriWindowStart.Valid || renewed.AriWindowEnd.Valid {
		t.Errorf("ARI fields are not reset on renewal: %+v", renewed)
	}
	want := fallbackRenewalAt(renewed.NotBefore.Time, renewed.NotAfter.Time)
	if !renewed.NextRenewalAt.Time.Equal(want) {
		t.Errorf("fallback next_renewal_at = %v, want %v", renewed.NextRenewalAt.Time, want)
	}
}
