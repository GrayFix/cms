package domain_test

import (
	"errors"
	"fmt"
	"testing"

	"cms/internal/domain"
)

func TestErrorsIsMatchesKind(t *testing.T) {
	field := domain.FieldError{Field: "slug", Message: "invalid format"}

	cases := []struct {
		name   string
		err    error
		target error
	}{
		{"validation sentinel", domain.ErrValidation, domain.ErrValidation},
		{"validation constructor", domain.Validation(field), domain.ErrValidation},
		{"unauthorized sentinel", domain.ErrUnauthorized, domain.ErrUnauthorized},
		{"unauthorized constructor", domain.Unauthorized("token_expired", "token expired"), domain.ErrUnauthorized},
		{"forbidden sentinel", domain.ErrForbidden, domain.ErrForbidden},
		{"forbidden constructor", domain.Forbidden("cross_org", "forbidden"), domain.ErrForbidden},
		{"not found sentinel", domain.ErrNotFound, domain.ErrNotFound},
		{"not found constructor", domain.NotFound("certificate_not_found", "not found"), domain.ErrNotFound},
		{"conflict sentinel", domain.ErrConflict, domain.ErrConflict},
		{"conflict constructor", domain.Conflict("slug_taken", "conflict"), domain.ErrConflict},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !errors.Is(tc.err, tc.target) {
				t.Fatalf("errors.Is(%v, %v) = false, want true", tc.err, tc.target)
			}
		})
	}
}

func TestErrorsIsRejectsOtherKind(t *testing.T) {
	kinds := []*domain.Error{
		domain.ErrValidation,
		domain.ErrUnauthorized,
		domain.ErrForbidden,
		domain.ErrNotFound,
		domain.ErrConflict,
	}

	for i, err := range kinds {
		if errors.Is(err, kinds[(i+1)%len(kinds)]) {
			t.Fatalf("errors.Is(%v, %v) = true, want false", err, kinds[(i+1)%len(kinds)])
		}
	}
}

func TestErrorsIsWrapped(t *testing.T) {
	base := domain.NotFound("certificate_not_found", "certificate not found")
	wrapped := fmt.Errorf("load certificate: %w", base)

	if !errors.Is(wrapped, domain.ErrNotFound) {
		t.Fatal("wrapped error does not match ErrNotFound")
	}
	if errors.Is(wrapped, domain.ErrConflict) {
		t.Fatal("wrapped NotFound matches ErrConflict")
	}
}

func TestErrorsAsPreservesCodeAndFields(t *testing.T) {
	fields := []domain.FieldError{
		{Field: "slug", Message: "must match ^[a-z0-9-]+$"},
		{Field: "name", Message: "must not be empty"},
	}
	base := domain.Validation(fields...)
	wrapped := fmt.Errorf("create organization: %w", base)

	var domainErr *domain.Error
	if !errors.As(wrapped, &domainErr) {
		t.Fatalf("errors.As(%v, *domain.Error) = false, want true", wrapped)
	}
	if domainErr.Code != "" {
		t.Fatalf("validation code = %q, want empty", domainErr.Code)
	}
	if len(domainErr.Fields) != len(fields) {
		t.Fatalf("fields = %+v, want %+v", domainErr.Fields, fields)
	}
	for i, want := range fields {
		if domainErr.Fields[i] != want {
			t.Fatalf("field %d = %+v, want %+v", i, domainErr.Fields[i], want)
		}
	}
	if !errors.Is(domainErr, domain.ErrValidation) {
		t.Fatal("extracted error does not match ErrValidation")
	}
}

func TestSpecificNotFoundIsNotErrConflict(t *testing.T) {
	err := domain.NotFound("certificate_not_found", "certificate not found")

	if errors.Is(err, domain.ErrConflict) {
		t.Fatal("specific NotFound matches ErrConflict")
	}
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("specific NotFound does not match ErrNotFound")
	}
}

func TestErrorFallsBackToKindMessage(t *testing.T) {
	cases := []struct {
		name string
		err  *domain.Error
		want string
	}{
		{"explicit message", domain.NotFound("x", "certificate not found"), "certificate not found"},
		{"validation", domain.ErrValidation, "validation failed"},
		{"unauthorized", domain.ErrUnauthorized, "unauthorized"},
		{"forbidden", domain.ErrForbidden, "forbidden"},
		{"not found", domain.ErrNotFound, "not found"},
		{"conflict", domain.ErrConflict, "conflict"},
		{"unknown", &domain.Error{}, "internal error"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.want {
				t.Fatalf("Error() = %q, want %q", got, tc.want)
			}
		})
	}
}
