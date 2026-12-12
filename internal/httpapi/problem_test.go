package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"cms/internal/domain"
)

func TestWriteErrorMapping(t *testing.T) {
	const secret = "pq: password authentication failed for user cms"

	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantTitle  string
		wantCode   string
		wantDetail string
		wantFields []ProblemField
	}{
		{
			name: "validation",
			err: domain.Validation(
				domain.FieldError{Field: "slug", Message: "must match ^[a-z0-9-]+$"},
				domain.FieldError{Field: "name", Message: "must not be empty"},
			),
			wantStatus: http.StatusBadRequest,
			wantTitle:  "Bad Request",
			wantCode:   "validation_failed",
			wantDetail: "validation failed",
			wantFields: []ProblemField{
				{Field: "slug", Message: "must match ^[a-z0-9-]+$"},
				{Field: "name", Message: "must not be empty"},
			},
		},
		{
			name:       "unauthorized",
			err:        domain.ErrUnauthorized,
			wantStatus: http.StatusUnauthorized,
			wantTitle:  "Unauthorized",
			wantCode:   "unauthorized",
			wantDetail: "unauthorized",
		},
		{
			name:       "forbidden",
			err:        domain.ErrForbidden,
			wantStatus: http.StatusForbidden,
			wantTitle:  "Forbidden",
			wantCode:   "forbidden",
			wantDetail: "forbidden",
		},
		{
			name:       "not found",
			err:        domain.ErrNotFound,
			wantStatus: http.StatusNotFound,
			wantTitle:  "Not Found",
			wantCode:   "not_found",
			wantDetail: "not found",
		},
		{
			name:       "conflict",
			err:        domain.ErrConflict,
			wantStatus: http.StatusConflict,
			wantTitle:  "Conflict",
			wantCode:   "conflict",
			wantDetail: "conflict",
		},
		{
			name:       "specific code survives wrapping",
			err:        fmt.Errorf("assign domain: %w", domain.NotFound("domain_not_assigned", "domain is not assigned")),
			wantStatus: http.StatusNotFound,
			wantTitle:  "Not Found",
			wantCode:   "domain_not_assigned",
			wantDetail: "domain is not assigned",
		},
		{
			name:       "unknown error",
			err:        errors.New(secret),
			wantStatus: http.StatusInternalServerError,
			wantTitle:  "Internal Server Error",
			wantCode:   "internal_error",
			wantDetail: "internal error",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/api/v1/organizations", nil)

			WriteError(rec, req, tc.err)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if ct := rec.Header().Get("Content-Type"); ct != problemContentType {
				t.Fatalf("Content-Type = %q, want %q", ct, problemContentType)
			}

			var p Problem
			if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
				t.Fatalf("body is not valid JSON: %v", err)
			}
			if p.Type != problemTypeAboutBlank {
				t.Fatalf("type = %q, want %q", p.Type, problemTypeAboutBlank)
			}
			if p.Title != tc.wantTitle || p.Status != tc.wantStatus || p.Code != tc.wantCode {
				t.Fatalf("problem = %+v, want title %q, status %d, code %q", p, tc.wantTitle, tc.wantStatus, tc.wantCode)
			}
			if p.Detail != tc.wantDetail {
				t.Fatalf("detail = %q, want %q", p.Detail, tc.wantDetail)
			}
			if !reflect.DeepEqual(p.Errors, tc.wantFields) {
				t.Fatalf("errors = %+v, want %+v", p.Errors, tc.wantFields)
			}
			if p.RequestID != "" {
				t.Fatalf("request_id = %q without middleware, want empty", p.RequestID)
			}
			if strings.Contains(rec.Body.String(), secret) {
				t.Fatalf("response leaks internal error: %s", rec.Body.String())
			}
		})
	}
}

func TestProblemRequestIDFromContext(t *testing.T) {
	const want = "req-42"

	h := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, r, domain.Conflict("slug_taken", "slug already taken"))
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/organizations", nil)
	req.Header.Set(HeaderRequestID, want)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var p Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("body is not valid JSON: %v", err)
	}
	if p.RequestID != want {
		t.Fatalf("request_id = %q, want %q", p.RequestID, want)
	}
}

func TestProblemDefaultsTypeAndStatus(t *testing.T) {
	rec := httptest.NewRecorder()

	// Нулевые Type и Status не должны приводить к панике WriteHeader.
	WriteProblem(rec, Problem{Title: "Not Found", Code: "not_found"})

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if ct := rec.Header().Get("Content-Type"); ct != problemContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, problemContentType)
	}

	var p Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("body is not valid JSON: %v", err)
	}
	if p.Type != problemTypeAboutBlank {
		t.Fatalf("type = %q, want %q", p.Type, problemTypeAboutBlank)
	}
}
