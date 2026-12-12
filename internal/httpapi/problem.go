package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"cms/internal/domain"
)

const (
	// problemContentType — тип содержимого ошибок по RFC 9457.
	problemContentType = "application/problem+json; charset=utf-8"
	// problemTypeAboutBlank — значение type по умолчанию.
	problemTypeAboutBlank = "about:blank"
	// internalProblemDetail — обобщённый detail для 500: внутренние детали
	// клиенту не показываются.
	internalProblemDetail = "internal error"
)

// ProblemField описывает ошибку одного поля в теле Problem.
type ProblemField struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// Problem — тело ошибки по RFC 9457 (application/problem+json).
type Problem struct {
	Type      string         `json:"type"`
	Title     string         `json:"title"`
	Status    int            `json:"status"`
	Detail    string         `json:"detail,omitempty"`
	Code      string         `json:"code"`
	RequestID string         `json:"request_id,omitempty"`
	Errors    []ProblemField `json:"errors,omitempty"`
}

// ProblemFor сопоставляет ошибку домена с HTTP-статусом, кодом и заголовком.
// Для неизвестных и внутренних ошибок возвращает 500 без текста исходной
// ошибки, чтобы не раскрывать детали реализации.
func ProblemFor(r *http.Request, err error) Problem {
	p := Problem{
		Type:   problemTypeAboutBlank,
		Title:  "Internal Server Error",
		Status: http.StatusInternalServerError,
		Detail: internalProblemDetail,
		Code:   "internal_error",
	}

	var domainErr *domain.Error
	if errors.As(err, &domainErr) && domainErr != nil {
		switch domainErr.Kind {
		case domain.KindValidation:
			p.Status, p.Title, p.Code = http.StatusBadRequest, "Bad Request", "validation_failed"
		case domain.KindUnauthorized:
			p.Status, p.Title, p.Code = http.StatusUnauthorized, "Unauthorized", "unauthorized"
		case domain.KindForbidden:
			p.Status, p.Title, p.Code = http.StatusForbidden, "Forbidden", "forbidden"
		case domain.KindNotFound:
			p.Status, p.Title, p.Code = http.StatusNotFound, "Not Found", "not_found"
		case domain.KindConflict:
			p.Status, p.Title, p.Code = http.StatusConflict, "Conflict", "conflict"
		case domain.KindBadGateway:
			p.Status, p.Title = http.StatusBadGateway, "Bad Gateway"
			p.Code = "acme_failed"
		case domain.KindUnprocessable:
			p.Status, p.Title, p.Code = http.StatusUnprocessableEntity, "Unprocessable Entity", "unprocessable"
		}

		// Явно заданный код имеет приоритет над кодом по умолчанию.
		if domainErr.Code != "" {
			p.Code = domainErr.Code
		}
		if p.Status != http.StatusInternalServerError {
			p.Detail = domainErr.Error()
			p.Errors = problemFields(domainErr.Fields)
		}
	}

	if r != nil {
		p.RequestID = RequestIDFromContext(r.Context())
	}
	return p
}

// WriteProblem пишет Problem в ответ. Ошибка кодирования не приводит к панике:
// она логируется, а клиент получает короткий текстовый ответ.
func WriteProblem(w http.ResponseWriter, p Problem) {
	if p.Type == "" {
		p.Type = problemTypeAboutBlank
	}
	if p.Status < 100 || p.Status > 999 {
		p.Status = http.StatusInternalServerError
	}

	body, err := json.Marshal(p)
	if err != nil {
		slog.Error("encode problem response", slog.String("error", err.Error()))
		http.Error(w, p.Title, p.Status)
		return
	}

	w.Header().Set("Content-Type", problemContentType)
	w.WriteHeader(p.Status)
	_, _ = w.Write(body)
}

// WriteError сопоставляет ошибку с Problem и записывает её в ответ.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	WriteProblem(w, ProblemFor(r, err))
}

// problemFields конвертирует доменные ошибки полей в HTTP-представление.
func problemFields(fields []domain.FieldError) []ProblemField {
	if len(fields) == 0 {
		return nil
	}
	out := make([]ProblemField, len(fields))
	for i, f := range fields {
		out[i] = ProblemField{Field: f.Field, Message: f.Message}
	}
	return out
}
