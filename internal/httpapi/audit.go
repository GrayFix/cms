package httpapi

import (
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"cms/internal/audit"
	"cms/internal/auth"
)

const (
	// maxUserAgentLen ограничивает длину User-Agent в событии аудита.
	maxUserAgentLen = 512
	// auditActorToken — actor_type для запроса с действующим PAT.
	auditActorToken = "token"
	// auditActorAnonymous — actor_type для запроса без аутентификации.
	auditActorAnonymous = "anonymous"
)

// auditedMethods — методы, которые считаются мутирующими и попадают в аудит.
var auditedMethods = map[string]struct{}{
	http.MethodPost:   {},
	http.MethodPut:    {},
	http.MethodPatch:  {},
	http.MethodDelete: {},
}

// publicAuditPaths — служебные пути, которые не аудируются.
var publicAuditPaths = map[string]struct{}{
	"/healthz":             {},
	"/readyz":              {},
	"/metrics":             {},
	"/api/v1/openapi.json": {},
}

// Audit возвращает middleware, которая пишет событие аудита для мутирующих
// запросов. Ошибка записи логируется и не меняет ответ. Middleware должна
// стоять после Auth, чтобы видеть principal в контексте запроса.
func Audit(w audit.Writer, logger *slog.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if w == nil || !auditableRequest(r) {
				next.ServeHTTP(rw, r)
				return
			}

			// Изменяемое состояние действия кладётся до handler'а: handler
			// обновляет его через audit.WithAction, middleware читает после.
			ctx := r.Context()
			if _, _, _, ok := audit.ActionFromContext(ctx); !ok {
				ctx = audit.WithAction(ctx, "", "", "")
			}
			r = r.WithContext(ctx)

			start := time.Now()
			rec := &responseRecorder{ResponseWriter: rw}
			next.ServeHTTP(rec, r)

			// Handler уже записал доменное событие (и пометил его в контексте):
			// generic-событие не пишем, чтобы не дублировать действие.
			if audit.WasRecorded(ctx) {
				return
			}

			status := rec.status
			if status == 0 {
				status = http.StatusOK
			}

			event := audit.Event{
				ActorType:    auditActorAnonymous,
				Action:       "http." + strings.ToLower(r.Method),
				ResourceType: "http",
				ResourceID:   r.URL.Path,
				IP:           remoteIP(r),
				UserAgent:    truncateUTF8(r.UserAgent(), maxUserAgentLen),
				Details: map[string]any{
					"method":      r.Method,
					"path":        r.URL.Path,
					"status":      status,
					"duration_ms": time.Since(start).Milliseconds(),
					"request_id":  RequestIDFromContext(ctx),
				},
			}

			if principal, ok := auth.PrincipalFromContext(ctx); ok {
				orgID := principal.OrgID
				event.OrgID = &orgID
				event.ActorType = auditActorToken
				event.ActorID = principal.TokenID.String()
			}

			if action, resourceType, resourceID, ok := audit.ActionFromContext(ctx); ok {
				if action != "" {
					event.Action = action
				}
				if resourceType != "" {
					event.ResourceType = resourceType
				}
				if resourceID != "" {
					event.ResourceID = resourceID
				}
			}

			if err := w.Write(ctx, event); err != nil {
				logger.Warn("audit write failed",
					slog.String("error", err.Error()),
					slog.String("action", event.Action),
					slog.String("request_id", RequestIDFromContext(ctx)),
				)
			}
		})
	}
}

// auditableRequest сообщает, нужно ли писать событие для запроса: только
// мутирующие методы вне служебных путей.
func auditableRequest(r *http.Request) bool {
	if _, ok := auditedMethods[r.Method]; !ok {
		return false
	}
	if _, ok := publicAuditPaths[r.URL.Path]; ok {
		return false
	}
	return true
}

// truncateUTF8 обрезает строку до limit байт, не разрывая UTF-8.
func truncateUTF8(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}
