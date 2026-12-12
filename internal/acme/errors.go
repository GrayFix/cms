package acme

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	legoacme "github.com/go-acme/lego/v5/acme"

	"cms/internal/domain"
)

// MapError переводит ошибку lego/ACME в доменную ошибку. Сообщения не содержат
// приватных ключей и токенов: в них попадают только тип и detail проблемы ACME.
func MapError(err error) error {
	if err == nil {
		return nil
	}

	var rateLimited *legoacme.RateLimitedError
	if errors.As(err, &rateLimited) {
		return domain.Conflict("acme_rate_limited", "ACME rate limit exceeded")
	}

	var problem *legoacme.ProblemDetails
	if errors.As(err, &problem) {
		if problem.HTTPStatus == http.StatusTooManyRequests || isRateLimitType(problem.Type) {
			return domain.Conflict("acme_rate_limited", "ACME rate limit exceeded")
		}
		if isValidationProblem(problem) {
			return domain.New(domain.KindValidation, "acme_validation_failed",
				fmt.Sprintf("ACME validation failed: %s", problem.Detail))
		}
		return domain.New(domain.KindBadGateway, "acme_failed",
			fmt.Sprintf("ACME request failed: %s %s", problem.Type, problem.Detail))
	}

	var netErr net.Error
	if errors.As(err, &netErr) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return domain.New(domain.KindBadGateway, "acme_failed", fmt.Sprintf("ACME request failed: %s", err.Error()))
	}

	return domain.New(domain.KindBadGateway, "acme_failed", fmt.Sprintf("ACME request failed: %s", err.Error()))
}

// MapRevokeError переводит ошибку отзыва в доменную ошибку. «Уже отозван»
// возвращается как ErrAlreadyRevoked: вызывающий код считает операцию успешной.
func MapRevokeError(err error) error {
	if err == nil {
		return nil
	}

	var problem *legoacme.ProblemDetails
	if errors.As(err, &problem) {
		problemType := strings.ToLower(problem.Type)
		if strings.HasSuffix(problemType, "alreadyrevoked") ||
			strings.Contains(strings.ToLower(problem.Detail), "already revoked") {
			return ErrAlreadyRevoked
		}
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "alreadyrevoked") || strings.Contains(message, "already revoked") {
		return ErrAlreadyRevoked
	}
	return MapError(err)
}

// isRateLimitType проверяет тип ACME-проблемы на rate limit.
func isRateLimitType(problemType string) bool {
	return strings.HasSuffix(strings.ToLower(problemType), "ratelimited")
}

// isValidationProblem определяет ошибки валидации DNS-01 и заказа.
func isValidationProblem(problem *legoacme.ProblemDetails) bool {
	if problem == nil {
		return false
	}
	if validationType(problem.Type) {
		return true
	}
	for _, sub := range problem.SubProblems {
		if validationType(sub.Type) {
			return true
		}
	}
	return false
}

// validationType — известные ACME-проблемы, означающие неудачную валидацию
// домена, а не сбой сети или сервера.
func validationType(problemType string) bool {
	normalized := strings.ToLower(problemType)
	for _, suffix := range []string{
		"dns", "connection", "unauthorized", "tls", "caa",
		"incorrectresponse", "rejectedidentifier", "badpublickey",
		"badcsr", "ordernotready", "externalaccountrequired",
	} {
		if strings.HasSuffix(normalized, suffix) {
			return true
		}
	}
	return false
}
