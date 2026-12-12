// Package domain содержит сущности, инварианты и доменные ошибки CMS.
package domain

import "errors"

// Kind — категория доменной ошибки. Категория определяет HTTP-статус и код
// ответа по умолчанию.
type Kind int

// Категории доменных ошибок.
const (
	// KindUnknown — внутренняя ошибка без уточнённой категории.
	KindUnknown Kind = iota
	// KindValidation — ошибка валидации входных данных.
	KindValidation
	// KindUnauthorized — клиент не аутентифицирован.
	KindUnauthorized
	// KindForbidden — у клиента нет прав на операцию.
	KindForbidden
	// KindNotFound — запрошенный ресурс не найден.
	KindNotFound
	// KindConflict — операция конфликтует с текущим состоянием.
	KindConflict
	// KindBadGateway — внешний сервис (ACME) вернул ошибку.
	KindBadGateway
	// KindUnprocessable — запрос понятен, но применить его сейчас нельзя.
	KindUnprocessable
)

// FieldError описывает ошибку валидации конкретного поля. Пакет не знает,
// как поле будет сериализовано: преобразование в JSON — задача HTTP-слоя.
type FieldError struct {
	Field   string
	Message string
}

// Error — доменная ошибка с машиночитаемым кодом и категорией. Поля
// неизменяемы после создания: конструкторы всегда возвращают новый указатель,
// а методы не меняют состояние.
type Error struct {
	Kind    Kind
	Code    string       // машиночитаемый код, например "domain_not_assigned"
	Message string       // человекочитаемое описание
	Fields  []FieldError // ошибки полей для KindValidation
}

// Сентинелы для сравнения через errors.Is. У них пустой Code: HTTP-слой
// подставляет код по умолчанию для категории. Сентинелы доступны только для
// чтения — не изменяйте их поля.
var (
	// ErrValidation — сентинел ошибки валидации.
	ErrValidation = &Error{Kind: KindValidation}
	// ErrUnauthorized — сентинел ошибки аутентификации.
	ErrUnauthorized = &Error{Kind: KindUnauthorized}
	// ErrForbidden — сентинел отказа в доступе.
	ErrForbidden = &Error{Kind: KindForbidden}
	// ErrNotFound — сентинел отсутствующего ресурса.
	ErrNotFound = &Error{Kind: KindNotFound}
	// ErrConflict — сентинел конфликта состояния.
	ErrConflict = &Error{Kind: KindConflict}
	// ErrBadGateway — сентинел ошибки внешнего сервиса.
	ErrBadGateway = &Error{Kind: KindBadGateway}
	// ErrUnprocessable — сентинел «понятно, но применить нельзя».
	ErrUnprocessable = &Error{Kind: KindUnprocessable}
)

// New создаёт доменную ошибку указанной категории.
func New(kind Kind, code, message string) *Error {
	return &Error{Kind: kind, Code: code, Message: message}
}

// Validation создаёт ошибку валидации с ошибками полей.
func Validation(fields ...FieldError) *Error {
	return &Error{
		Kind:   KindValidation,
		Fields: append([]FieldError(nil), fields...),
	}
}

// ValidationCode создаёт ошибку валидации с машиночитаемым кодом, например
// idempotency_key_required.
func ValidationCode(code, message string, fields ...FieldError) *Error {
	validation := Validation(fields...)
	validation.Code = code
	validation.Message = message
	return validation
}

// NotFound создаёт ошибку «не найдено» с указанным кодом.
func NotFound(code, message string) *Error {
	return New(KindNotFound, code, message)
}

// Conflict создаёт ошибку конфликта с указанным кодом.
func Conflict(code, message string) *Error {
	return New(KindConflict, code, message)
}

// Forbidden создаёт ошибку отказа в доступе с указанным кодом.
func Forbidden(code, message string) *Error {
	return New(KindForbidden, code, message)
}

// Unauthorized создаёт ошибку аутентификации с указанным кодом.
func Unauthorized(code, message string) *Error {
	return New(KindUnauthorized, code, message)
}

// Unprocessable создаёт ошибку «понятно, но применить нельзя».
func Unprocessable(code, message string) *Error {
	return New(KindUnprocessable, code, message)
}

// Error возвращает человекочитаемое описание ошибки: Message, если он задан,
// иначе текст по умолчанию для категории.
func (e *Error) Error() string {
	if e == nil {
		return "domain error"
	}
	if e.Message != "" {
		return e.Message
	}
	switch e.Kind {
	case KindValidation:
		return "validation failed"
	case KindUnauthorized:
		return "unauthorized"
	case KindForbidden:
		return "forbidden"
	case KindNotFound:
		return "not found"
	case KindConflict:
		return "conflict"
	case KindBadGateway:
		return "upstream error"
	case KindUnprocessable:
		return "unprocessable"
	default:
		return "internal error"
	}
}

// Is сравнивает ошибки по Kind, поэтому errors.Is(err, ErrNotFound) работает
// и для обёрнутых ошибок той же категории.
func (e *Error) Is(target error) bool {
	if e == nil {
		return false
	}
	var t *Error
	if !errors.As(target, &t) || t == nil {
		return false
	}
	return e.Kind == t.Kind
}
