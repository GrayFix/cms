package invitations

import (
	"context"
	"errors"

	"cms/internal/notify"
)

// Mailer отправляет приглашение по почте. Ошибка почты не отменяет само
// приглашение: ссылка остаётся доступной в UI/API.
type Mailer interface {
	SendInvitation(ctx context.Context, to, link string) error
}

// SMTPMailer отправляет приглашения через настроенный SMTP-канал.
type SMTPMailer struct {
	sender *notify.SMTP
}

// NewSMTPMailer создаёт mailer поверх SMTP. Nil-канал возвращает nil.
func NewSMTPMailer(sender *notify.SMTP) *SMTPMailer {
	if sender == nil {
		return nil
	}
	return &SMTPMailer{sender: sender}
}

// SendInvitation отправляет письмо со ссылкой приглашения.
func (m *SMTPMailer) SendInvitation(ctx context.Context, to, link string) error {
	if m == nil || m.sender == nil {
		return errors.New("notify: SMTP is not configured")
	}
	body := "Вас пригласили в CMS.\n\n" +
		"Ссылка: " + link + "\n\n" +
		"Ссылка действует 7 дней и принимается один раз."
	return m.sender.Send(ctx, notify.Message{
		To:      []string{to},
		Subject: "Приглашение в CMS",
		Body:    body,
	})
}
