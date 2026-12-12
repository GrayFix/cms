// Package notify отправляет уведомления об алертах по каналам e-mail,
// webhook и MAX. Каналы настраиваются глобально через env; пустой адрес или URL
// означает, что канал отключён. Секреты и адреса каналов не попадают в ошибки и
// логи.
package notify

import (
	"context"
	"errors"
	"fmt"
)

// Message — уведомление, независимое от канала доставки. To обязателен для
// e-mail; webhook и MAX получатели не нужны.
type Message struct {
	To      []string
	Subject string
	Body    string
}

// Notifier отправляет сообщение. Возвращённая ошибка означает, что канал не
// доставил сообщение; отправитель не должен включать в текст секреты и URL.
type Notifier interface {
	Send(ctx context.Context, m Message) error
}

// Channel — именованный канал для Multi.
type Channel struct {
	Name   string
	Sender Notifier
}

// Multi рассылает сообщение по всем настроенным каналам. Ошибка одного канала
// не мешает остальным; итоговая ошибка объединяет ошибки доставки.
type Multi struct {
	channels []Channel
}

// NewMulti собирает Multi из каналов. Nil-каналы пропускаются, что позволяет
// передавать результат конструкторов отключённых каналов без проверок.
func NewMulti(channels ...Channel) *Multi {
	filtered := make([]Channel, 0, len(channels))
	for _, channel := range channels {
		if channel.Sender == nil {
			continue
		}
		if channel.Name == "" {
			channel.Name = "notify"
		}
		filtered = append(filtered, channel)
	}
	return &Multi{channels: filtered}
}

// Send рассылает сообщение по всем каналам и возвращает объединённую ошибку.
// Пустой Multi — это no-op, а не ошибка: уведомления могут быть отключены.
func (m *Multi) Send(ctx context.Context, message Message) error {
	if m == nil || len(m.channels) == 0 {
		return nil
	}

	var errs []error
	for _, channel := range m.channels {
		if err := channel.Sender.Send(ctx, message); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", channel.Name, err))
		}
	}
	return errors.Join(errs...)
}

// Len возвращает число активных каналов.
func (m *Multi) Len() int {
	if m == nil {
		return 0
	}
	return len(m.channels)
}
