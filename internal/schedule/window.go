// Package schedule хранит окно обслуживания и планировщик продлений.
package schedule

import (
	"fmt"
	"strings"
	"time"

	// Встраиваем tzdata, чтобы окно работало в distroless-образе и в тестах.
	_ "time/tzdata"
)

// Window — суточное окно обслуживания в заданной таймзоне. Границы задаются в
// минутах от полуночи; начало входит в окно, конец — нет.
type Window struct {
	start int
	end   int
	loc   *time.Location
}

// ParseWindow разбирает окно вида "02:00-04:00" в таймзоне tz. Окно не может
// пересекать полночь: start должен быть раньше end.
func ParseWindow(raw, tz string) (Window, error) {
	location, err := time.LoadLocation(strings.TrimSpace(tz))
	if err != nil {
		return Window{}, fmt.Errorf("schedule: invalid timezone %q: %w", tz, err)
	}

	start, err := parseClock(raw, 0)
	if err != nil {
		return Window{}, err
	}
	end, err := parseClock(raw, 1)
	if err != nil {
		return Window{}, err
	}
	if start >= end {
		return Window{}, fmt.Errorf("schedule: window start must be before end in %q", raw)
	}
	return Window{start: start, end: end, loc: location}, nil
}

// parseClock разбирает часть окна по индексу: 0 — начало, 1 — конец.
func parseClock(raw string, index int) (int, error) {
	parts := strings.Split(raw, "-")
	if len(parts) != 2 {
		return 0, fmt.Errorf("schedule: want HH:MM-HH:MM, got %q", raw)
	}
	clock, err := time.Parse("15:04", strings.TrimSpace(parts[index]))
	if err != nil {
		return 0, fmt.Errorf("schedule: invalid time %q in %q", parts[index], raw)
	}
	return clock.Hour()*60 + clock.Minute(), nil
}

// Contains сообщает, попадает ли момент в окно (по локальному времени окна).
func (w Window) Contains(t time.Time) bool {
	if w.loc == nil {
		return false
	}
	local := t.In(w.loc)
	minutes := local.Hour()*60 + local.Minute()
	return minutes >= w.start && minutes < w.end
}

// NextStart возвращает ближайший старт окна: сам момент, если он внутри окна,
// иначе следующий старт (сегодня или завтра).
func (w Window) NextStart(t time.Time) time.Time {
	if w.loc == nil {
		return t
	}
	local := t.In(w.loc)
	minutes := local.Hour()*60 + local.Minute()

	if minutes >= w.start && minutes < w.end {
		return t
	}

	hour, minute := w.start/60, w.start%60
	today := time.Date(local.Year(), local.Month(), local.Day(), hour, minute, 0, 0, w.loc)
	if minutes < w.start {
		return today
	}
	return time.Date(local.Year(), local.Month(), local.Day()+1, hour, minute, 0, 0, w.loc)
}

// String возвращает окно в формате HH:MM-HH:MM (таймзона отдельно).
func (w Window) String() string {
	if w.loc == nil {
		return ""
	}
	return fmt.Sprintf("%02d:%02d-%02d:%02d", w.start/60, w.start%60, w.end/60, w.end%60)
}

// Location возвращает таймзону окна.
func (w Window) Location() *time.Location {
	return w.loc
}
