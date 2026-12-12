package auth

import (
	"fmt"
	"regexp"
	"strings"
)

// GroupFilterKind — способ фильтрации групп ADFS.
type GroupFilterKind string

const (
	GroupFilterNone   GroupFilterKind = "none"
	GroupFilterPrefix GroupFilterKind = "prefix"
	GroupFilterRegexp GroupFilterKind = "regexp"
)

// GroupFilter оставляет только группы, подходящие под префикс или regexp.
type GroupFilter struct {
	kind    GroupFilterKind
	prefix  string
	pattern *regexp.Regexp
}

// NewGroupFilter проверяет и создаёт фильтр групп.
func NewGroupFilter(kind, value string) (*GroupFilter, error) {
	kindValue := GroupFilterKind(strings.ToLower(strings.TrimSpace(kind)))
	value = strings.TrimSpace(value)
	switch kindValue {
	case "", GroupFilterNone:
		return &GroupFilter{kind: GroupFilterNone}, nil
	case GroupFilterPrefix:
		if value == "" {
			return nil, fmt.Errorf("group filter prefix is empty")
		}
		return &GroupFilter{kind: GroupFilterPrefix, prefix: value}, nil
	case GroupFilterRegexp:
		if value == "" {
			return nil, fmt.Errorf("group filter regexp is empty")
		}
		compiled, err := regexp.Compile(value)
		if err != nil {
			return nil, fmt.Errorf("group filter regexp: %w", err)
		}
		return &GroupFilter{kind: GroupFilterRegexp, pattern: compiled}, nil
	default:
		return nil, fmt.Errorf("unknown group filter type %q", kind)
	}
}

// Apply возвращает только подходящие группы. Без фильтра возвращает исходный
// список без изменений.
func (f *GroupFilter) Apply(groups []string) []string {
	if f == nil || f.kind == GroupFilterNone {
		return groups
	}
	out := make([]string, 0, len(groups))
	for _, group := range groups {
		switch f.kind {
		case GroupFilterPrefix:
			if strings.HasPrefix(group, f.prefix) {
				out = append(out, group)
			}
		case GroupFilterRegexp:
			if f.pattern != nil && f.pattern.MatchString(group) {
				out = append(out, group)
			}
		}
	}
	return out
}
