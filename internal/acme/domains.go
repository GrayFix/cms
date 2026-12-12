package acme

import (
	"net"
	"sort"
	"strings"

	"golang.org/x/net/idna"

	"cms/internal/domain"
)

// maxDomainLength — ограничение длины DNS-имени.
const maxDomainLength = 253

// NormalizeDomains приводит домены к lowercase/Punycode, убирает дубли и
// добавляет apex для wildcard. Для `*.example.com` в результат попадут и
// `*.example.com`, и `example.com`: wildcard не покрывает apex.
func NormalizeDomains(domains []string) ([]string, error) {
	if len(domains) == 0 {
		return nil, domain.Validation(domain.FieldError{Field: "domains", Message: "at least one domain is required"})
	}

	seen := make(map[string]struct{}, len(domains)*2)
	for _, raw := range domains {
		normalized, apex, err := normalizeDomain(raw)
		if err != nil {
			return nil, err
		}
		seen[normalized] = struct{}{}
		if apex != "" {
			seen[apex] = struct{}{}
		}
	}

	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out, nil
}

// normalizeDomain нормализует один домен и возвращает apex для wildcard.
func normalizeDomain(raw string) (normalized, apex string, err error) {
	value := strings.TrimSpace(raw)
	value = strings.TrimSuffix(value, ".")
	value = strings.ToLower(value)
	if value == "" {
		return "", "", domain.Validation(domain.FieldError{Field: "domains", Message: "domain must not be empty"})
	}

	wildcard := strings.HasPrefix(value, "*.")
	if wildcard {
		value = strings.TrimPrefix(value, "*.")
	}
	if strings.Contains(value, "*") {
		return "", "", domain.Validation(domain.FieldError{Field: "domains", Message: "'*' is allowed only as the leftmost label"})
	}
	if net.ParseIP(value) != nil {
		return "", "", domain.Validation(domain.FieldError{Field: "domains", Message: "IP addresses are not supported"})
	}

	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil {
		return "", "", domain.Validation(domain.FieldError{Field: "domains", Message: "invalid internationalized domain name"})
	}
	if err := validateASCII(ascii); err != nil {
		return "", "", err
	}
	if !wildcard {
		return ascii, "", nil
	}

	ascii = "*." + ascii
	if strings.Count(ascii, ".") < 2 {
		return "", "", domain.Validation(domain.FieldError{Field: "domains", Message: "wildcard must cover a second-level domain"})
	}
	return ascii, strings.TrimPrefix(ascii, "*."), nil
}

// validateASCII проверяет длину и допустимые символы DNS-имени.
func validateASCII(name string) error {
	if len(name) == 0 || len(name) > maxDomainLength {
		return domain.Validation(domain.FieldError{Field: "domains", Message: "invalid domain length"})
	}

	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return domain.Validation(domain.FieldError{Field: "domains", Message: "domain must contain at least two labels"})
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return domain.Validation(domain.FieldError{Field: "domains", Message: "invalid domain label length"})
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return domain.Validation(domain.FieldError{Field: "domains", Message: "domain label must not start or end with a hyphen"})
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return domain.Validation(domain.FieldError{Field: "domains", Message: "domain contains invalid characters"})
		}
	}
	return nil
}
