// Package version хранит сведения о сборке.
package version

var (
	// Version — версия сборки (ldflags).
	Version = "dev"
	// Commit — хеш коммита (ldflags).
	Commit = "none"
	// Date — дата сборки (ldflags).
	Date = "unknown"
)

// String возвращает человекочитаемую версию.
func String() string {
	return Version + " (" + Commit + ", " + Date + ")"
}
