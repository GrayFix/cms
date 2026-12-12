// Package migrations содержит goose-миграции, встроенные в бинарник cms.
package migrations

import "embed"

// FS — встроенная файловая система с SQL-миграциями.
//
//go:embed *.sql
var FS embed.FS
