// Package migrations embeds the versioned SQL files so that the schema shipped
// in the binaries is always the schema reviewed in this directory.
package migrations

import "embed"

// FS holds every NNN_name.sql migration file.
//
//go:embed *.sql
var FS embed.FS
