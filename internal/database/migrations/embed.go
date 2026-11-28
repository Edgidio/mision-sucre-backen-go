package migrations

import "embed"

// Files holds schema migrations in the API binary so startup does not depend on its working directory.
//
//go:embed *.sql
var Files embed.FS
