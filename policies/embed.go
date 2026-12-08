// Package policiesfs embeds the built-in policies.
package policiesfs

import "embed"

// FS contains the built-in *.yaml policies.
//
//go:embed *.yaml
var FS embed.FS
