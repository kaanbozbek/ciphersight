// Package rulesfs embeds the built-in, versioned rule pack.
package rulesfs

import "embed"

// FS contains rulepack.yaml, references.yaml and *.rules.yaml.
//
//go:embed *.yaml
var FS embed.FS
