// Package presets embeds the policy files that extends can name.
package presets

import "embed"

//go:embed *.yaml
var FS embed.FS
