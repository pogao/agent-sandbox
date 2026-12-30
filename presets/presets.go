// Package presets embeds the policy files that extends can name.
package presets

import "embed"

//go:embed *.yaml agent toolchain
var FS embed.FS
