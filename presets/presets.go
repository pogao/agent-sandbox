// Package presets embeds the policy files that extends can name.
//
// A preset never lists a host under which anybody can get a name, such as
// *.github.io; a paste site, a webhook catcher, a tunnel, or a file drop; a
// loopback port or a socket of a service that acts for whoever connects, such
// as localhost:9222 or the Docker socket; or a Mach service that lint calls an
// error. lint's TestPresetsHaveNoErrors checks what it can of this.
package presets

import "embed"

//go:embed *.yaml agent toolchain
var FS embed.FS
