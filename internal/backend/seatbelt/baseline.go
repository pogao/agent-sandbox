package seatbelt

import (
	"slices"
	"strings"
)

// The baseline is what every sandboxed process gets and the policy language
// has no word for (docs/design.md §5.2). It is fixed. Each widening after the
// first draft has an entry in docs/exception-ledger.jsonl.

// baselineOps are operations allowed whatever their argument.
var baselineOps = []string{
	"process-fork",
	"file-read-metadata", // rule 6: metadata is not controlled
	"file-test-existence",
	"sysctl-read",
	"pseudo-tty",
}

// baselineSelf are operations allowed only on processes in the same sandbox.
var baselineSelf = []string{"signal", "process-info*"}

// baselineMach are the system services a process may look up.
var baselineMach = []string{
	"com.apple.system.notification_center",
	"com.apple.system.opendirectoryd.libinfo", // user and group names
	"com.apple.logd",
}

// baselineIoctl are the devices that accept control calls.
var baselineIoctl = []string{`(literal "/dev/dtracehelper")`, `(literal "/dev/null")`, `(literal "/dev/tty")`, `(literal "/dev/ptmx")`, `(regex "^/dev/ttys[0-9]*$")`}

// baselineDeny are operations that "(deny default)" does not cover: without an
// explicit deny, a sandboxed process may read the hardware registry, with the
// serial number and the platform UUID, read NVRAM, and list other processes
// and the sockets they hold.
var baselineDeny = []string{
	"iokit-get-properties",
	"nvram-get",
	"process-info* (target others)",
}

// quietBaseline allows the operations no policy could act on, and does not
// report them even when allows are reported: they would only fill the kernel's
// log buffer, and it drops messages when full.
func quietBaseline(b *strings.Builder) {
	for _, op := range baselineOps {
		b.WriteString("(allow " + op + ")\n")
	}
}

func writeBaseline(b *strings.Builder, report, rule string) {
	quietBaseline(b)
	for _, op := range baselineSelf {
		b.WriteString("(allow " + op + " (target same-sandbox)" + report + ")\n")
	}
	for _, op := range baselineDeny {
		b.WriteString("(deny " + op + rule + ")\n")
	}
	b.WriteString("(allow mach-lookup" + report)
	for _, name := range baselineMach {
		b.WriteString("\n  (global-name " + quote(name) + ")")
	}
	b.WriteString(")\n(allow file-ioctl" + report + "\n  " + strings.Join(baselineIoctl, " ") + ")\n")
}

// BaselineAllows reports whether the baseline covers a platform event, given
// its raw operation and argument. Offline checks use it to count the events
// that neither the policy language nor the baseline can grant.
func BaselineAllows(op, arg string) bool {
	switch {
	case slices.Contains(baselineOps, op):
		return true
	case op == "mach-lookup":
		return slices.Contains(baselineMach, arg)
	case op == "signal" || strings.HasPrefix(op, "process-info"):
		return true // the log does not name the target
	case op == "file-ioctl":
		for _, dev := range []string{"/dev/dtracehelper", "/dev/null", "/dev/tty", "/dev/ptmx"} {
			if strings.HasPrefix(arg, "path:"+dev) {
				return true
			}
		}
	}
	return false
}
