package seatbelt

import (
	"os"
	"slices"
	"strings"
	"syscall"
)

// OtherTerminals lists the terminals that exist when a run starts, except the
// ones this process uses: its standard input, output, and error, and its
// controlling terminal. The others belong to other windows. A run that may open
// one can read what is typed there, a password at a sudo prompt included, and
// write to that window's screen.
//
// Like the ports in use, the list is taken once. A window opened during the run
// is not on it: a known gap.
func OtherTerminals() ([]string, error) {
	var own []uint64
	for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		if dev, ok := charDevice(f); ok {
			own = append(own, dev)
		}
	}
	if f, err := os.OpenFile("/dev/tty", os.O_RDONLY|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0); err == nil {
		if dev, ok := charDevice(f); ok {
			own = append(own, dev)
		}
		f.Close()
	}
	entries, err := os.ReadDir("/dev")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !isTerminalName(e.Name()) {
			continue
		}
		path := "/dev/" + e.Name()
		var st syscall.Stat_t
		if syscall.Stat(path, &st) != nil || slices.Contains(own, uint64(st.Rdev)) {
			continue
		}
		out = append(out, path)
	}
	return out, nil
}

// isTerminalName matches every name that base's /dev/ttys* grants: the
// pseudo-terminals ttys000 and up, and the old ones, ttys0 to ttysf.
func isTerminalName(name string) bool {
	rest, ok := strings.CutPrefix(name, "ttys")
	return ok && rest != ""
}

func charDevice(f *os.File) (uint64, bool) {
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFCHR {
		return 0, false
	}
	return uint64(st.Rdev), true
}
