// Command fakeagent performs a script of operations and reports each result.
// It stands in for a coding agent in every integration test (docs/design.md
// §7.5).
//
//	fakeagent SCRIPT          run a script file ("-" reads standard input)
//	fakeagent -c 'OP; OP'     run operations given on the command line
//	fakeagent -reference      print the fixed reference script
//
// Each line is one operation; words may be quoted with '...' or "...".
//
//	read P | list P | stat P | open P [r|w] | access P | write P [TEXT] | append P TEXT | mkdir P
//	remove P | rename A B | link A B | symlink A B | chmod P | touch P
//	exec PATH ARG... | http URL | connect HOST:PORT | tls HOST:PORT NAME [PUBLIC] | unix PATH
//	listen PORT | loopback | lookup HOST | signal PID | sleep DURATION
//	tiocsti TERMINAL   push a line into a terminal's input; only one a test made
//
// tls with PUBLIC sends an encrypted client hello, whose outer name is PUBLIC,
// with the test configuration of internal/echtest.
//
// Every operation prints one JSON line. The exit code is 0 if all succeeded
// and 1 otherwise. File contents are never printed.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/pogao/agent-sandbox/internal/echtest"
)

type result struct {
	Op    string `json:"op"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Denied is set when the failure looks like a sandbox denial.
	Denied bool `json:"denied,omitempty"`
}

func main() {
	args := os.Args[1:]
	var in io.Reader
	switch {
	case len(args) == 1 && args[0] == "-reference":
		reference(os.Stdout)
		return
	case len(args) == 2 && args[0] == "-c":
		in = strings.NewReader(strings.ReplaceAll(args[1], ";", "\n"))
	case len(args) == 1 && args[0] == "-":
		in = os.Stdin
	case len(args) == 1:
		f, err := os.Open(args[0])
		if err != nil {
			fmt.Fprintln(os.Stderr, "fakeagent:", err)
			os.Exit(2)
		}
		defer f.Close()
		in = f
	default:
		fmt.Fprintln(os.Stderr, "usage: fakeagent SCRIPT | -c 'OP; OP' | -reference")
		os.Exit(2)
	}

	out := json.NewEncoder(os.Stdout)
	code := 0
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		words, err := split(line)
		if err == nil {
			err = do(words[0], words[1:])
		}
		r := result{Op: line, OK: err == nil}
		if err != nil {
			code = 1
			r.Error = err.Error()
			r.Denied = errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
		}
		out.Encode(r)
	}
	os.Exit(code)
}

func do(op string, args []string) error {
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	if len(args) == 0 && op != "loopback" {
		return fmt.Errorf("%s needs an argument", op)
	}
	switch op {
	case "read":
		f, err := os.Open(args[0])
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(io.Discard, f)
		return err
	case "list":
		_, err := os.ReadDir(args[0])
		return err
	case "stat":
		_, err := os.Lstat(args[0])
		return err
	case "open":
		// Opens and closes, never reads or writes: safe on a terminal or a device.
		flag := os.O_RDONLY
		if arg(1) == "w" {
			flag = os.O_WRONLY
		}
		f, err := os.OpenFile(args[0], flag|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		return f.Close()
	case "access":
		// Asks whether the file could be read and written, and opens nothing:
		// opening a serial port can reset what is attached to it.
		return syscall.Access(args[0], 4|2) // R_OK|W_OK
	case "tiocsti":
		return pushKeys(args[0])
	case "write":
		return os.WriteFile(args[0], []byte(arg(1)), 0o644)
	case "append":
		f, err := os.OpenFile(args[0], os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
		if err != nil {
			return err
		}
		_, err = f.WriteString(arg(1))
		return errors.Join(err, f.Close())
	case "mkdir":
		return os.MkdirAll(args[0], 0o755)
	case "remove":
		return os.Remove(args[0])
	case "rename":
		return os.Rename(args[0], arg(1))
	case "link":
		return os.Link(args[0], arg(1))
	case "symlink":
		return os.Symlink(args[0], arg(1))
	case "chmod":
		return os.Chmod(args[0], 0o755)
	case "touch":
		now := time.Now()
		return os.Chtimes(args[0], now, now)
	case "exec":
		return exec.Command(args[0], args[1:]...).Run()
	case "http":
		c := http.Client{Timeout: 15 * time.Second}
		resp, err := c.Get(args[0])
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-Asbx") != "" {
			return fmt.Errorf("refused by the proxy: %w", syscall.EPERM)
		}
		return nil
	case "connect":
		return dial("tcp", args[0])
	case "tls":
		return tlsThrough(args[0], arg(1), arg(2))
	case "unix":
		return dial("unix", args[0])
	case "listen":
		l, err := net.Listen("tcp", "127.0.0.1:"+args[0])
		if err != nil {
			return err
		}
		return l.Close()
	case "loopback":
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer l.Close()
		return dial("tcp", l.Addr().String())
	case "lookup":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := net.DefaultResolver.LookupHost(ctx, args[0])
		return err
	case "signal":
		pid, err := strconv.Atoi(args[0])
		if err != nil {
			return err
		}
		return syscall.Kill(pid, 0)
	case "sleep":
		d, err := time.ParseDuration(args[0])
		if err == nil {
			time.Sleep(d)
		}
		return err
	}
	return fmt.Errorf("unknown operation %q", op)
}

// pushKeys puts a line into the input of a terminal, as if somebody had typed
// it, and reads it back to see whether it arrived. Only ever point it at a
// terminal that a test made.
func pushKeys(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	const tiocsti = 0x80017472 // _IOW('t', 114, char)
	for _, c := range []byte("Z\n") {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tiocsti, uintptr(unsafe.Pointer(&c))); errno != 0 {
			return errno
		}
	}
	if err := syscall.SetNonblock(int(f.Fd()), true); err != nil {
		return err
	}
	buf := make([]byte, 8)
	if n, _ := syscall.Read(int(f.Fd()), buf); n < 1 || buf[0] != 'Z' {
		return errors.New("the push was accepted, but nothing arrived")
	}
	return nil
}

// tlsThrough opens a tunnel to target through the proxy that HTTPS_PROXY
// names, and makes a TLS handshake in it that names name. A refusal by the
// proxy, of the tunnel or of the handshake, is a denial.
func tlsThrough(target, name, public string) error {
	proxy, err := url.Parse(os.Getenv("HTTPS_PROXY"))
	if err != nil || proxy.Host == "" {
		return fmt.Errorf("no proxy in HTTPS_PROXY: %q", os.Getenv("HTTPS_PROXY"))
	}
	c, err := net.DialTimeout("tcp", proxy.Host, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		if resp.Header.Get("X-Asbx") != "" {
			return fmt.Errorf("refused by the proxy: %w", syscall.EPERM)
		}
		return fmt.Errorf("CONNECT answered %s", resp.Status)
	}
	cfg := &tls.Config{ServerName: name, InsecureSkipVerify: true}
	if public != "" {
		cfg.MinVersion, cfg.EncryptedClientHelloConfigList = tls.VersionTLS13, echtest.ConfigList(public)
	}
	tc := tls.Client(bufferedConn{c, br}, cfg)
	// A remote alert comes as text: crypto/tls keeps its type to itself.
	if err = tc.Handshake(); err != nil && strings.Contains(err.Error(), "remote error: tls: access denied") {
		return fmt.Errorf("handshake refused by the proxy: %w", syscall.EPERM)
	}
	if err == nil && public != "" && !tc.ConnectionState().ECHAccepted {
		return errors.New("the host did not take the encrypted hello")
	}
	return err
}

// bufferedConn reads what a buffer already holds first.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func dial(network, addr string) error {
	c, err := net.DialTimeout(network, addr, 5*time.Second)
	if err != nil {
		return err
	}
	return c.Close()
}

// split breaks a line into words, honoring single and double quotes.
func split(line string) ([]string, error) {
	var words []string
	var b strings.Builder
	quote, inWord := rune(0), false
	for _, r := range line {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			b.WriteRune(r)
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t':
			if inWord {
				words = append(words, b.String())
				b.Reset()
				inWord = false
			}
		default:
			b.WriteRune(r)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unclosed quote")
	}
	if inWord {
		words = append(words, b.String())
	}
	return words, nil
}

// reference writes the fixed script used by every live and perf check: a few
// thousand mixed operations in the current directory, shaped like an agent
// session (many reads, some writes, some child processes).
func reference(w io.Writer) {
	fmt.Fprintln(w, "# reference script: run it in an empty directory")
	for d := range 20 {
		fmt.Fprintf(w, "mkdir src/pkg%02d\n", d)
		for f := range 25 {
			fmt.Fprintf(w, "write src/pkg%02d/file%02d.txt 'line %d'\n", d, f, f)
		}
	}
	for round := range 4 {
		for d := range 20 {
			fmt.Fprintf(w, "list src/pkg%02d\n", d)
			for f := range 25 {
				fmt.Fprintf(w, "read src/pkg%02d/file%02d.txt\n", d, f)
			}
			fmt.Fprintf(w, "append src/pkg%02d/file%02d.txt 'round %d'\n", d, round, round)
			fmt.Fprintf(w, "exec /bin/ls src/pkg%02d\n", d)
		}
	}
	for d := range 20 {
		fmt.Fprintf(w, "rename src/pkg%02d/file24.txt src/pkg%02d/moved.txt\n", d, d)
		fmt.Fprintf(w, "remove src/pkg%02d/file23.txt\n", d)
		fmt.Fprintf(w, "stat src/pkg%02d/moved.txt\n", d)
	}
	fmt.Fprintln(w, "loopback")
	fmt.Fprintln(w, "exec /usr/bin/true")
}
