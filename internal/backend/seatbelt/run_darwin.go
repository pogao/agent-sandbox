package seatbelt

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/pogao/agent-sandbox/internal/backend"
)

const sandboxExec = "/usr/bin/sandbox-exec"

// New returns the Seatbelt backend.
func New() backend.Backend { return seatbelt{} }

type seatbelt struct{}

func (seatbelt) Name() string { return "seatbelt" }

func (seatbelt) Available() error {
	out, err := exec.Command(sandboxExec, "-p", "(version 1)(allow default)", "/usr/bin/true").CombinedOutput()
	if err != nil {
		return fmt.Errorf("sandbox-exec cannot apply a profile here, perhaps because this process is already sandboxed: %s", bytes.TrimSpace(out))
	}
	return nil
}

func (s seatbelt) Run(ctx context.Context, spec backend.Spec) (*backend.Result, error) {
	begin := time.Now()
	id := make([]byte, 8)
	rand.Read(id)
	opts := Options{Tag: "asbx-" + hex.EncodeToString(id), PlumbingPorts: spec.PlumbingPorts, ReportAllows: spec.ReportAllows}
	busy, err := busyPorts()
	if err != nil {
		return nil, err
	}
	opts.BusyPorts = slices.DeleteFunc(busy, func(p int) bool { return slices.Contains(spec.PlumbingPorts, p) })

	var text string
	if spec.Mode == backend.Observe {
		text, err = CompileObserve(spec.Policy, ObserveOptions{Options: opts, AllowWrite: spec.AllowWrite, DenyRead: spec.DenyRead})
	} else {
		text, err = Compile(spec.Policy, opts)
	}
	if err != nil {
		return nil, err
	}
	file, err := os.CreateTemp("", "asbx-*.sb")
	if err != nil {
		return nil, err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(text)
	if err := errors.Join(err, file.Close()); err != nil {
		return nil, err
	}

	log, err := startCollector(opts.Tag)
	if err != nil {
		return nil, err
	}
	res := &backend.Result{BusyPorts: opts.BusyPorts, Start: time.Now()}
	res.Startup = res.Start.Sub(begin)
	code, runErr := launch(ctx, spec, file.Name())
	res.End = time.Now()
	res.ExitCode = code
	got := log.finish()
	res.Records, res.Heartbeats, res.HeartbeatsLost, res.Incomplete = got.records, got.beats, got.beatsLost, got.incomplete
	return res, runErr
}

// launch runs the command and returns its exit code, 128+n for signal n.
func launch(ctx context.Context, spec backend.Spec, profile string) (int, error) {
	cmd := exec.Command(sandboxExec, append([]string{"-f", profile}, spec.Argv...)...)
	cmd.Dir, cmd.Env = spec.Dir, spec.Env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = spec.Stdin, spec.Stdout, spec.Stderr

	// On a terminal the command shares the foreground process group, so the
	// terminal delivers Ctrl-C and resizes to it directly. Otherwise it gets
	// its own group, so that everything it leaves behind can be stopped.
	interactive := spec.Stdin != nil && term.IsTerminal(int(spec.Stdin.Fd()))
	if !interactive {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(signals)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	target := cmd.Process.Pid
	if !interactive {
		target = -target
		defer stopGroup(cmd.Process.Pid)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := ctx.Done()
	for {
		select {
		case err := <-done:
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				return 0, err
			}
			ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if ws.Signaled() {
				return 128 + int(ws.Signal()), nil
			}
			return ws.ExitStatus(), nil
		case sig := <-signals:
			if interactive && (sig == syscall.SIGINT || sig == syscall.SIGQUIT) {
				continue // the terminal already sent it
			}
			syscall.Kill(target, sig.(syscall.Signal))
		case <-stop:
			syscall.Kill(target, syscall.SIGTERM)
			stop = nil
			time.AfterFunc(5*time.Second, func() { syscall.Kill(target, syscall.SIGKILL) })
		}
	}
}

// stopGroup ends processes the command left running in its own group.
func stopGroup(pgid int) {
	if syscall.Kill(-pgid, syscall.SIGTERM) != nil {
		return // nothing left
	}
	for range 20 {
		time.Sleep(50 * time.Millisecond)
		if syscall.Kill(-pgid, 0) != nil {
			return
		}
	}
	syscall.Kill(-pgid, syscall.SIGKILL)
}

// busyPorts lists the TCP ports something on this machine is listening on.
func busyPorts() ([]int, error) {
	out, err := exec.Command("/usr/sbin/netstat", "-an", "-p", "tcp").Output()
	if err != nil {
		return nil, fmt.Errorf("listing ports in use: %w", err)
	}
	return parseNetstat(string(out)), nil
}

func parseNetstat(out string) []int {
	var ports []int
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[5] != "LISTEN" {
			continue
		}
		if p, err := strconv.Atoi(f[3][strings.LastIndexByte(f[3], '.')+1:]); err == nil {
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}
