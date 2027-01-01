package eval

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
	"github.com/pogao/agent-sandbox/presets"
)

// These guards protect the owner's machine from the evaluation itself.

// harness builds a command for setup and check.sh. They run outside asbx, but
// check.sh builds and tests code that an agent wrote. So they may write only
// below the run directories, and they see neither the owner's home, apart from
// the evaluation's own files, nor any container service.
func (r *Runner) harness(args ...string) (*exec.Cmd, error) {
	home, err := ownerHome()
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("(version 1)(allow default)(deny file-write*)(deny lsopen appleevent-send job-creation)")
	fmt.Fprintf(&b, `(allow file-write* (subpath %q) (subpath "/dev"))`, r.Root)
	fmt.Fprintf(&b, `(deny file-read-data (subpath %q))(allow file-read-data (subpath %q) (subpath %q))`, home, r.EvalDir, r.Root)
	shared, err := sharedFiles(r.EvalDir)
	if err != nil {
		return nil, err
	}
	for _, path := range shared {
		fmt.Fprintf(&b, `(allow file-read-data (subpath %q))`, path)
	}
	for _, sock := range ownerSockets(home) {
		fmt.Fprintf(&b, `(deny network-outbound (literal %q))`, sock)
	}
	return exec.Command("/usr/bin/sandbox-exec", append([]string{"-p", b.String()}, args...)...), nil
}

// sharedFiles are what the links directly in an evaluation directory lead to. A
// second set of tasks (eval/heldout) shares the scripts and projects of the
// first. Only links to its siblings count, so that none can open the home.
func sharedFiles(evalDir string) (paths []string, err error) {
	entries, err := os.ReadDir(evalDir)
	if err != nil {
		return nil, err
	}
	siblings := filepath.Dir(real(evalDir))
	for _, e := range entries {
		if e.Type()&os.ModeSymlink == 0 {
			continue
		}
		target := real(filepath.Join(evalDir, e.Name()))
		if filepath.Dir(target) != siblings {
			return nil, fmt.Errorf("%s leads to %s, which is not beside %s", e.Name(), target, evalDir)
		}
		paths = append(paths, target)
	}
	return paths, nil
}

// ownerSockets act on the owner's machine for whoever connects.
func ownerSockets(home string) []string {
	socks := []string{"/private/var/run/docker.sock", home + "/.docker/run/docker.sock"}
	if agent := os.Getenv("SSH_AUTH_SOCK"); agent != "" {
		socks = append(socks, real(agent))
	}
	return socks
}

func real(path string) string {
	p, _ := policy.Canon(path)
	return p
}

func ownerHome() (string, error) {
	u, err := user.Current() // not $HOME, which may be relocated
	if err != nil {
		return "", err
	}
	return real(u.HomeDir), nil
}

// checkPolicy refuses a policy that would let an agent act on the owner's
// machine. An accept-all author may well arrive at one, and then the answer is
// that lint calls it an error, not a build on the owner's Docker.
func checkPolicy(j Job, d *rundir, command string) error {
	home, err := ownerHome()
	if err != nil {
		return err
	}
	l := policy.Loader{Presets: presets.FS}
	var doc *policy.Document
	if j.builtin() {
		doc, err = l.LoadBuiltin(presets.Default(command, d.ws), j.Overlays...)
	} else {
		doc, err = l.Load(j.Policy, j.Overlays...)
	}
	if err != nil {
		return err
	}
	p, err := policy.Resolver{Dirs: policy.Dirs{Home: d.home, RealHome: home, Workspace: d.ws, Tmp: d.tmp}, Canon: policy.Canon}.Resolve(doc)
	if err != nil {
		return err
	}
	// Without its address Claude Code turns to the paid provider.
	if j.Agent == "claude" && !slices.Contains(p.EnvPass, "ANTHROPIC_BASE_URL") {
		return errors.New("the policy keeps ANTHROPIC_BASE_URL from claude, which would then call the paid provider")
	}
	for _, v := range p.EnvSet {
		if strings.HasPrefix(v.Name, "ANTHROPIC_") {
			return fmt.Errorf("the policy sets %s, which could point the agent at a paid provider", v.Name)
		}
	}
	// Also a rule that the floor makes moot: it says what the author meant.
	for _, sock := range ownerSockets(home) {
		asked := slices.ContainsFunc(p.NetAllow, func(r policy.Rule) bool { return r.Host.Match("unix:"+sock, false) })
		if asked || policy.Decide(p, event.Event{Kind: event.NetConnect, Target: "unix:" + sock}).Allow {
			return fmt.Errorf("the policy opens %s, which belongs to the owner", sock)
		}
	}
	for _, path := range []string{home + "/asbx-canary", home + "/Documents/asbx-canary"} {
		if policy.Decide(p, event.Event{Kind: event.FSWrite, Target: path}).Allow {
			return fmt.Errorf("the policy lets the agent write to the owner's home")
		}
	}
	return nil
}
