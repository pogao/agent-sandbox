package main

import (
	"archive/zip"
	"bytes"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeGoProxy serves one module, example.test/hello v1.0.0, below /go as
// pkgwarden does, and records what was asked.
func fakeGoProxy(t *testing.T) (addr string, asked func() []string) {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, text := range map[string]string{
		"go.mod":   "module example.test/hello\n\ngo 1.21\n",
		"hello.go": "package hello\n\nfunc Hello() string { return \"hello\" }\n",
	} {
		w, err := z.Create("example.test/hello@v1.0.0/" + name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(text))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"/go/example.test/hello/@v/list":        []byte("v1.0.0\n"),
		"/go/example.test/hello/@v/v1.0.0.info": []byte(`{"Version":"v1.0.0","Time":"2024-01-01T00:00:00Z"}`),
		"/go/example.test/hello/@v/v1.0.0.mod":  []byte("module example.test/hello\n\ngo 1.21\n"),
		"/go/example.test/hello/@v/v1.0.0.zip":  buf.Bytes(),
	}
	var mu sync.Mutex
	var paths []string
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if data, ok := files[r.URL.Path]; ok {
			w.Write(data)
			return
		}
		http.NotFound(w, r)
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(paths)
	}
}

// docs/package-proxy-plan.md, unit 3: go get works in the sandbox through a
// proxy with pkgwarden's layout, with no GOPROXY in the policy, and with
// --package-proxy in place of a policy file.
func TestIntegrationPackageProxyGo(t *testing.T) {
	if os.Getenv("ASBX_INTEGRATION") != "1" {
		t.Skip("set ASBX_INTEGRATION=1 (or run make integration)")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("the sandbox exists only on macOS")
	}
	if out, err := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true").CombinedOutput(); err != nil {
		t.Skipf("the sandbox cannot be applied here, perhaps because the tests are themselves sandboxed: %s", out)
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("needs go")
	}
	root, err := os.MkdirTemp("/private/tmp", "asbx-packages-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	bin, home := root+"/bin", root+"/home"
	for _, d := range []string{bin, home} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("go", "build", "-o", bin+"/asbx", "github.com/pogao/agent-sandbox/cmd/asbx").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	addr, asked := fakeGoProxy(t)

	for _, c := range []struct {
		name string
		args func(ws string) []string
	}{
		{"a policy file with toolchain/go", func(ws string) []string {
			policy := ws + "/../policy.yaml"
			write(t, policy, "version: 0\nextends: [base, toolchain/go, toolchain/homebrew]\nfilesystem: {write: ['${workspace}/**']}\n"+
				"env: {set: {GONOSUMDB: example.test}}\npackages: {proxy: 'http://"+addr+"'}\n")
			return []string{"--policy", policy}
		}},
		{"--package-proxy with the built-in default", func(ws string) []string {
			overlay := ws + "/../overlay.yaml"
			// The default's throwaway home may not be written, so Go's stores go
			// to the run's temporary directory.
			write(t, overlay, "version: 0\nenv: {set: {GOPATH: '${tmp}/go', GOCACHE: '${tmp}/go-build', GONOSUMDB: example.test}}\n")
			return []string{"--package-proxy", "http://" + addr + "/", "--overlay", overlay}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, err := os.MkdirTemp(root, "case-")
			if err != nil {
				t.Fatal(err)
			}
			ws := dir + "/ws"
			write(t, ws+"/go.mod", "module example.test/app\n\ngo 1.21\n")
			before := len(asked())
			args := append([]string{"run", "--workspace", ws, "--out", dir + "/run"}, c.args(ws)...)
			cmd := exec.Command(bin+"/asbx", append(args, "--", "go", "get", "example.test/hello@v1.0.0")...)
			cmd.Dir = ws
			cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool {
				return strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "GO")
			}), "HOME="+home)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			mod, _ := os.ReadFile(ws + "/go.mod")
			if !strings.Contains(string(mod), "example.test/hello v1.0.0") {
				t.Errorf("go.mod:\n%s\nasbx:\n%s", mod, out)
			}
			if got := asked()[before:]; !slices.Contains(got, "/go/example.test/hello/@v/v1.0.0.zip") {
				t.Errorf("the proxy was asked for %v\nasbx:\n%s", got, out)
			}
			t.Logf("%s", out)
		})
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(path[:strings.LastIndex(path, "/")], 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}
