package conformance

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/accesslog"
)

// logFile is an access log read back: its header, entries, and footer, if
// there is one.
type logFile struct {
	header  accesslog.Header
	entries []accesslog.Entry
	footer  *accesslog.Footer
	raw     []byte
}

func readLog(t *testing.T, path string) logFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lf := logFile{raw: data}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatalf("%s does not end with a whole line", path)
	}
	rows := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	for i, row := range rows {
		var kind struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(row, &kind); err != nil {
			t.Fatalf("line %d is not JSON: %q", i+1, row)
		}
		switch {
		case i == 0 && kind.Type == "header":
			json.Unmarshal(row, &lf.header)
		case i == 0:
			t.Fatalf("the first line is not a header: %q", row)
		case kind.Type == "footer" && i == len(rows)-1:
			lf.footer = new(accesslog.Footer)
			json.Unmarshal(row, lf.footer)
		case kind.Type != "":
			t.Fatalf("line %d is a %s in the middle of the log", i+1, kind.Type)
		default:
			var e accesslog.Entry
			dec := json.NewDecoder(bytes.NewReader(row))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&e); err != nil {
				t.Fatalf("line %d: %v: %q", i+1, err, row)
			}
			lf.entries = append(lf.entries, e)
		}
	}
	return lf
}

func (lf logFile) find(kind, target string) (accesslog.Entry, bool) {
	for _, e := range lf.entries {
		if e.Kind == kind && e.Target == target {
			return e, true
		}
	}
	return accesslog.Entry{}, false
}

// A run leaves its access log beside the trace, and says where it is.
func TestIntegrationAccessLog(t *testing.T) {
	asbx, fake := binaries(t)
	w := newWorld(t, fake)
	w.setup(group{Setup: []string{"write $OUT/private x"}})
	pf := w.policyFile(group{Policy: ordinary})
	_, errOut, tr := w.fakeRun(asbx, fake, "run", []string{"--policy", pf}, "read $OUT/private", "write $WS/ok x", "http http://denied.example/")
	lf := readLog(t, w.root+"/trace/"+accesslog.FileName)
	if lf.header.Mode != "enforce" || lf.header.Level != accesslog.Denied || lf.header.Workspace != w.dirs.Workspace || lf.header.PolicyHash != tr.PolicyHash {
		t.Errorf("header %+v", lf.header)
	}
	if e, ok := lf.find("fs.read", w.root+"/out/private"); !ok || e.Verdict != "deny" || e.Src != accesslog.Kernel || e.Proc != "fakeagent" || e.T.IsZero() {
		t.Errorf("the refused read: %+v, found %v", e, ok)
	}
	if e, ok := lf.find(accesslog.KindHTTP, "denied.example:80"); !ok || e.Verdict != "deny" || e.Status != 403 {
		t.Errorf("the refused request: %+v, found %v", e, ok)
	}
	if _, ok := lf.find("fs.write", w.dirs.Workspace+"/ok"); ok {
		t.Error("at the default level, an allowed write is logged")
	}
	if lf.footer == nil || lf.footer.Lines != len(lf.entries) || lf.footer.Heartbeats == 0 {
		t.Fatalf("footer %+v for %d entries", lf.footer, len(lf.entries))
	}
	if fi, err := os.Stat(w.root + "/trace/" + accesslog.FileName); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	last := strings.TrimSpace(errOut[strings.LastIndex(strings.TrimSpace(errOut), "\n")+1:])
	if !strings.HasPrefix(last, "asbx: ") || !strings.Contains(last, " entries in the access log, ") || !strings.HasSuffix(last, w.root+"/trace/"+accesslog.FileName) {
		t.Errorf("the last line of the run is %q", last)
	}
}
