package generate

import "testing"

func TestVolatile(t *testing.T) {
	for name, want := range map[string]string{
		// Random, by the way they are written.
		"go-build123456789":                                    "go-build*",
		".tmp-abc123":                                          ".tmp-*",
		".trace-2895163044":                                    ".trace-*",
		"tmpx3k_9dqa":                                          "tmp*",
		"tmp.AbCdEfGhIj":                                       "tmp.*",
		".tmpQz81Lm":                                           ".tmp*",
		"settings.json.tmp.4711.1767070000000":                 "settings.json.tmp.*",
		"settings.json.4711.tmp":                               "settings.json.*.tmp",
		"v0.1.0.zip1234567890.tmp":                             "v0.1.0.zip*.tmp",
		"prefs.plist.sb-1a2b3c4d-XyZabc":                       "prefs.plist.sb-*",
		"3f786850e387550fdab836ed7e6dc881de23001b":             "*",
		"9b74c9897bac770ffc029102a200c5de3f7868-a":             "*-a",
		"0f2b8c9e-1d5a-4c3b-9e8f-7a6b5c4d3e2f.jsonl":           "*.jsonl",
		"session-0f2b8c9e-1d5a-4c3b-9e8f-7a6b5c4d3e2f.log":     "session-*.log",
		"2026-12-30T04_33_00_123Z-debug-0.log":                 "*-debug-0.log",
		"2026-12-30T043300.log":                                "*.log",
		"dump-20261230T043300Z.txt":                            "dump-*.txt",
		"ses_4b1f3c2a5ffeXyZabCdEf1234":                        "ses_*",
		"01JGDC4V7ZK3M8N2P5Q6R7S8T9":                           "*",
		"snapshot-zsh-1767070000000-x7k2m9.sh":                 "snapshot-zsh-*.sh",
		"exp@v0.0.0-20240119083558-1b970713d09a":               "exp@v0.0.0-*",
		"xcrun_db-aBcDeFgH":                                    "xcrun_db-*",
		"0f2b8c9e-1d5a-4c3b-9e8f-7a6b5c4d3e2f-agent-9c1d2e3f4": "*-agent-*",

		// Fixed.
		"file01.txt": "", "sha256sum": "", "base64url.go": "", "x86_64": "", "arm64e": "", "python3.13": "",
		"go1.27.5.darwin-arm64": "", "MacOSX26.2.sdk": "", "libSystem.B.dylib": "", "README.md": "",
		"MyProjectSettings.json": "", "com.apple.dt.Xcode": "", "template.html": "", "tmpfiles": "",
		"settings.json.tmp": "", "Application Support": "", "v18.17.0": "", "opencode.db-wal": "",
		"PrivateFrameworks": "", "iPadOS": "", "id_ed25519": "", "content-v2": "", "sha512": "", "2026": "",
		"deadbeefcafe": "",
	} {
		got, ok := volatile(name)
		if want == "" {
			want = name
		}
		if got != want || ok != (want != name) {
			t.Errorf("volatile(%q) = %q, %v; want %q", name, got, ok, want)
		}
	}
}

func TestCompanionOf(t *testing.T) {
	beside := func(name string) bool { return name == "a.json" || name == ".rc" || name == "app.log" }
	for name, want := range map[string]string{
		"a.db-wal": "a.db", "a.db-shm": "a.db", "a.db-journal": "a.db",
		"a.json.lock": "a.json", "a.json.tmp.4711.99": "a.json", "a.json.backup.1767070000": "a.json",
		"a.json.4711.1767070000000.tmp": "a.json", "c.json.4711.tmp": "c.json", "c.json.tmp": "c.json",
		"a.json.aBcDeF": "a.json", ".rc.x81Lmq": ".rc", "app.log.1": "app.log",
		"a.json.schema": "", "b.json.aBcDeF": "", "notes.txt": "", ".tmp-abc123": "",
	} {
		if got, _ := companionOf(name, beside); got != want {
			t.Errorf("companionOf(%q) = %q, want %q", name, got, want)
		}
	}
}
