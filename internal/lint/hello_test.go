package lint

import (
	"strings"
	"testing"
)

// Each entry of network.encrypted_hello gets a warning that says what it
// opens, and counts as a way out for the exposure check while its host may be
// reached.
func TestEncryptedHelloLint(t *testing.T) {
	has := func(fs []Finding, check string) *Finding {
		for i, f := range fs {
			if f.Check == check && f.Severity == Warning {
				return &fs[i]
			}
		}
		return nil
	}
	fs := lintText(t, "network: {allow: [www.example.com, docs.example.com], encrypted_hello: [www.example.com, 'docs.example.com:8443']}\n")
	var named []string
	for _, f := range fs {
		if f.Check == EncryptedHello {
			named = append(named, f.Rule)
			if f.Severity != Warning || !strings.Contains(f.Message, EncryptedHelloRisk) {
				t.Errorf("%s %s: %s", f.Severity, f.Rule, f.Message)
			}
		}
	}
	if len(named) != 2 || !strings.Contains(named[0]+named[1], "www.example.com") || !strings.Contains(named[0]+named[1], "docs.example.com:8443") {
		t.Errorf("warned of %v", named)
	}
	if f := has(lintText(t, "network: {allow: [www.example.com]}\n"), EncryptedHello); f != nil {
		t.Errorf("without the key: %+v", f)
	}

	const notes = "filesystem: {read: ['~/notes/**']}\n"
	if f := has(lintText(t, notes+"network: {allow: [www.example.com], encrypted_hello: [www.example.com]}\n"), ExposureCheck); f == nil || !strings.Contains(f.Message, "network.encrypted_hello") {
		t.Errorf("exposure: %+v", f)
	}
	for _, miss := range []string{
		"network: {allow: [www.example.com]}\n",                                      // no entry
		"network: {allow: [docs.example.com], encrypted_hello: [www.example.com]}\n", // its host may not be reached
		"network: {allow: [www.example.com], encrypted_hello: ['www.example.com:8443']}\n",
	} {
		if f := has(lintText(t, notes+miss), ExposureCheck); f != nil {
			t.Errorf("%s: exposure %s", miss, f.Message)
		}
	}
}
