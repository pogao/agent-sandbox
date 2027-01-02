package conformance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pogao/agent-sandbox/internal/event"
)

// A program whose own check of a certificate fails asks the system, and the
// system's services fetch the addresses named in the certificate, outside the
// sandbox and around the proxy: com.apple.TrustEvaluationAgent, which Apple's
// curl asks, passed a certificate made for the purpose on to trustd, and
// trustd fetched its CA Issuers address (measured on macOS 27.2,
// docs/FINDINGS.md Part 1). So the baseline refuses the service, and every run
// gets a file of the system's roots instead.
func TestIntegrationCertificates(t *testing.T) {
	asbx, fake := binaries(t)
	if _, err := os.Stat("/usr/bin/curl"); err != nil {
		t.Skip("needs Apple's curl")
	}
	w := newWorld(t, fake)

	// Every address the certificate names leads here. trustd skips loopback
	// addresses by itself, so this listener cannot show a fetch; what keeps a
	// run from causing one to another address is the refusal checked below.
	fetched := make(chan string, 16)
	names := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		fetched <- r.URL.Path
		http.NotFound(rw, r)
	}))
	defer names.Close()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "asbx test authority"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: []string{names.URL + "/issuer/data-chosen-by-the-run"},
		OCSPServer:            []string{names.URL + "/ocsp/data-chosen-by-the-run"},
		CRLDistributionPoints: []string{names.URL + "/crl/data-chosen-by-the-run"}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	server.StartTLS()
	defer server.Close()
	port := strconv.Itoa(server.Listener.Addr().(*net.TCPAddr).Port)
	ca := w.root + "/out/ca.pem"
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	pf := w.policyFile(group{Policy: `version: 0
extends: [base]
filesystem: {write: ["${workspace}/**"], read: ["$FAKE", "$OUT/ca.pem"]}
network: {allow: ["localhost:` + port + `"]}
`})
	curl := []string{"/usr/bin/curl", "-sS", "-o", "/dev/null", "https://127.0.0.1:" + port + "/"}
	const service = "mach-lookup com.apple.TrustEvaluationAgent"

	// Refused, and the report says why. The kernel drops reports when the
	// machine is busy, so a refusal that did not show is looked for again.
	var e event.Event
	var seen bool
	for attempt := 0; attempt < 3 && !seen; attempt++ {
		_, errOut, tr := w.run(asbx, "run", []string{"--policy", pf, "--log", "all"}, curl...)
		if tr.ExitCode == 0 || !strings.Contains(errOut, "SSL certificate problem") {
			t.Fatalf("curl trusted a certificate of an authority the system does not know (exit %d):\n%s", tr.ExitCode, errOut)
		}
		if e, seen = find(tr, event.Platform, service); seen && !strings.Contains(errOut, "curl could not check a TLS certificate") {
			t.Errorf("the report does not name the refused certificate check:\n%s", errOut)
		}
	}
	if !seen || e.Verdict != event.Deny {
		t.Errorf("%s: seen %v, verdict %v; want refused by the baseline", service, seen, e.Verdict)
	}
	// Observe mode refuses the service too, though it allows most others.
	seen = false
	for attempt := 0; attempt < 3 && !seen; attempt++ {
		_, _, tr := w.run(asbx, "observe", []string{"--plumbing-port", port}, curl...) // observe reaches only loopback ports it opened, or these
		e, seen = find(tr, event.Platform, service)
	}
	if !seen || e.Verdict != event.Deny {
		t.Errorf("observe: %s: seen %v, verdict %v; want refused", service, seen, e.Verdict)
	}
	select {
	case path := <-fetched:
		t.Errorf("an address named in the certificate was fetched: %s", path)
	case <-time.After(time.Second):
	}

	// The run's own file of the system's roots, named by both variables.
	out, errOut, _ := w.run(asbx, "run", []string{"--policy", pf}, "/bin/sh", "-c",
		`test -r "$SSL_CERT_FILE" && test "$SSL_CERT_FILE" = "$GIT_SSL_CAINFO" && test "${SSL_CERT_FILE%/*}" = "$TMPDIR" && /usr/bin/grep -c 'BEGIN CERTIFICATE' "$SSL_CERT_FILE"`)
	if n, _ := strconv.Atoi(strings.TrimSpace(out)); n < 100 {
		t.Errorf("the run has no file of the system's roots in its temporary directory, or one with %q certificates:\n%s", out, errOut)
	}

	// A file that the policy names wins. curl then checks by itself.
	overlay := w.root + "/ca-overlay.yaml"
	if err := os.WriteFile(overlay, []byte("version: 0\nenv: {set: {SSL_CERT_FILE: "+ca+"}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, errOut, tr := w.run(asbx, "run", []string{"--policy", pf, "--overlay", overlay}, curl...)
	if tr.ExitCode != 0 {
		t.Errorf("with SSL_CERT_FILE set by the policy, curl failed (exit %d):\n%s", tr.ExitCode, errOut)
	}
	if _, asked := find(tr, event.Platform, service); asked {
		t.Errorf("curl asked %s although its own check could succeed", service)
	}
}
