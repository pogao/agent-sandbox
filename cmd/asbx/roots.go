package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os/exec"
	"path/filepath"
)

// Apple's curl, git, python3, and ruby check a server's certificate against
// /etc/ssl/cert.pem, which on macOS 27.2 is OpenBSD's list of 2021 and lacks
// newer roots, and ask com.apple.TrustEvaluationAgent when that check fails.
// Go without SSL_CERT_FILE asks trustd. The baseline refuses both services,
// because they fetch the addresses named in the certificate they are given,
// around the proxy (docs/FINDINGS.md, Part 1). So every run gets a file of the
// roots the system trusts, and the variables that name such a file point at it.

// rootsKeychain holds the roots the system trusts. Its certificates are public.
const rootsKeychain = "/System/Library/Keychains/SystemRootCertificates.keychain"

// rootsFile is the file's name in the run's temporary directory.
const rootsFile = "asbx-roots.pem"

// rootVars name a file of trusted roots: OpenSSL, the curl program, Go 1.27 or
// later, uv, and rustls read the first, git the second. Apple's python3 and
// ruby read neither.
var rootVars = []string{"SSL_CERT_FILE", "GIT_SSL_CAINFO"}

// exportRoots returns the certificates of the system's root store as PEM. It is
// a variable so that tests do not depend on the machine.
var exportRoots = func() ([]byte, error) {
	return exec.Command("/usr/bin/security", "find-certificate", "-a", "-p", rootsKeychain).Output()
}

// writeRoots writes the system's trusted roots into dir, and returns the file.
// A directory given with --tmp may hold what an earlier run left there, such
// as a link in the file's place, so what is there is replaced, never followed.
func writeRoots(dir string) (string, error) {
	data, err := exportRoots()
	if err != nil {
		return "", err
	}
	roots, n := selfSigned(data)
	if n == 0 {
		return "", errors.New("the system's root store holds no certificate")
	}
	return filepath.Join(dir, rootsFile), createFresh(dir, rootsFile, string(roots), 0o644, true)
}

// selfSigned keeps the certificates of authorities that issued themselves.
// The store also holds an intermediate that Apple uses to sign programs, which
// is no root. A root's own signature is not checked: some of the oldest use
// SHA-1, and a root is trusted for its key, not for its signature.
func selfSigned(data []byte) (out []byte, n int) {
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			return out, n
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if block.Type != "CERTIFICATE" || err != nil || !c.IsCA || !bytes.Equal(c.RawIssuer, c.RawSubject) {
			continue
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
		n++
	}
}

// pointAtRoots sets the variables that name a file of roots, unless the
// environment names one already: what the policy sets or passes stays.
func pointAtRoots(env map[string]string, file string) {
	for _, name := range rootVars {
		if _, ok := env[name]; !ok {
			env[name] = file
		}
	}
}
