package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// certPEM makes a certificate for name, signed by parent, or by itself.
func certPEM(t *testing.T, name string, ca bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) ([]byte, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), c, key
}

func TestWriteRoots(t *testing.T) {
	root, rootCert, rootKey := certPEM(t, "a root", true, nil, nil)
	intermediate, _, _ := certPEM(t, "an intermediate", true, rootCert, rootKey)
	leaf, _, _ := certPEM(t, "a self-signed leaf", false, nil, nil)
	other, _, _ := certPEM(t, "another root", true, nil, nil)
	store := strings.Join([]string{string(root), string(intermediate), "junk\n", string(leaf), string(other)}, "")

	defer func(f func() ([]byte, error)) { exportRoots = f }(exportRoots)
	exportRoots = func() ([]byte, error) { return []byte(store), nil }
	dir := t.TempDir()
	file, err := writeRoots(dir)
	if err != nil {
		t.Fatal(err)
	}
	if file != filepath.Join(dir, "asbx-roots.pem") {
		t.Errorf("file %s", file)
	}
	data, _ := os.ReadFile(file)
	if got, want := string(data), string(root)+string(other); got != want {
		t.Errorf("the file holds something other than the two roots:\n%s", got)
	}

	// A run given the same directory with --tmp may have put a link in the
	// file's place. asbx replaces it and leaves where it led alone.
	target := filepath.Join(t.TempDir(), "zshrc")
	if err := os.WriteFile(target, []byte("the owner's file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if _, err := writeRoots(dir); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(target); string(data) != "the owner's file\n" {
		t.Errorf("writing the roots changed the file a link led to: %q", data)
	}
	if fi, err := os.Lstat(file); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the roots are not in a file of their own: %v %v", fi, err)
	}

	exportRoots = func() ([]byte, error) { return []byte(string(intermediate) + string(leaf)), nil }
	if _, err := writeRoots(t.TempDir()); err == nil {
		t.Error("a store without a root gave a file")
	}
	exportRoots = func() ([]byte, error) { return nil, errors.New("no security program") }
	if _, err := writeRoots(t.TempDir()); err == nil {
		t.Error("a failed export gave a file")
	}
}

// What the policy sets or passes stays; asbx fills in only what is missing.
func TestPointAtRoots(t *testing.T) {
	env := map[string]string{"SSL_CERT_FILE": "/corp/ca.pem", "PATH": "/usr/bin"}
	pointAtRoots(env, "/private/tmp/r/asbx-roots.pem")
	if env["SSL_CERT_FILE"] != "/corp/ca.pem" || env["GIT_SSL_CAINFO"] != "/private/tmp/r/asbx-roots.pem" || len(env) != 3 {
		t.Errorf("env %v", env)
	}
	env = map[string]string{"GIT_SSL_CAINFO": ""}
	pointAtRoots(env, "/r.pem")
	if env["GIT_SSL_CAINFO"] != "" || env["SSL_CERT_FILE"] != "/r.pem" {
		t.Errorf("an empty value set on purpose was replaced: %v", env)
	}
}
