// Package echtest makes Encrypted Client Hello configurations for the tests
// of the proxy and of the sandbox, whose servers and fake agent use them. Its
// key is fixed and known: it keeps nothing secret.
package echtest

import (
	"crypto/ecdh"
	"crypto/tls"
)

// seed is the private key of every configuration.
var seed = []byte("asbx tests: an ECH key, not secr")

func key() *ecdh.PrivateKey {
	k, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		panic(err)
	}
	return k
}

// config builds an ECHConfig whose public name, the server name of the outer
// hello, is publicName.
func config(publicName string) []byte {
	id := byte(0)
	for _, c := range []byte(publicName) {
		id = id*31 + c
	}
	pub := key().PublicKey().Bytes()
	c := []byte{id, 0x00, 0x20} // config id; DHKEM(X25519, HKDF-SHA256)
	c = append(c, byte(len(pub)>>8), byte(len(pub)))
	c = append(c, pub...)
	c = append(c, 0x00, 0x04, 0x00, 0x01, 0x00, 0x01) // one suite: HKDF-SHA256, AES-128-GCM
	c = append(c, 0, byte(len(publicName)))           // no name length to pad to
	c = append(c, publicName...)
	c = append(c, 0, 0) // no extensions
	return append([]byte{0xfe, 0x0d, byte(len(c) >> 8), byte(len(c))}, c...)
}

// ServerKeys go in a server's tls.Config.EncryptedClientHelloKeys, one for
// each public name.
func ServerKeys(publicNames ...string) []tls.EncryptedClientHelloKey {
	var out []tls.EncryptedClientHelloKey
	for _, n := range publicNames {
		out = append(out, tls.EncryptedClientHelloKey{Config: config(n), PrivateKey: key().Bytes()})
	}
	return out
}

// ConfigList goes in a client's tls.Config.EncryptedClientHelloConfigList.
func ConfigList(publicName string) []byte {
	c := config(publicName)
	return append([]byte{byte(len(c) >> 8), byte(len(c))}, c...)
}
