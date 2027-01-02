package netproxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// clientHello returns the bytes that crypto/tls sends first, as whole records.
func clientHello(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer s.Close()
	go func() {
		tls.Client(c, cfg).Handshake()
		c.Close()
	}()
	raw, _, err := readHello(bufio.NewReader(s))
	if err != nil {
		t.Fatalf("crypto/tls's own hello: %v", err)
	}
	return raw
}

// manyProtocols makes a ClientHello larger than one record.
func manyProtocols() []string {
	var out []string
	for i := range 120 {
		out = append(out, fmt.Sprintf("x-%03d-%s", i, strings.Repeat("a", 200)))
	}
	return out
}

// records cuts the handshake messages of raw into records of at most n bytes.
func records(raw []byte, n int) []byte {
	var msg []byte
	for i := 0; i < len(raw); {
		size := int(raw[i+3])<<8 | int(raw[i+4])
		msg = append(msg, raw[i+5:i+5+size]...)
		i += 5 + size
	}
	var out []byte
	for len(msg) > 0 {
		k := min(n, len(msg))
		out = append(out, recordHandshake, 3, 1, byte(k>>8), byte(k))
		out = append(out, msg[:k]...)
		msg = msg[k:]
	}
	return out
}

func countRecords(raw []byte) int {
	n := 0
	for i := 0; i+5 <= len(raw); i += 5 + (int(raw[i+3])<<8 | int(raw[i+4])) {
		n++
	}
	return n
}

// The name is read from real handshakes, whole, split over records, and
// arriving a byte at a time, and the bytes read are exactly the hello's.
func TestReadHelloOfRealClients(t *testing.T) {
	plain := clientHello(t, &tls.Config{ServerName: "site.example"})
	big := clientHello(t, &tls.Config{ServerName: "site.example", NextProtos: manyProtocols()})
	if countRecords(big) < 2 {
		t.Fatalf("the large hello fits one record (%d bytes)", len(big))
	}
	for _, c := range []struct {
		name string
		raw  []byte
	}{
		{"one record", plain},
		{"crypto/tls's own records, over 16 KiB", big},
		{"records of 7 bytes", records(plain, 7)},
		{"records of 1 byte", records(plain, 1)},
	} {
		for _, oneByte := range []bool{false, true} {
			var r io.Reader = bytes.NewReader(append(append([]byte(nil), c.raw...), "after"...))
			if oneByte {
				r = iotest.OneByteReader(r)
			}
			br := bufio.NewReader(r)
			raw, name, err := readHello(br)
			if err != nil || name != "site.example" || !bytes.Equal(raw, c.raw) {
				t.Errorf("%s (a byte at a time: %v): %q, %d of %d bytes, %v", c.name, oneByte, name, len(raw), len(c.raw), err)
			}
			if rest, _ := io.ReadAll(br); string(rest) != "after" {
				t.Errorf("%s: the reader took what came after the hello: %q", c.name, rest)
			}
		}
	}
	if _, name, err := readHello(bufio.NewReader(bytes.NewReader(clientHello(t, &tls.Config{InsecureSkipVerify: true})))); err != nil || name != "" {
		t.Errorf("a hello without a name: %q, %v", name, err)
	}
}

// hello builds a ClientHello with the given extensions, in one record.
func hello(exts ...[]byte) []byte {
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0)                      // session id
	body = append(body, 0, 2, 0x13, 0x01, 1, 0) // one suite, no compression
	var all []byte
	for _, e := range exts {
		all = append(all, e...)
	}
	body = append(body, byte(len(all)>>8), byte(len(all)))
	body = append(body, all...)
	return record(handshakeMsg(typeClientHello, body))
}

func handshakeMsg(typ byte, body []byte) []byte {
	return append([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
}

func record(msg []byte) []byte {
	return append([]byte{recordHandshake, 3, 1, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}

func ext(typ uint16, body []byte) []byte {
	return append([]byte{byte(typ >> 8), byte(typ), byte(len(body) >> 8), byte(len(body))}, body...)
}

// sni is a server_name extension with the given host names.
func sni(names ...string) []byte {
	var list []byte
	for _, n := range names {
		list = append(list, hostName, byte(len(n)>>8), byte(len(n)))
		list = append(list, n...)
	}
	return ext(extServerName, append([]byte{byte(len(list) >> 8), byte(len(list))}, list...))
}

func reasonOf(err error) string {
	var bad *handshakeError
	if errors.As(err, &bad) {
		return bad.reason
	}
	if err != nil {
		return "error: " + err.Error()
	}
	return ""
}

// What is not one well-formed ClientHello with at most one name is refused.
func TestReadHelloRefuses(t *testing.T) {
	ok := hello(sni("site.example"))
	huge := make([]byte, helloLimit)
	for _, c := range []struct {
		name, in, reason string
	}{
		{"plain http", "GET / HTTP/1.1\r\nHost: other.example\r\n\r\n", NotTLS},
		{"an ssh banner", "SSH-2.0-OpenSSH_9.9\r\n", NotTLS},
		{"an alert record", string([]byte{21, 3, 3, 0, 2, 2, 40}), NotTLS},
		{"an SSLv2 hello", string([]byte{0x80, 0x2e, 1, 3, 1}), NotTLS},
		{"a handshake record of no TLS version", string(append([]byte{recordHandshake, 0, 0}, ok[3:]...)), NotTLS},
		{"a server hello", string(record(handshakeMsg(2, make([]byte, 40)))), BadHello},
		{"an empty record", string([]byte{recordHandshake, 3, 1, 0, 0}), BadHello},
		{"a record over 16 KiB", string([]byte{recordHandshake, 3, 1, 0x48, 0x01}), BadHello},
		{"a hello cut short", string(ok[:len(ok)-3]), BadHello},
		{"a record of another type in the hello", string(append(records(ok, 20)[:25], 23, 3, 3, 0, 1, 0)), BadHello},
		{"more than the hello in its record", string(record(append(ok[5:], 1, 0, 0, 0))), BadHello},
		{"a hello said to be over 64 KiB", string(record([]byte{typeClientHello, 1, 0, 1})), HelloTooBig},
		// A message just under the limit, in records whose headers take it over.
		{"records of over 64 KiB in all", string(records(hello(ext(0x7777, huge[:65480])), 1000)), HelloTooBig},
		{"an encrypted client hello", string(hello(sni("public.example"), ext(extEncryptedHello, []byte{0, 1, 2}))), EncryptedSNI},
		{"the draft's encrypted name", string(hello(ext(extEncryptedSNI, []byte{0, 1, 2}))), EncryptedSNI},
		{"two host names", string(hello(sni("site.example", "other.example"))), BadHello},
		{"two name extensions", string(hello(sni("site.example"), sni("other.example"))), BadHello},
		{"a repeated extension", string(hello(ext(10, []byte{0, 0}), ext(10, []byte{0, 0}))), BadHello},
		{"an empty name list", string(hello(ext(extServerName, []byte{0, 0}))), BadHello},
		{"an empty name", string(hello(sni(""))), BadHello},
		{"a name list longer than its extension", string(hello(ext(extServerName, []byte{0, 9, 0, 0, 1, 'x'}))), BadHello},
		{"bytes after the extensions", string(record(handshakeMsg(typeClientHello, append(hello(sni("site.example"))[9:], 0)))), BadHello},
	} {
		_, _, err := readHello(bufio.NewReader(strings.NewReader(c.in)))
		if got := reasonOf(err); got != c.reason {
			t.Errorf("%s: %q, want %q", c.name, got, c.reason)
		}
	}
	if _, name, err := readHello(bufio.NewReader(bytes.NewReader(hello(sni("site.example"), ext(10, []byte{0, 0}))))); err != nil || name != "site.example" {
		t.Errorf("a well-formed hello: %q, %v", name, err)
	}
	// A name of another type is not a host name.
	other := ext(extServerName, []byte{0, 4, 7, 0, 1, 'x'})
	if _, name, err := readHello(bufio.NewReader(bytes.NewReader(hello(other)))); err != nil || name != "" {
		t.Errorf("a name of another type: %q, %v", name, err)
	}
	// Nothing at all is no handshake to refuse.
	if _, _, err := readHello(bufio.NewReader(strings.NewReader(""))); !errors.Is(err, io.EOF) {
		t.Errorf("nothing: %v", err)
	}
}

// A hello that does not come whole in time is refused.
func TestReadHelloWaitsSoLong(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go c.Write(hello(sni("site.example"))[:20])
	s.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := readHello(bufio.NewReader(s)); reasonOf(err) != HelloTooSlow {
		t.Errorf("a slow hello: %v", err)
	}
}

// Only the case of ASCII letters and one trailing dot are not counted.
func TestSameHost(t *testing.T) {
	for _, c := range []struct {
		name string
		same bool
	}{
		{"site.example", true},
		{"Site.EXAMPLE", true},
		{"site.example.", true},
		{"site.example..", false},
		{".site.example", false},
		{"site.example\x00", false},
		{"sit\xe9.example", false}, // a byte that is no ASCII letter, in a name as long
		{"site.example\x00.other.example", false},
		{"site.example.other.example", false},
		{"other.site.example", false},
		{"othersite.example", false},
		{"site.exampl", false},
		{"site%2eexample", false},
		{"site\u3002example", false},
		{"s\u0131te.example", false}, // a dotless i
		{"\u212aite.example", false}, // the Kelvin sign, which Unicode folds into k
		{"xn--site-9za.example", false},
		{"", false},
	} {
		if got := sameHost(c.name, "site.example"); got != c.same {
			t.Errorf("%q: %v", c.name, got)
		}
	}
	if !sameHost("KITE.example", "kite.example") || sameHost("\u212aite.example", "kite.example") {
		t.Error("the Kelvin sign")
	}
}
