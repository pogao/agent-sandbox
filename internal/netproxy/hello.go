package netproxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// The proxy reads the TLS ClientHello of a tunnel to a host name before it
// lets the client's bytes through, and requires the server name in it to be
// the host the policy allowed. Without the check, a run allowed to reach one
// site could reach any other site that the same addresses serve, by naming it
// in the handshake.

// helloLimit bounds the ClientHello: its handshake message may span several
// records and arrive in several reads, but not more than this in all. Real
// ones stay under 2 KiB; one with many ALPN names or a large post-quantum key
// share can pass 16 KiB, the size of one record.
const helloLimit = 64 << 10

// helloWait is how long a client has to send the whole ClientHello once it has
// begun, or, on port 443, once the tunnel is open. A client sends it at once;
// the time is long for a machine under load.
const helloWait = 30 * time.Second

// Reasons for refusing a handshake, as the log has them.
const (
	NotTLS       = "not TLS"
	NoName       = "no server name"
	OtherName    = "the server name is another host"
	EncryptedSNI = "an encrypted client hello, whose server name cannot be checked"
	BadHello     = "a malformed client hello"
	HelloTooBig  = "a client hello larger than 64 KiB"
	HelloTooSlow = "no whole client hello within 30 seconds"
)

// handshakeError is a refused handshake, with the server name seen, if any.
type handshakeError struct {
	reason, name string
	// passed says that the tunnel went on anyway: in observe mode, or for a
	// host of network.encrypted_hello. The check then reports what it found.
	passed bool
}

func (e *handshakeError) Error() string {
	if e.name == "" {
		return e.reason
	}
	return fmt.Sprintf("%s: %q", e.reason, e.name)
}

// TLS record and handshake types, and extension numbers.
const (
	recordHandshake    = 22
	typeClientHello    = 1
	extServerName      = 0
	extEncryptedHello  = 0xfe0d // RFC 9849
	extEncryptedSNI    = 0xffce // the draft before it, still sent by some
	hostName           = 0
	maxRecordPlaintext = 1<<14 + 256 // a little over 16 KiB, for compressed records of old clients
)

// readHello reads whole TLS records from r until it holds a whole ClientHello
// handshake message, and returns the bytes read, which the caller sends on,
// and the server name. It refuses anything that is not a ClientHello.
func readHello(r *bufio.Reader) (raw []byte, name string, err error) {
	var msg []byte
	need := -1 // the length of the handshake message, once known
	for need < 0 || len(msg) < need {
		head, err := r.Peek(5)
		if err != nil {
			return raw, "", readErr(len(raw)+r.Buffered(), err)
		}
		if head[0] != recordHandshake || head[1] != 3 {
			return raw, "", &handshakeError{reason: notTLSOr(raw)}
		}
		n := int(head[3])<<8 | int(head[4])
		if n == 0 || n > maxRecordPlaintext {
			return raw, "", &handshakeError{reason: BadHello}
		}
		if len(raw)+5+n > helloLimit {
			return raw, "", &handshakeError{reason: HelloTooBig}
		}
		rec := make([]byte, 5+n)
		if got, err := io.ReadFull(r, rec); err != nil {
			return append(raw, rec[:got]...), "", readErr(len(raw)+got, err)
		}
		raw = append(raw, rec...)
		msg = append(msg, rec[5:]...)
		if need < 0 && len(msg) >= 4 {
			if msg[0] != typeClientHello {
				return raw, "", &handshakeError{reason: BadHello}
			}
			need = 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]))
			if need > helloLimit {
				return raw, "", &handshakeError{reason: HelloTooBig}
			}
		}
	}
	if len(msg) != need { // a record must not hold more than the ClientHello
		return raw, "", &handshakeError{reason: BadHello}
	}
	name, err = serverName(msg[4:need])
	return raw, name, err
}

func notTLSOr(raw []byte) string {
	if len(raw) == 0 {
		return NotTLS
	}
	return BadHello // a record of another type in the middle of the hello
}

// readErr says why reading a hello failed, after read bytes of it. A client
// that leaves before its first byte refuses nothing: the error is its own.
func readErr(read int, err error) error {
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return &handshakeError{reason: HelloTooSlow}
	case read == 0:
		return err // the client left before it sent anything: it closed, or reset the connection
	}
	return &handshakeError{reason: BadHello}
}

// serverName reads the body of a ClientHello and returns its host name. It
// refuses a hello with more than one name, a repeated extension, or an
// encrypted hello, and returns "" for a hello without a name. For an encrypted
// hello, the refusal carries the outer name.
func serverName(b []byte) (string, error) {
	bad := &handshakeError{reason: BadHello}
	s := reader(b)
	if !s.skip(2+32) || !s.skipVec(1) || !s.skipVec(2) || !s.skipVec(1) { // version, random, session id, suites, compression
		return "", bad
	}
	if s.empty() {
		return "", nil // no extensions
	}
	exts, ok := s.vec(2)
	if !ok || !s.empty() {
		return "", bad
	}
	seen := map[uint16]bool{}
	name, encrypted := "", false
	for !exts.empty() {
		typ, ok1 := exts.u16()
		body, ok2 := exts.vec(2)
		if !ok1 || !ok2 || seen[typ] {
			return "", bad
		}
		seen[typ] = true
		switch typ {
		case extEncryptedHello, extEncryptedSNI:
			encrypted = true
		case extServerName:
			list, ok := body.vec(2)
			if !ok || !body.empty() || list.empty() {
				return "", bad
			}
			for !list.empty() {
				kind, ok1 := list.u8()
				n, ok2 := list.vec(2)
				if !ok1 || !ok2 || len(n) == 0 {
					return "", bad
				}
				if kind != hostName {
					continue
				}
				if name != "" {
					return "", bad // RFC 6066: one name of a type
				}
				name = string(n)
			}
		}
	}
	if encrypted {
		return "", &handshakeError{reason: EncryptedSNI, name: name}
	}
	return name, nil
}

// reader reads TLS's length-prefixed fields.
type reader []byte

func (r *reader) empty() bool { return len(*r) == 0 }

func (r *reader) skip(n int) bool {
	if len(*r) < n {
		return false
	}
	*r = (*r)[n:]
	return true
}

func (r *reader) u8() (byte, bool) {
	if len(*r) < 1 {
		return 0, false
	}
	v := (*r)[0]
	*r = (*r)[1:]
	return v, true
}

func (r *reader) u16() (uint16, bool) {
	if len(*r) < 2 {
		return 0, false
	}
	v := uint16((*r)[0])<<8 | uint16((*r)[1])
	*r = (*r)[2:]
	return v, true
}

// vec reads a field whose length comes first, in size bytes.
func (r *reader) vec(size int) (reader, bool) {
	if len(*r) < size {
		return nil, false
	}
	n := 0
	for _, c := range (*r)[:size] {
		n = n<<8 | int(c)
	}
	*r = (*r)[size:]
	if len(*r) < n {
		return nil, false
	}
	v := (*r)[:n]
	*r = (*r)[n:]
	return v, true
}

func (r *reader) skipVec(size int) bool {
	_, ok := r.vec(size)
	return ok
}

// sameHost compares a server name with the host of a CONNECT, which is lower
// case and has no trailing dot. The case of the name's ASCII letters and one
// trailing dot do not count; anything else does, a zero byte included.
// strings.EqualFold would also fold other letters, such as the Kelvin sign
// into "k".
func sameHost(name, host string) bool {
	name = strings.TrimSuffix(name, ".")
	if len(name) != len(host) {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != host[i] {
			return false
		}
	}
	return true
}
