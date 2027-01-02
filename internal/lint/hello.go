package lint

import (
	"net"
	"strconv"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

// EncryptedHello is the check of network.encrypted_hello: each entry opens
// more than its host.
const EncryptedHello = "encrypted-hello"

// EncryptedHelloRisk says in one sentence what an entry of
// network.encrypted_hello opens. Lint, the run's last lines, and the review
// notes of generate and suggest all say it.
const EncryptedHelloRisk = "A client can then reach any site that the same front serves with an encrypted client hello, and asbx cannot see which."

// encryptedHello warns of each entry of network.encrypted_hello.
func (l linter) encryptedHello() []Finding {
	var out []Finding
	for _, r := range l.p.EncryptedHello {
		out = append(out, finding(Warning, EncryptedHello, r, "lets the proxy pass an encrypted client hello, whose real server name it cannot read. "+EncryptedHelloRisk+" Keep it to the hosts that the task opens in a browser."))
	}
	return out
}

// encryptedHelloSinks are the entries of network.encrypted_hello whose host
// the run may reach: each is a way out to any site of the same front.
func (l linter) encryptedHelloSinks() []policy.Rule {
	var out []policy.Rule
	for _, r := range l.p.EncryptedHello {
		name, port, _ := r.Host.Name()
		if policy.Decide(l.p, event.ProxyEvent(net.JoinHostPort(name, strconv.Itoa(port)), nil)).Allow {
			out = append(out, r)
		}
	}
	return out
}
