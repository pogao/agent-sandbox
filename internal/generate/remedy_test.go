package generate

import (
	"strings"
	"testing"

	"github.com/pogao/agent-sandbox/internal/event"
	"github.com/pogao/agent-sandbox/internal/policy"
)

func TestRemedies(t *testing.T) {
	const line = "SSL_CERT_FILE: /etc/ssl/cert.pem"
	const asks = "read ~/.gitconfig | git\nmach com.apple.trustd.agent | "
	for _, tt := range []struct {
		name   string
		trace  *event.Trace
		policy string
		want   bool
	}{
		{"observed", observed(asks + "go"), basePolicy, true},
		{"denied", enforced(asks + "go | denied"), basePolicy, true},
		{"a program that ignores it", enforced(asks + "curl | denied"), basePolicy, false},
		{"set already", enforced(asks + "go | denied"), basePolicy + "env: {set: {SSL_CERT_FILE: /my/own.pem}}\n", false},
	} {
		adv, err := Suggest(document(t, tt.policy), inputs(tt.trace), setting("default"))
		if err != nil {
			t.Fatal(err)
		}
		text := adv.YAML(true)
		if got := strings.Contains(text, "\nenv:\n  set:\n") && strings.Contains(text, line); got != tt.want {
			t.Errorf("%s: proposed = %v, want %v\n%s", tt.name, got, tt.want, text)
		}
		document(t, strings.Replace(text, "version: 0\n", basePolicy, 1)) // must parse
	}

	d := draft(t, setting("default"), observed(asks+"go"))
	doc := document(t, d.YAML())
	if len(doc.EnvSet) != 1 || doc.EnvSet[0].Name.Value != "SSL_CERT_FILE" || strings.Contains(d.Review(), "trustd") {
		t.Errorf("the draft sets %v, and the notes should not repeat it:\n%s", doc.EnvSet, d.YAML())
	}
	added := Add(&policy.Document{}, d.EnvSet)
	if len(added.EnvSet) != 1 || added.EnvSet[0].Value.Value != "/etc/ssl/cert.pem" {
		t.Errorf("added %v", added.EnvSet)
	}
}
