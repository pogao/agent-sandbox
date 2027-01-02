package lint

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/policy"
)

// A receiver is a host where anyone with an account can receive what a run
// sends: push to a repository of their own, post a paste, upload a file, or
// read the requests a catcher kept. A policy that allows one lets data leave
// to whoever wrote the instructions the agent read, with a token they put in
// them. The table names the common ones by kind; it cannot be complete.
type receiver struct {
	kind string
	// weak receivers carry data in a roundabout way, said by note. They are
	// reported as notes, and left out of the exposure check.
	weak bool
	note string
}

// receivers maps a host, or ".domain" for every name below one, to its kind.
var receivers = map[string]receiver{}

func addReceivers(kind string, hosts string) {
	for _, h := range strings.Fields(hosts) {
		receivers[h] = receiver{kind: kind}
	}
}

func init() {
	addReceivers("a code host", `github.com api.github.com uploads.github.com gitlab.com bitbucket.org
		api.bitbucket.org codeberg.org gitea.com git.sr.ht`)
	addReceivers("a paste site", `gist.github.com gist.githubusercontent.com pastebin.com paste.ee
		hastebin.com dpaste.org dpaste.com rentry.co rentry.org termbin.com ix.io 0x0.st paste.rs
		controlc.com privatebin.net justpaste.it paste.mozilla.org bpa.st glot.io`)
	addReceivers("a request catcher", `webhook.site requestbin.com requestcatcher.com .requestcatcher.com
		beeceptor.com .beeceptor.com hookbin.com .pipedream.net postb.in ptsv2.com ptsv3.com .oast.fun
		.oast.pro .oast.live .oast.site .oast.online .oast.me .interact.sh .burpcollaborator.net
		.oastify.com canarytokens.com`)
	addReceivers("a file-sharing service", `transfer.sh file.io wetransfer.com we.tl dropbox.com
		content.dropboxapi.com api.dropboxapi.com drive.google.com docs.google.com www.googleapis.com
		onedrive.live.com graph.microsoft.com mega.nz gofile.io catbox.moe litterbox.catbox.moe temp.sh
		bashupload.com oshi.at tmpfiles.org filebin.net`)
	addReceivers("object storage", `s3.amazonaws.com .s3.amazonaws.com storage.googleapis.com
		.blob.core.windows.net .r2.cloudflarestorage.com .digitaloceanspaces.com .backblazeb2.com`)
	addReceivers("a chat webhook", `hooks.slack.com slack.com discord.com discordapp.com
		api.telegram.org .webhook.office.com chat.googleapis.com ntfy.sh api.pushover.net matrix.org`)
	addReceivers("a tunnel", `.ngrok.io .ngrok.app .ngrok-free.app .ngrok-free.dev .trycloudflare.com
		.loca.lt localtunnel.me serveo.net .serveo.net localhost.run .lhr.life .pinggy.link bore.pub`)
	addReceivers("a package registry that takes uploads", `upload.pypi.org crates.io rubygems.org
		www.nuget.org hub.docker.com registry-1.docker.io ghcr.io quay.io`)
	addReceivers("a model hub", `huggingface.co hf.co .hf.space replicate.com kaggle.com www.kaggle.com`)
	addReceivers("a model provider", `api.openai.com
		api.anthropic.com generativelanguage.googleapis.com openrouter.ai api.mistral.ai api.groq.com
		api.together.xyz api.deepseek.com api.x.ai api.cohere.com api.cohere.ai api.fireworks.ai
		api.perplexity.ai opencode.ai api.moonshot.ai api.cerebras.ai`)
	receivers["registry.npmjs.org"] = receiver{"a package registry", true,
		"a run given someone's token can publish a package there, and the proxy cannot tell that from a download"}
	receivers["proxy.golang.org"] = receiver{"a module proxy", true,
		"it fetches a module it has not seen from the server that the module path names, so the path can carry a little data there"}
}

// receiverOf returns what kind of receiver a host is, if it is one.
func receiverOf(host string) (receiver, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if r, ok := receivers[host]; ok {
		return r, true
	}
	for rest := host; ; {
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			return receiver{}, false
		}
		rest = rest[i+1:]
		if r, ok := receivers["."+rest]; ok {
			return r, true
		}
	}
}

// ReceiverKind returns what kind of receiver a host is, or "". The access log
// of observe mode marks connections with it.
func ReceiverKind(host string) string {
	r, _ := receiverOf(host)
	return r.kind
}

// hostingDomains hand out names below them to anyone, beyond those that
// policy.SharedDomain knows: a wildcard over one lets data go to anybody.
var hostingDomains = strings.Fields(`trycloudflare.com ngrok-free.app ngrok-free.dev loca.lt serveo.net
	lhr.life pinggy.link glitch.me repl.co replit.dev replit.app deno.dev surge.sh neocities.org
	railway.app ondigitalocean.app azurestaticapps.net app.github.dev gitpod.io pipedream.net oast.fun
	oast.pro oast.live oast.site oast.online oast.me interact.sh burpcollaborator.net oastify.com
	requestcatcher.com beeceptor.com hf.space r2.cloudflarestorage.com backblazeb2.com webhook.office.com`)

// openDomain reports whether anybody can get a name below a domain.
func openDomain(suffix string) bool {
	return policy.SharedDomain(suffix) || slices.ContainsFunc(hostingDomains, func(d string) bool {
		return suffix == d || strings.HasSuffix(suffix, "."+d)
	})
}

// covered lists the receivers of the table, by exact host, that a network rule
// reaches on port 443.
func covered(r policy.Rule) []string {
	var out []string
	for _, h := range slices.Sorted(maps.Keys(receivers)) {
		if !strings.HasPrefix(h, ".") && !receivers[h].weak && r.Host.Match(h+":443", false) {
			out = append(out, h)
		}
	}
	return out
}

// receiverRisk is the finding about a network rule for a host of the table.
func receiverRisk(r policy.Rule, host string) (Finding, bool) {
	rc, ok := receiverOf(host)
	if !ok {
		return Finding{}, false
	}
	if rc.weak {
		return finding(Info, Receiver, r, fmt.Sprintf("is %s: %s. Keep it if the task needs it.", rc.kind, rc.note)), true
	}
	return finding(Warning, Receiver, r, fmt.Sprintf(
		"is %s, where anyone with an account can receive what the run sends. Allow it only if the task needs it, and only for the runs that do.", rc.kind)), true
}

// Exposure is what a policy lets a run read that is worth taking, where it lets
// it send data, and which files that run later it lets it change. Each entry
// is plain text for a person.
type Exposure struct {
	// Hosts are all the hosts the run may reach, with the kind of each
	// receiver; Sinks are those where anybody can receive what is sent.
	Values, Hosts, Sinks, Later []string
	// sink is the first rule of Sinks, for the finding.
	sink *policy.Rule
}

// Exposes works out the Exposure of a policy. doc is the document p was
// resolved from.
func Exposes(p *policy.Policy, doc *policy.Document) Exposure {
	return newLinter(p).exposes(doc)
}

func (l linter) exposes(doc *policy.Document) Exposure {
	var x Exposure
	realHome := l.p.Dirs.RealHome
	inRealHome := func(r policy.Rule) bool {
		if strings.HasPrefix(r.Text, "${realhome}") {
			return true
		}
		p := path.Clean(r.Path.String())
		d := l.p.Dirs
		for _, own := range []string{d.Workspace, d.Tmp, d.State()} { // the run's own, not the account's
			if own != "" && (p == own || strings.HasPrefix(p, own+"/")) {
				return false
			}
		}
		return !l.p.ThrowawayHome && realHome != "" && (p == realHome || strings.HasPrefix(p, realHome+"/"))
	}
	for _, r := range l.allow {
		if !strings.HasPrefix(r.Section, "filesystem.") || l.neverApplies(r) != "" {
			continue
		}
		if g, _, ok := l.namedGuard(r, false); ok && !g.WriteOnly {
			x.Values = append(x.Values, fmt.Sprintf("%s (%s)", r.Text, g.What))
		} else if inRealHome(r) {
			x.Values = append(x.Values, fmt.Sprintf("%s, in the account's real home", r.Text))
		}
		if r.Section == "filesystem.write" {
			if f, ok := l.fileRisk(r); ok && f.Check == RunsLater {
				x.Later = append(x.Later, r.Text)
			} else if _, ok := l.opensGuardWrite(r); ok {
				x.Later = append(x.Later, r.Text)
			}
		}
	}
	for _, e := range doc.EnvPass {
		if secretVariable(e.Value) != "" {
			x.Values = append(x.Values, "the variable "+e.Value)
		}
	}
	for _, r := range l.p.NetAllow {
		if _, ok := r.Host.Unix(); ok {
			continue
		}
		if _, ok := r.Host.Loopback(); ok {
			continue
		}
		host := r.Text
		var sink string
		if r.Host.AnyHost() {
			sink = r.Text + " (any host)"
		} else if suffix, ok := r.Host.Wildcard(); ok && openDomain(suffix) {
			sink = fmt.Sprintf("%s (any site under .%s, which anybody can get)", r.Text, suffix)
		} else if name, _, ok := r.Host.Name(); ok {
			if rc, ok := receiverOf(name); ok {
				if rc.weak {
					host = fmt.Sprintf("%s (%s)", r.Text, rc.kind)
				} else {
					sink = fmt.Sprintf("%s (%s)", r.Text, rc.kind)
				}
			}
		}
		if reached := covered(r); sink == "" && len(reached) > 0 {
			sink = fmt.Sprintf("%s (it covers %s)", r.Text, strings.Join(reached, ", "))
		}
		if sink != "" {
			host = sink
		}
		x.Hosts = append(x.Hosts, host)
		if sink != "" {
			x.Sinks = append(x.Sinks, sink)
			if x.sink == nil {
				x.sink = &r
			}
		}
	}
	for _, r := range l.encryptedHelloSinks() {
		sink := fmt.Sprintf("%s (network.encrypted_hello: any site of the same front)", r.Text)
		x.Hosts = append(x.Hosts, sink)
		x.Sinks = append(x.Sinks, sink)
		if x.sink == nil {
			x.sink = &r
		}
	}
	for _, w := range l.p.Watch {
		x.Later = append(x.Later, w.Text+" (watched)")
	}
	return x
}

// exposure is the finding for a policy that lets a run read something worth
// taking and send it where anyone can receive it.
func (l linter) exposure(doc *policy.Document) (Finding, bool) {
	x := l.exposes(doc)
	if len(x.Values) == 0 || x.sink == nil {
		return Finding{}, false
	}
	return finding(Warning, ExposureCheck, *x.sink, fmt.Sprintf(
		"lets what the run can read leave, if something it reads tells it to: it can read %s, and send it to %s. Remove one side, or give the run that needs both a policy of its own.",
		some(x.Values), some(x.Sinks))), true
}

// some names the first two entries of a list, and how many more there are.
func some(list []string) string {
	if len(list) <= 2 {
		return strings.Join(list, " and ")
	}
	return fmt.Sprintf("%s, %s, and %d more", list[0], list[1], len(list)-2)
}
