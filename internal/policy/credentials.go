package policy

import (
	"path"
	"slices"
	"strings"

	"github.com/pogao/agent-sandbox/internal/policy/glob"
)

// ProviderVariables hold credentials or addresses of model providers, and
// tokens of code hosts that agents use as such. asbx removes them from every
// run, even when env.pass names them (PLAN.md §12.1). A trailing "*" matches
// any suffix.
var ProviderVariables = []string{
	"ANTHROPIC_*", "OPENAI_*", "AZURE_OPENAI_*", "GEMINI_*", "GOOGLE_API_KEY", "GOOGLE_GENERATIVE_AI_*",
	"GOOGLE_APPLICATION_CREDENTIALS", "VERTEX_*", "AWS_*", "OPENROUTER_*", "GROQ_*", "MISTRAL_*",
	"XAI_*", "DEEPSEEK_*", "COHERE_*", "TOGETHER_*", "FIREWORKS_*", "PERPLEXITY_*", "CEREBRAS_*",
	"CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_*", "GITHUB_TOKEN", "GH_TOKEN", "COPILOT_*", "OPENCODE_API_KEY",
}

// CodexLogin is where asbx keeps the sign-in of Codex for sandboxed runs,
// below the account's home: the owner signs in there once, outside the
// sandbox, and asbx links it into a run given --allow-paid-models whose policy
// names it (login/codex). Nothing else of Codex's lives there.
const CodexLogin = "Library/Application Support/asbx/codex"

// CodexLoginPattern is the entry of the sensitive list for it. It holds the
// directory of asbx above it too, so that no run can make that directory, as
// a link that would lead the owner's next sign-in elsewhere. It is there in
// every home of a run, so that a copy in a throwaway home is closed as well,
// and in observe. Only OpenCodexLogin takes the one in the account's home off.
const CodexLoginPattern = "~/" + codexTop + "/**"

// codexTop is the directory of asbx that holds CodexLogin.
const codexTop = "Library/Application Support/asbx"

// CodexLoginWhat says what the entry holds.
const CodexLoginWhat = "the sign-in that asbx keeps for Codex"

// CodexLogin returns the directory of the sign-in that asbx keeps for Codex.
func (d Dirs) CodexLogin() string { return d.RealHome + "/" + CodexLogin }

// CodexTop returns the directory of asbx that holds it, all of which is on
// the sensitive list.
func (d Dirs) CodexTop() string { return d.RealHome + "/" + codexTop }

// IsCodexLogin reports whether a decision comes from the entry of the
// sensitive list for the sign-in that asbx keeps for Codex.
func IsCodexLogin(d Decision) bool {
	return d.Reason == ByFloor && d.Rule == "floor "+CodexLoginPattern
}

// CodexNamed lists the rules that name the sign-in that asbx keeps for Codex,
// or something else in its directory. Only these open it, as only a rule that
// names a place on the guarded list opens that, and only in a run given
// --allow-paid-models (cmd/asbx/codex.go).
func CodexNamed(p *Policy) []Rule {
	if p.Dirs.RealHome == "" {
		return nil
	}
	dir := p.Dirs.CodexLogin()
	var out []Rule
	for _, r := range slices.Concat(p.Read, p.Write) {
		if within(r.Path.Dir(), dir) {
			out = append(out, r)
		}
	}
	return out
}

// OpenCodexLogin takes the sign-in that asbx keeps for Codex, in the account's
// home, off the sensitive list of this run and puts it on the guarded list
// instead, so that only the rules that name it open it. Only a run given
// --allow-paid-models calls it. It leaves the slices it was given alone, so a
// copy of a policy can be opened without changing the original.
func (p *Policy) OpenCodexLogin() {
	dir := p.Dirs.CodexTop()
	var floor []FloorRule
	guarded := slices.Clone(p.Guarded)
	for _, f := range p.Floor {
		if f.What == CodexLoginWhat && glob.Fold(f.Path.Dir()) == glob.Fold(dir) {
			f.Section = "guarded"
			guarded = append(guarded, f)
			continue
		}
		floor = append(floor, f)
	}
	p.Floor, p.Guarded = floor, sortGuarded(guarded)
}

// heldLinks names the symlinks on the way to an allowed pattern that lie in
// asbx's own directories: the sign-in that it keeps for Codex, with the
// directories that lead there from the account's home, and the directory of
// ${state}. A run may have left them there, so the rule does not follow them:
// it stays as written, and the kernel, which checks where a link leads, allows
// nothing through it. lit is the pattern as written.
func (r *resolver) heldLinks(lit glob.Pattern, links []glob.Pattern) []string {
	var out []string
	written := dataVolume(lit.Dir())
	kept := r.Dirs.CodexLogin()
	state := ""
	if s := r.Dirs.State(); s != "" {
		state = path.Dir(s)
	}
	for _, l := range links {
		at := l.Dir()
		switch {
		case r.Dirs.RealHome != "" && within(at, kept),
			state != "" && within(at, state),
			// A link above the sign-in, in the account's home, for a rule
			// written for the sign-in.
			r.Dirs.RealHome != "" && within(written, kept) && within(kept, at) && within(at, r.Dirs.RealHome) && !within(r.Dirs.RealHome, at):
			out = append(out, at)
		}
	}
	return out
}

// ProviderVariable reports whether asbx removes a variable from runs.
func ProviderVariable(name string) bool {
	return slices.ContainsFunc(ProviderVariables, func(p string) bool {
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			return strings.HasPrefix(name, prefix)
		}
		return p == name
	})
}

// credentials checks env.credentials: each entry names one variable that asbx
// otherwise removes, and its value comes from asbx's own environment only, so
// env.set may not give it one. Whether the run gets them is not the policy's
// to say: only asbx run --allow-paid-models passes them.
func (r *resolver) credentials(d *Document) []string {
	var out []string
	for _, t := range d.EnvCredentials {
		switch {
		case !validEnvName(t.Value):
			r.fail(t.Origin, "%q is not a variable name; env.credentials takes whole names, without *", t.Value)
		case !ProviderVariable(t.Value):
			r.fail(t.Origin, "%s is not a variable that asbx removes from runs, so env.credentials is not needed for it; list it under env.pass", t.Value)
		case slices.ContainsFunc(d.EnvSet, func(s Setting) bool { return s.Name.Value == t.Value }):
			r.fail(t.Origin, "%s is also set by env.set; the value of a credential comes only from asbx's own environment", t.Value)
		case !slices.Contains(out, t.Value):
			out = append(out, t.Value)
		}
	}
	return out
}
