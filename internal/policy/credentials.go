package policy

import (
	"slices"
	"strings"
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
