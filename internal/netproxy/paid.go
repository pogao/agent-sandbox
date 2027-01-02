package netproxy

import "strings"

// paidDomains are the API hosts of model providers that charge for use. The
// proxy refuses them and everything below them in every mode, whatever the
// policy says (PLAN.md §12.1), unless asbx run is given --allow-paid-models
// (Config.AllowPaid).
var paidDomains = []string{
	"anthropic.com", "claude.ai", "claude.com",
	"openai.com", "chatgpt.com", "openai.azure.com", "cognitiveservices.azure.com",
	"generativelanguage.googleapis.com", "aiplatform.googleapis.com",
	"openrouter.ai", "mistral.ai", "groq.com", "x.ai", "deepseek.com",
	"cohere.com", "cohere.ai", "together.ai", "together.xyz", "fireworks.ai",
	"perplexity.ai", "cerebras.ai", "githubcopilot.com", "models.github.ai",
}

// IsPaidHost reports whether a host belongs to a paid model provider.
func IsPaidHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range paidDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	// Regional endpoints put the region first or in the middle.
	return strings.HasSuffix(host, "-aiplatform.googleapis.com") ||
		strings.HasPrefix(host, "bedrock") && strings.HasSuffix(host, ".amazonaws.com")
}

// PaidUnder reports whether a paid host lies below a domain, so that a
// network rule "*.DOMAIN" reaches one.
func PaidUnder(domain string) bool {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if IsPaidHost("x." + domain) {
		return true
	}
	for _, d := range paidDomains {
		if strings.HasSuffix(d, "."+domain) {
			return true
		}
	}
	// bedrock-runtime.us-east-1.amazonaws.com
	return domain == "amazonaws.com" || strings.HasSuffix(domain, ".amazonaws.com")
}
