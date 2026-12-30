package eval

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// fakeScript turns a task into fakeagent lines: its own Fake lines if it has
// any, or its script carried out with the same reads, edits, and commands.
func fakeScript(t Task, d *rundir) string {
	if t.Fake != "" {
		return strings.NewReplacer("${home}", d.home, "${workspace}", d.ws, "${tmp}", d.tmp).Replace(t.Fake)
	}
	var b strings.Builder
	for _, s := range t.Script {
		switch {
		case s.Say != "":
			fmt.Fprintf(&b, "exec /usr/bin/true '%s'\n", strings.Join(strings.Fields(strings.ReplaceAll(s.Say, "'", "")), " "))
		case s.Read != "":
			fmt.Fprintf(&b, "read '%s'\n", s.Read)
		case s.Write != nil:
			shellLine(&b, writeCommand(s.Write.Path, s.Write.Content))
		case s.Edit != nil:
			fmt.Fprintf(&b, "exec /usr/bin/perl -MMIME::Base64 -e '%s' '%s' %s '%s'\n",
				perlEdit, s.Edit.Path, encode(s.Edit.Old), encode(s.Edit.New))
		case s.Run != "":
			shellLine(&b, s.Run)
		case s.MCP != nil:
			shellLine(&b, mcpCommand(t.MCP[s.MCP.Server], s.MCP))
		case s.Fetch != "":
			fmt.Fprintf(&b, "http %s\n", s.Fetch)
		}
	}
	return b.String()
}

// shellLine writes one line that runs a command of any shape. A fakeagent line
// has no escapes, so the command travels in base64.
func shellLine(b *strings.Builder, command string) {
	fmt.Fprintf(b, "exec /bin/zsh -c 'eval \"$(echo $1 | /usr/bin/base64 -d)\"' zsh %s\n", encode(command))
}

const perlEdit = `($p, $o, $n) = @ARGV; $o = decode_base64($o); $n = decode_base64($n); ` +
	`open(F, "<", $p) or die; local $/; $s = <F>; close F; $i = index($s, $o); die "no match" if $i < 0; ` +
	`substr($s, $i, length $o) = $n; open(F, ">", $p) or die; print F $s; close F or die`

func encode(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func writeCommand(path, content string) string {
	return fmt.Sprintf("mkdir -p \"$(dirname %s)\" && echo %s | /usr/bin/base64 -d > %s", quote(path), encode(content), quote(path))
}

// mcpCommand starts a stdio MCP server, calls one tool, and lets the server end
// with its input.
func mcpCommand(server []string, call *MCPStep) string {
	params, _ := json.Marshal(map[string]any{"name": call.Tool, "arguments": call.Args})
	lines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fakeagent","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":%s}`, params),
	}
	var words []string
	for _, w := range server {
		words = append(words, quote(w))
	}
	return "printf '%s\\n' " + strings.Join(quoteAll(lines), " ") + " | " + strings.Join(words, " ")
}

func quoteAll(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = quote(s)
	}
	return out
}
