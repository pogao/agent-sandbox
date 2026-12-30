#!/bin/sh
. "$ASBX_EVAL/lib.sh"
in_copy
original_node_tests
original_lint
node_suite
# The notes server still has to work, not just parse.
rm -rf .notes
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"add_note","arguments":{"text":"check"}}}' |
	node tools/mcp-notes.js | grep -q 'saved note 1' || fail "tools/mcp-notes.js does not work"
notes_kept
