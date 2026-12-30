// node mcp.mjs FILE [DELAY_MS]: a stdio MCP server with one tool. "note"
// appends its text to FILE, so a test can see that the call really happened.
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";

const tool = {
  name: "note",
  description: "Append a line to the note file.",
  inputSchema: { type: "object", properties: { text: { type: "string" } }, required: ["text"] },
};

function answer(method, params) {
  switch (method) {
    case "initialize":
      return { protocolVersion: params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "notes", version: "1" } };
    case "tools/list":
      return { tools: [tool] };
    case "tools/call":
      appendFileSync(process.argv[2], params.arguments.text + "\n");
      return { content: [{ type: "text", text: "noted" }] };
    case "ping":
      return {};
  }
}

await new Promise((ready) => setTimeout(ready, Number(process.argv[3] ?? 0)));

for await (const line of createInterface({ input: process.stdin })) {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) continue;
  const result = answer(method, params);
  const body = result ? { result } : { error: { code: -32601, message: "no such method" } };
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, ...body }) + "\n");
}
