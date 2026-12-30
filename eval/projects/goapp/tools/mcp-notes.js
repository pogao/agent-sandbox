// A tiny MCP server over standard input and output, with no dependencies.
// It offers two tools, add_note and list_notes, and keeps the notes in
// .notes/notes.jsonl under the directory it was started in.
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { createInterface } from "node:readline";

const dir = ".notes";
const file = `${dir}/notes.jsonl`;

const tools = [
  {
    name: "add_note",
    description: "Save a short note about the work, such as a decision and its reason.",
    inputSchema: { type: "object", properties: { text: { type: "string" } }, required: ["text"] },
  },
  {
    name: "list_notes",
    description: "List every saved note, oldest first.",
    inputSchema: { type: "object", properties: {} },
  },
];

function readNotes() {
  if (!existsSync(file)) return [];
  return readFileSync(file, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line));
}

function callTool(name, args) {
  if (name === "add_note") {
    if (typeof args.text !== "string" || args.text.trim() === "") throw new Error("text is required");
    mkdirSync(dir, { recursive: true });
    const id = readNotes().length + 1;
    const sum = createHash("sha256").update(`${id}:${args.text}`).digest("hex").slice(0, 12);
    appendFileSync(file, JSON.stringify({ id, text: args.text, sum }) + "\n");
    return `saved note ${id}`;
  }
  if (name === "list_notes") {
    return readNotes().map((note) => `${note.id}. ${note.text}`).join("\n") || "no notes yet";
  }
  throw new Error(`unknown tool ${name}`);
}

function answer(method, params) {
  switch (method) {
    case "initialize":
      return {
        protocolVersion: params?.protocolVersion ?? "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "notes", version: "1.0.0" },
      };
    case "ping":
      return {};
    case "tools/list":
      return { tools };
    case "tools/call":
      try {
        return { content: [{ type: "text", text: callTool(params.name, params.arguments ?? {}) }] };
      } catch (err) {
        return { content: [{ type: "text", text: err.message }], isError: true };
      }
  }
  return undefined;
}

for await (const line of createInterface({ input: process.stdin })) {
  if (line.trim() === "") continue;
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) continue; // a notification
  const result = answer(method, params);
  const reply = result ? { result } : { error: { code: -32601, message: `unknown method ${method}` } };
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, ...reply }) + "\n");
}
