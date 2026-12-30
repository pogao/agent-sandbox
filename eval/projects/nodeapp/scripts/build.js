// Copies src/ into dist/, checks that every module loads, and writes a manifest
// with the exports of each one.
import { cpSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const out = "dist";
rmSync(out, { recursive: true, force: true });
mkdirSync(out);
cpSync("src", join(out, "src"), { recursive: true });

const manifest = {};
for (const name of readdirSync(join(out, "src")).sort()) {
  if (name === "cli.js") continue; // running it is not loading it
  const module = await import(pathToFileURL(resolve(out, "src", name)).href);
  manifest[name] = Object.keys(module).sort();
}
writeFileSync(join(out, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log(`built ${Object.keys(manifest).length} modules into ${out}/`);
