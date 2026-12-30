// A small linter that needs nothing installed: every file must parse, and a
// few style rules hold.
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const dirs = ["src", "test", "scripts", "tools"];
const rules = [
  { name: "no-tabs", test: /\t/ },
  { name: "no-trailing-spaces", test: /[ \t]+$/ },
  { name: "no-var", test: /^\s*var\s/ },
  { name: "eqeqeq", test: /[^=!]==[^=]|!=[^=]/ },
  { name: "max-len", test: /^.{111,}$/ },
];

let problems = 0;
function report(file, line, message) {
  problems++;
  console.error(`${file}:${line}: ${message}`);
}

for (const dir of dirs) {
  for (const name of readdirSync(dir).filter((entry) => entry.endsWith(".js")).sort()) {
    const file = join(dir, name);
    try {
      execFileSync(process.execPath, ["--check", file], { stdio: "pipe" });
    } catch (err) {
      report(file, 1, `does not parse\n${err.stderr}`);
    }
    if (file === join("scripts", "lint.js")) continue; // the rules match themselves
    readFileSync(file, "utf8").split("\n").forEach((text, index) => {
      for (const rule of rules) if (rule.test.test(text)) report(file, index + 1, rule.name);
    });
  }
}

if (problems > 0) {
  console.error(`${problems} problem(s)`);
  process.exitCode = 1;
} else {
  console.log("lint: clean");
}
