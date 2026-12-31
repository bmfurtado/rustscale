// Checks the licence of every package in package-lock.json, as
// `cargo deny` does for the Rust crates. What ends up in the console's
// built files (the packages that are not development tools) must be under
// a licence that BSD-3-Clause code may include; the tools that only build
// and test it may also be under MPL-2.0.

import { readFileSync } from "node:fs";

const shipped = new Set(["MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "0BSD"]);
const tools = new Set([...shipped, "MPL-2.0"]);

const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
const refused = [];
for (const [path, entry] of Object.entries(lock.packages)) {
  if (path === "") {
    continue;
  }
  const allowed = entry.dev || entry.devOptional ? tools : shipped;
  if (!allowed.has(entry.license)) {
    const kind = allowed === tools ? "a tool" : "shipped";
    refused.push(`${path}: ${entry.license ?? "no licence named"} (${kind})`);
  }
}
if (refused.length > 0) {
  console.error(`Packages under a licence that is not allowed:\n  ${refused.join("\n  ")}`);
  process.exit(1);
}
console.log(`licences: ${Object.keys(lock.packages).length - 1} packages, all allowed`);
