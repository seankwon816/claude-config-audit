#!/usr/bin/env node
"use strict";

const { spawnSync } = require("child_process");
const path = require("path");

const pyScript = path.join(__dirname, "..", "py", "cli.py");
const args = ["-IS", pyScript, ...process.argv.slice(2)];
const candidates = process.platform === "win32" ? ["python", "python3"] : ["python3", "python"];

for (const bin of candidates) {
  const res = spawnSync(bin, args, { stdio: "inherit" });
  if (res.error && res.error.code === "ENOENT") {
    continue;
  }
  process.exit(res.status === null ? 2 : res.status);
}

console.error("claude-config-audit requires Python 3.10+ on PATH.");
process.exit(2);
