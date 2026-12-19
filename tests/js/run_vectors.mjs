#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "../..");
const require = createRequire(import.meta.url);
const engine = require(path.join(root, "src/quant_guard/gateway/static/firewall_engine.js"));

function runFile(relPath) {
  const full = path.join(root, relPath);
  const doc = JSON.parse(fs.readFileSync(full, "utf8"));
  const basePolicy = doc.policy;
  let passed = 0;
  const failures = [];

  for (const vec of doc.vectors) {
    const policy = { ...basePolicy, ...(vec.policy_overrides || {}) };
    const actual = engine.evaluate(policy, vec.input, { ...vec.state, now: vec.now });
    const exp = vec.expected;
    const actualStatuses = actual.locks.map(l => l.status);
    const ok =
      actual.action === exp.action &&
      actual.reason_code === exp.reason_code &&
      actual.effective_leverage === exp.effective_leverage &&
      JSON.stringify(actualStatuses) === JSON.stringify(exp.lock_statuses);

    if (ok) {
      passed++;
    } else {
      failures.push({
        name: vec.name,
        expected: exp,
        actual: {
          action: actual.action,
          reason_code: actual.reason_code,
          effective_leverage: actual.effective_leverage,
          lock_statuses: actualStatuses,
          lock_codes: actual.locks.map(l => l.code),
        },
      });
    }
  }

  console.log(`${relPath}: ${passed}/${doc.vectors.length} passed`);
  if (failures.length > 0) {
    console.error("FAILURES (first 5):", JSON.stringify(failures.slice(0, 5), null, 2));
    process.exit(1);
  }
}

runFile("tests/vectors/firewall_vectors.json");
runFile("tests/vectors/fuzz_parity_vectors.json");
