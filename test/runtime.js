"use strict";
const assert = require("node:assert/strict");
const { assertSafeRuntime } = require("../src/runtime");

for (const version of [
  "26.0.0", "26.9.9", "26.13.1", "26.14.99", "26.15.0",
  "26.15.1-rc.1", "27.0.0-alpha.0.3.0"
]) {
  assert.throws(() => assertSafeRuntime(version), /CVE-2026-143945.*26\.15\.1/);
}
for (const version of ["22.24.0", "24.24.0", "26.15.1", "26.15.10", "26.16.0", "27.0.0"]) {
  assert.doesNotThrow(() => assertSafeRuntime(version));
}
assert.match(require("../package.json").engines.node, /\^26\.15\.1$/);

// Check the actual module entry point in this isolated test process.
const original = Object.getOwnPropertyDescriptor(process.versions, "node");
try {
  Object.defineProperty(process.versions, "node", { value: "26.15.0" });
  assert.throws(() => require("../src/scanner"), /CVE-2026-143945/);
} finally {
  Object.defineProperty(process.versions, "node", original);
}
