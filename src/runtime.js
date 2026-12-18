"use strict";

// CVE-2026-143945 can corrupt V8 memory even when JSON.parse throws.
// Check before loading scanner code or reading any scan target.
function assertSafeRuntime(version = process.versions.node) {
  const [major, minor, patch] = version.split(/[.+-]/, 3).map(Number);
  if (major === 26 && (minor < 15 || (minor === 15 && patch < 1) || version.includes("-")) ||
      major === 27 && version.includes("-")) {
    throw new Error(
      "Scan refused on Node.js " + version + " (CVE-2026-143945). " +
      "Use stable Node.js 26.15.1 or later in the 26.x line, or a supported Node.js 22 or 24 release."
    );
  }
}

module.exports = { assertSafeRuntime };
