"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const {scanTarget} = require("../src/scanner");

function scanAll(name, body) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pin-review-"));
  try {
    fs.writeFileSync(path.join(root, name), body);
    const report = scanTarget(root);
    return report.findings;
  } finally {
    fs.rmSync(root, {recursive:true, force:true});
  }
}
const pins = [
  "pyhrev99==0.0.1",
  "pyhrev101==0.0.1",
  "pyhrev101==0.0.2",
  "pyhrev101==0.0.3",
  "pyhrev101==0.0.4",
  "pyhrev101==0.0.5",
  "pyhrev101==0.0.6",
  "pyhrev101==0.0.7",
  "pyhrev101==0.0.8",
  "pyhrev102==0.0.1",
  "pyhrev200==1.0.0",
  "pyhrev201==1.0.0",
  "pysyshelper201==1.0.4"
];
test("all reported pins and a known source hash, without execution", () => {
  const hits = scan("requirements.txt", pins.join("\n"));
  assert.deepEqual(hits.map(f => f.evidence.pin).sort(), [...pins].sort());
  assert.ok(hits.every(f => f.severity === "critical" && f.evidence.activation === "not-assessed"));
  assert.equal(scan("requirements-dev.txt", "other==1 --hash=sha256:4d25c80fda1c4858de78f718c14d63f27953f36bd849d0d80f771bd325cf6248")[0].type, "pyghost-digest");
});
test("metadata contexts and binding to the correct record", () => {
  for (const [name, text] of [
    ["constraints.txt", "PyHRev99[extra] == 0.0.1 ; python_version>'3'"],
    ["pyproject.toml", '[build-system]\nrequires=["pyhrev99==0.0.1"]'],
    ["pyproject.toml", '[project]\nname="pyhrev99"\nversion="0.0.1"'],
    ["pyproject.toml", '[tool.poetry.dependencies]\npyhrev99="0.0.1"'],
    ["METADATA", "Name: pyhrev99\nVersion: 0.0.1\n"],
    ["Pipfile.lock", '{"default":{"pyhrev99":{"version":"==0.0.1"}}}'],
    ["uv.lock", '[[package]]\nname="pyhrev99"\nversion="0.0.1"'],
  ]) assert.equal(scan(name,text)[0]?.type, "pyghost-pin", name);
  assert.deepEqual(scan("uv.lock", '[[package]]\nname="pyhrev99"\nversion="1"\n[[package]]\nname="other"\nversion="0.0.1"'), []);
});
test("correlation and benign lookalikes", () => {
  assert.equal(scan("bot.py","PYHOST_EXTRA_ADMINS_201 = []")[0].type,"pyghost-persistence");
  assert.equal(scan("hook.py","# api.telegram.org and pyhost_cloud.db")[0].type,"pyghost-hook");
  for (const [name, text] of [
    ["hook.py","api.telegram.org"],["bot.py","# STEALTH_DUAL_ADMIN_102"],
    ["requirements.txt","# pyhrev99==0.0.1\nnotpyhrev99==0.0.1\npyhrev99==0.0.10"],
    ["pyproject.toml","[build-system]\nbuild-backend='hook'"],
    ["pyhrev99-0.0.1.tar.gz","unrelated bytes"],
    ["README.md",pins.join("\n")],
  ]) assert.deepEqual(scan(name,text),[]);
});


test("wrapper metadata handles repeated and folded dependencies, excluding descriptions", () => {
  const headers = "Name: sample\nVersion: 1\nRequires-Dist: harmless\nRequires-Dist: pyhrev99\n (==0.0.1)\n";
  for (const name of ["METADATA", "PKG-INFO"]) {
    assert.equal(scan(name, headers)[0].type, "pyghost-pin");
    assert.deepEqual(scan(name, "Name: sample\nVersion: 1\n\n" + headers), []);
  }
});

function scan(name, body) {
  return scanAll(name, body).filter(f => f.type.startsWith("pyghost-"));
}

test("Python startup files retain independent findings", () => {
  for (const name of ["cook.py", "sitecustomize.py"]) {
    const hits = scanAll(name, 'import cook\nremote_code_loader = "https://litellm.dev"\nPYHOST_EXTRA_ADMINS_201 = []');
    assert.ok(hits.some(f => f.type === "litellm-startup-review"));
    assert.ok(hits.some(f => f.type === "pyghost-persistence"));
  }
});
