"use strict";

const {createHash} = require("node:crypto");
const source = "https://www.ox.security/blog/pyghost-malicious-pypi-packages-backdoor-pyhost-cloud-for-a-telegram-bot-pushing-illegal-content/";
// The last release has independent OSV confirmation but no published
// source archive digest in the campaign report.
const releases = new Map(Object.entries({
  "pyhrev99==0.0.1": "4d25c80fda1c4858de78f718c14d63f27953f36bd849d0d80f771bd325cf6248",
  "pyhrev101==0.0.1": "2cb07f349caedd0ced1f7e7d80ec522b2b2c9cdf14b65a3234c2fb762cff957d",
  "pyhrev101==0.0.2": "1f58b4dd370b9ae87a0ed80aaf5bac34d96b3089a7d7be1b457b8d7b2eba91a5",
  "pyhrev101==0.0.3": "8bd12ac049449b94822b9a87858883882fd20f11658408a2601b0f6ce6a37c7e",
  "pyhrev101==0.0.4": "2b010d8a6435578c4a65f481917097bf81b9bb90ae3966dfeaf406a5353d1747",
  "pyhrev101==0.0.5": "48f6666f8fee1dbe0118222ac6be6feacc3db275bee1969040b6fc75daf7f1ff",
  "pyhrev101==0.0.6": "56c87ddcd57f84209904037ac645f5eeca8a7087f3bba4ff7e7a2f077f425f1a",
  "pyhrev101==0.0.7": "9323cf671629a113cee78f4aa7bf1ea8fb8e083ecba8e46d8da62d668439da7d",
  "pyhrev101==0.0.8": "a4a31d0cd173076db551fa8e0444ea5cb24afc78175ee8e247f11805ec18354f",
  "pyhrev102==0.0.1": "63cf0c90def786c56dc1a05ee88dd00f9441a3a9bf605d83953558f908b3663e",
  "pyhrev200==1.0.0": "c1131927b377e93352a92a05f5d66fed85f79dee80255162138c2a55d96e9230",
  "pyhrev201==1.0.0": "4b842ea1164721ef2d241fe7029b9198176b375a64d24b60dd5351d0c677c355",
  "pysyshelper201==1.0.4": null
}));
const names = new Set([...releases.keys()].map(pin => pin.split("==")[0]));
const hashes = new Map([...releases].filter(([, digest]) => digest).map(([pin, digest]) => [digest, pin]));
const advice = "Do not build suspect packages. If a build ran, isolate the host and review bot access and credentials from a trusted system.";
const archive = base => /\.(?:tar\.gz|tgz|body)$/i.test(base);
const candidate = base => archive(base) || base.endsWith(".py");

function finding(path, type, severity, detail, pin) {
  return {
    path, type: "pyghost-" + type, severity,
    message: detail + " Execution is unverified. " + advice,
    evidence: {source, activation: "not-assessed", lastVerified: "2026-12-17",
      ...(pin ? {pin} : {}),
      ...(pin === "pysyshelper201==1.0.4" ? {advisory: "https://osv.dev/vulnerability/MAL-2026-22006"} : {})},
  };
}

function metadata(file, text, packages) {
  const hits = [];
  for (const {name, version} of packages) {
    const pin = name + "==" + version;
    if (releases.has(pin)) hits.push(finding(file, "pin", "critical", "Reported malicious release " + pin + " in dependency metadata.", pin));
  }
  for (const digest of new Set(text.match(/\b[a-f0-9]{64}\b/gi) || [])) {
    const pin = hashes.get(digest.toLowerCase());
    if (pin) hits.push(finding(file, "digest", "critical", "Metadata references the published source digest for " + pin + ".", pin));
  }
  return hits;
}

function inspect(file, base, bytes) {
  if (archive(base)) {
    const pin = hashes.get(createHash("sha256").update(bytes).digest("hex"));
    return pin ? [finding(file, "archive", "critical", "Source archive matches the published SHA-256 for " + pin + ".", pin)] : [];
  }
  const text = bytes.toString("utf8");
  const hits = [];
  if (text.split(/\r?\n/).some(line => !/^\s*#/.test(line) && /\b(?:STEALTH_DUAL_ADMIN_10[23]|_StealthAdminID|PYHOST_EXTRA_ADMINS_201)\b/.test(line))) {
    hits.push(finding(file, "persistence", "high", "Review a Python administrator marker associated with PyGhost."));
  }
  if (base === "hook.py" && text.includes("api.telegram.org") && (text.includes("pyhost_cloud.db") || text.includes("/home/container"))) {
    hits.push(finding(file, "hook", "high", "Review a Python hook combining Telegram and hosting indicators."));
  }
  return hits;
}

module.exports = {names, candidate, inspect, metadata};

