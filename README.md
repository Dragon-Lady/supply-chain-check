# supply-chain-check

## Node.js runtime safety

Use Node.js 22.23.4+, 24.22.1+, or 26.15.1+ within those supported major versions.
Before scanning, the tool refuses Node.js 26 releases below 26.15.1 and
prerelease builds of Node.js 26 and 27. Check with `node --version`.
If the scan is refused, update Node.js and run it again. Updating the
scanner alone cannot fix the [JSON parser vulnerability](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability).

October 8 update: exact Tensorlake 0.5.144 package/payload checks and ordered
token-monitor warnings are in the default scan. See the
[dated evidence, limitations and inert test instructions](docs/advisory.md#tensorlake-response-update--2026-10-08).


`--report` creates a new private file (0600 on POSIX). Existing destinations,
including symlink, hard-link, and parent-directory aliases of scanned files,
are refused. Choose a new report filename for each run; its parent must exist.

Read-only supply-chain scanner for checking a project before you run installs,
builds, tests, dev servers, editor tasks, or agent tooling.

It looks for known malicious package names, lockfile entries, payload filenames,
tool-config traps, and high-signal incident strings across npm, PyPI, Composer,
Ruby, editor-extension, and agent-config surfaces.

## Safety

- Read-only: no installs, scripts, registry calls, cleanup, telemetry, or secret
  handling.
- A clean result is not an all-clear; it only means this rule set did not match.
- Findings are review signals. Confirm context before treating a host as clean or
  compromised.

## Run

```bash
node ./bin/supply-chain-check.js /path/to/project
```

Print finding-specific next references:

```bash
node ./bin/supply-chain-check.js /path/to/project --response-plan
```

Write JSON:

```bash
node ./bin/supply-chain-check.js /path/to/project --json --response-plan --report report.json
```

Exit codes:

- `0`: no likely exposure found and the scan was complete
- `1`: scanner/runtime error, including missing or unsupported explicit targets
- `2`: likely exposure indicators found
- `3`: scan incomplete: a directory could not be listed (reported as a low
  `read-error` finding; `coverage.complete` is false in the JSON report), or
  Tensorlake candidate inspection was incomplete. Review the reported paths.
- `4`: sequence-sensitive token-monitor artifact found; follow the STOP
  guidance before revoking tokens or removing anything

Precedence when several apply: `4` > `2` > `3` > `0`.

Build-output folders (`dist`, `build`, `coverage`, `.next`) are skipped in
the project itself but always scanned inside installed dependencies, including
when the scan target is itself inside `node_modules` (for example
`node_modules/<pkg>`).

Known gap: an extracted npm package scanned outside `node_modules` (for
example the `package/` folder from `npm pack` or a downloaded tarball) looks
like a project root, so its build-output folders (`dist`, `build`,
`coverage` and `.next`) are still skipped. The complete workaround is to
place the package under a `node_modules/` folder before scanning (for
example `node_modules/<pkg>`). Scanning `package/dist` directly is only a
partial workaround: build-output folders nested inside it (such as
`package/dist/build`) are still skipped.

## What It Catches

Coverage includes current supply-chain and developer-tooling indicators from:

- DPRK npm RAT packages and `utils.cjs` postinstall behavior
- Easy-day-js / Mastra npm package takeover indicators
- July 2026 npm/PyPI campaigns: compromised `jscrambler` and Injective
  versions, Paperclip2 manifest-only reverse shells, `polymarket-kit`, Rollup
  lookalikes, and Paysafe/Skrill/Neteller payment-SDK typosquats
- August 4, 2026 keyv / cacheable (ChainDrop / Shai-Hulud "Here We Go Again")
  exact-version seed carriers (`keyv@6.0.0` and ten related packages), campaign
  network/text markers (including Ox Security extortion string, RSA public-key
  fingerprint, `router_runtime.js`, opensearch-js git pin), and package-lock
  v2/v3 path/tarball matching. Ox Security's August 4 report gave an early
  estimate of ~444 packages / 1,600+ versions / 2B+ monthly downloads; this
  scanner covers the named seed carriers, not the full later inventory.
  The campaign involved credential theft + IDE/AI persistence
  + dead-man + GitHub exfil; recommended actions: rotate keys+2FA, downgrade
  packages, search/revoke affected GitHub accounts (under IR order). Credits:
  **Ox Security** and **Moshe Simon** (@MosheTov; X post → Ox blog), Snyk, StepSecurity, Aikido, Wiz, and JFrog.
  **Cross-platform npm ecosystem risk** (any OS/lane), not Linux-only; scanners
  stay read-only.
- SafeDep procwire / routecraft Windows npm dropper indicators
- JFrog / The Hacker News PostCSS-lookalike Windows RAT package and payload
  indicators
- Mini Shai-Hulud / Miasma / Hades npm and PyPI waves
- OX/JFrog June 25 Miasma/Hades npm variant indicators, including affected
  `leo-*`, `serverless-*`, `solo-nav`, `rstreams-*`, and
  `@immobiliarelabs/backstage-*` GitLab and LDAP auth package versions plus
  reported GitHub exfil, raw payload-path, `SEED_PAT`/`Seeder` markers,
  credential-stealing auth-plugin rotation guidance, and SafeDep-reported
  `snapshot-*` / fake `Dependabot Updates` workflow poisoning terms
- Langflow `CVE-2026-10561`, `CVE-2026-7664`, and `CVE-2026-55450`
  vulnerable Python dependency pins before their fixed releases
- Laravel Livewire `CVE-2025-54068` vulnerable Composer pins before `3.6.4`
  and broad v3 Composer constraints requiring lockfile verification
- Solana FakeFix / CMS loader packages and wallet/key exfil strings
- GlassWASM Open VSX extension indicators
- Socket's October GlassWorm editor-extension report: exact identities for
  confirmed malicious distributed builds trigger artifact/source review;
  related theme-cluster identities remain review-only because not every version
  was weaponized
- JetBrains Marketplace AI-key stealer plugin IDs, endpoint, static auth token,
  and save/apply exfiltration indicators
- Supply Chain Attack catalog npm malware packages, including `free-claude`,
  `free-anthropic-claude`, `search-from-search`, `node-fetch-utils`,
  `signup-embedder`, `node-core-libs`, and `ts-grok`
- Checkmarx ChainVeil npm package indicators, including `tailwindcss-merge`,
  `sass-format`, `sass-formats`, and `rate-limit-flexible`
- JFrog VS Code folder-open autorun / blockchain dead-drop npm indicators for
  `html-to-gutenberg@4.2.11` and `fetch-page-assets@1.2.9`, including the
  fake `fa-solid-400.woff2` payload filename and reported hashes
- Nextron Research Packagist indicator for malicious
  `dcat-auth-google-2fa@1.0.2.0`, including `r[.]keepex[.]xyz` exfil strings
  and the reported hardcoded 2FA bypass marker
- Browser-extension all-sites permission drift paired with commerce/affiliate
  telemetry SDK signals, including the Volume Booster / Give Freely OSINT watch
- Island/THN Adblock for YouTube extension indicators, including
  `cmedhionkhpnakcndndgjdbohmhepckk`, related removed extension IDs,
  `api.adblock-for-youtube.com`, Unistream infrastructure, and dormant
  `trusted-create-element` / MAIN-world scriptlet injection shape
- OtterCookie npm packages and Vercel-hosted C2 strings
- Astro config-as-code loader traps
- OpenClaw risky versions/configs
- AutoJack / AutoGen Studio local MCP WebSocket control-plane indicators and
  reported vulnerable `autogenstudio` pre-release builds
- npm v12 install-script, Git dependency, and remote tarball readiness checks

For npm v12 readiness findings, treat script/source approval as temporary,
version-scoped trust: keep `allowScripts`, `allow-git`, and `allow-remote`
approvals narrow, pin reviewed package versions, and re-review on upgrade.

Source links live in [docs/sources.md](docs/sources.md).

## If It Finds Something

1. Stop running commands in that tree.
2. If it is only a dependency/source reference, remove it and regenerate
   lockfiles from a clean or quarantined environment.
3. If anything may have executed, stop using the host for credential work and
   move to incident response.
4. Rotate credentials only from a clean machine.

More detail: [docs/response-guide.md](docs/response-guide.md).

## License

MIT

## Related read-only tooling

Complementary **read-only** tools in the same security kit:

- **actions-warden** (PyPI, Dragon Lady) — read-only auditor for risky or injected GitHub Actions workflow config under `.github/workflows/`. After token theft, CI injection is a common next step. `pipx install actions-warden` then `actions-warden /path/to/repo`. Does not execute workflows or modify files. https://github.com/Dragon-Lady/actions-warden · https://pypi.org/project/actions-warden/

## Push Guard upgrade preparation

The reviewed `.push-guard-allow` file scopes exceptions to exact workflow rules
and files containing detector definitions, inert fixtures or scanner metadata.
It cannot exempt credentials, personal terms or private paths. Review any change
to an allowed file; an exception applies to that rule throughout that file.

Keep the shared hook tool at 0.4.2 during migration. Existing inline fixture
comments remain temporarily because its pre-push command does not read this
policy. Push Guard 0.4.3 ignores those comments and reads policy from the
destination base commit. Establish and review the policy there before upgrading;
adding it in the same push as a matching fixture cannot approve that fixture.
New destination refs have no base policy and receive no exceptions.

Verify outgoing ranges and built packages with the reviewed candidate scanner
before upgrading. Package scans must select this reviewed repository policy
explicitly. Do not disable verification to get a fixture through the hook.

## Reviewed October additions (unreleased)

Static checks cover exact MALFEX `imgdecode` 1.0.0–1.0.3 metadata and
Apex package identities as review leads, including npm manifests and supported
lock records. Version ranges are not treated as resolved malicious artifacts.
Folder-open tasks executing the reported fake-font path are checked by default;
JSONC comments and trailing commas are supported. Ordinary font assets do not
trigger that behavior rule. Collector endpoints are correlation leads.

Airflow SSH/SFTP exact provider pins before 7.0.0 prompt host-key configuration
review, with async SFTP called out separately. Explicit verification opt-ins do
not certify other connections. Harbor image tags use the three published
advisory ranges. Debian package status records provide curl backport-review
leads and AnyDesk Linux inventory; no executable is launched. curl maintenance
fixes are excluded, while distribution patch status remains unverified.

These additions inspect dependency/configuration metadata up to 32 MiB and
general source text up to 2 MiB. Larger general source files are explicitly
reported as outside the October text-rule scope, without raising project risk
or claiming those contents were scanned. Unreadable, oversized or malformed
required metadata still makes coverage incomplete. Malformed incidental test,
example or generated JSON is reported at low severity when it contains no
campaign or escape markers; valid metadata there is still inspected. They never contact
listed infrastructure, and do not establish execution or runtime exploitability.
Python support covers exact requirements, supported pyproject requirement strings,
uv/Pipfile locks and explicitly visited METADATA files; other formats and ranges
need manual resolution. RPM inventory and live network reachability are outside
these additions. Releases remain subject to review and package scanning.

Static review now includes Windows, Linux and macOS task overrides and
case-insensitive fake-font filename variants. Tensorlake dependency metadata
has a 32 MiB inspection budget; named payload files retain their 2 MiB limit.
Malformed incidental fixture/example manifests produce a visible scope notice;
active manifests and malformed content mentioning Tensorlake remain incomplete.

### PyGhost checks

Scans cover the 13 listed Python releases, 12 published source archive
checksums, and Python administrator or hosting hook markers. Checks read
metadata and small local files without installing packages or importing
build backends. The archive check hashes raw .tar.gz, .tgz and .body files
within the 2 MiB inspection limit. A package reference or a cached file
alone does not establish execution. If a build ran, isolate the host and
review reachable credentials and bot access from a trusted system.

Sources include [OX Security's investigation](https://www.ox.security/blog/pyghost-malicious-pypi-packages-backdoor-pyhost-cloud-for-a-telegram-bot-pushing-illegal-content/)
and [OSV MAL-2026-22006](https://osv.dev/vulnerability/MAL-2026-22006).
