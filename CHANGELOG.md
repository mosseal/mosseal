# Changelog

All notable changes to MOSSEAL are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with the envelope-format caveat described in [`docs/versioning.md`](docs/versioning.md).

## [0.3.1] - 2026-12-15

### Changed

- **Dependency refresh** — the Rust workspace was updated to the latest
  semver-compatible releases (`clap` 4.6.10, `serde`/`serde_json` 1.0.230/1.0.157,
  `sha2` 0.11.3, `rand` 0.10.5, `zeroize` 1.9.2, `thiserror` 2.0.21, `base64`
  0.23.1, `wasm-bindgen` 0.2.130, and `web-sys`/`js-sys` 0.3.107), and both npm
  packages refreshed their dev tooling (`vite` 8.4.4, `vitest` 5.1.2, `oxlint`
  1.98.0, `@types/node` 26.6.12, `@playwright/test` 1.66.0). No API, envelope, or
  wire-format changes.

## [0.3.0] - 2026-10-19

### Added

- **Envelope v2: key commitment** (spec 01/02) — v2 plaintexts are prefixed with
  `SHA-256("mosseal/v2" ‖ key)[..16]`, verified before payload parsing. This closes the
  AES-GCM partitioning/forgery hole where a crafted ciphertext could decrypt to different
  valid plaintexts under different keys. Cost: +16 bytes per v2 link. Seals always emit
  v2; **every v1 link keeps opening** through the same pipeline (v1 vectors are pinned and
  byte-identical — the drift tripwire doubles as the compat proof).
- **Multi-secret links (`MULTI` kind `0x03`, spec 01)** — one link carrying N secrets
  under N independent passwords. Each slot runs its own Argon2id over its own fresh
  salt/nonce (never one derive sliced into N keys), binds its position into its GCM tag
  (AAD), and enforces its own expiry. Open tries slots in order; all failing yields
  `BAD_PASSWORD` with no oracle about which slot almost matched. Slot cap 4 by default,
  8 via the compile-time `MOSSEAL_MULTI_MAX_SLOTS=8` flag. New seal-time error code
  `TOO_MANY_SLOTS` (additive; minor per docs/versioning.md).
- **Deniable links (spec 09)** — a normal v2 cover link hiding a complete hidden envelope
  at a password-derived offset, padded to fixed size classes (1/2/4 KiB) so links in a
  class are byte-length-identical. Two selectable cover modes: `cover=hidden`
  (password-keyed cover; hidden receiver needs both passwords — VeraCrypt model) and
  `cover=plain` (password-less cover; hidden receiver needs only the hidden password).
  Hidden layers can be a single secret or a `MULTI`. Hidden access is explicit-only
  (`openHidden`); wrong hidden password and absent layer are indistinguishable by design.
- **wasm surface** (spec 02) — `sealMulti(slots, expSecs)`, `sealDeniable(cover, hidden,
  sizeClass)`, `openHidden(link, coverPassword, hiddenPassword)`; the open-result JS shape
  is unchanged (no `version` field serialized — the CLI is the only surface that prints
  it).
- **TS wrapper (`@mosseal/core`, spec 04)** — `sealFragment({ slots })` routes to
  `sealMulti`; `sealDeniableFragment` / `generateDeniableShareUrl`;
  `openHiddenFragment`; `TooManySlots` error code. `openFragment`/`openFromUrl` untouched.
- **CLI (native + TS admin, spec 05)** — `seal-multi` (`--slot pw=secret` repeats or
  `--slots-file` JSON), `seal-deniable` (`--cover-mode`, `--cover-password`,
  `--cover-decoy`, `--hidden-slot`/`--hidden-slots-file`, `--hidden-password`,
  `--size-class`), and `open --hidden-password` for the deniable path. `open` now prints a
  `version:` line (the only version exposure, decision D9). Both admin surfaces stay
  byte- and stdout-identical.
- **Vectors & fuzzing (spec 08)** — v2 roundtrips, a commitment-tamper forge vector,
  multi/deniable roundtrips with deterministic padding seeds, hidden-open error vectors,
  and the `TOO_MANY_SLOTS` seal vector. New nightly fuzz target `hidden_extract`
  (arbitrary fragments + passwords → no panic, taxonomy-only); the stable fuzz-smoke
  corpus now covers v2 envelopes, multi blobs, deniable covers, and hostile masked
  lengths.

### Changed

- **KDF constructions are unchanged in v2**: HKDF / Argon2id are reused
  verbatim; password-less v2 links remain binary-readable exactly as v1's (migrate via
  epoch rotation).

## [0.2.3] - 2026-10-01

### Changed

- **npm distribution moved to the public npm registry (npmjs)** — both packages
  (`@mosseal/core`, `@mosseal/cli`) now publish to `registry.npmjs.org` instead of
  GitHub Packages. The `release` workflow publishes under the `next` dist-tag via
  npm trusted publishing (OIDC), and `release-published.yml` promotes `next` →
  `latest` on npmjs. The separate `release-npmjs` mirror workflow and the
  `publishConfig.registry` overrides were removed, so no `.npmrc` or token is
  needed to install the packages.

## [0.2.2] - 2026-10-01

### Changed

- **npmjs bootstrap flow** (spec 06) — the `release-npmjs` workflow now uses
  **staged publishing** for the first-ever publish of a package: a stage-only
  granular access token runs `npm stage publish`, the workflow captures each stage
  id automatically, and a maintainer approves it with 2FA (`npm stage approve`)
  before the package goes live. Once a package exists, subsequent releases publish
  via OIDC trusted publishing. The workflow and `docs/development.md` document the
  full two-phase bootstrap sequence.
- **Draft Release notes are optional** — a version with no `CHANGELOG.md` entry no
  longer fails the release; the draft simply omits the version notes (the staging
  note is still appended).

### Fixed

- **Release CI** — `npm ci` and the release workflow were corrected so the
  consistency check and package builds run reliably.

## [0.2.1] - 2026-09-29

### Added

- **Draft Release notes are generated from `CHANGELOG.md`** (spec 06) — the
  `release` workflow extracts the `[<version>]` section with
  [`parse-changelog`](https://github.com/taiki-e/parse-changelog) and uses it as the
  draft Release body (plus a short `next`-dist-tag/artifacts note), instead of a
  hardcoded string. A missing `CHANGELOG.md` entry now fails the release rather than
  drafting an empty body.
- **Native CLI binaries in releases** (spec 06) — the `release` workflow now
  cross-compiles the `mosseal` CLI for every supported platform and attaches one
  archive per target (`mosseal-v<version>-<target>.tar.gz`, `.zip` on Windows) plus a
  `SHA256SUMS` file to the draft GitHub Release. Targets: linux `x86_64`/`aarch64`
  (gnu + musl), macOS `x86_64`/`aarch64`, and Windows `x86_64-msvc`. The workflow is
  restructured into `version` → (`npm`, `binaries`) → `draft-release` jobs.

### Fixed

- **CI `wasm-test` (node) failed to parse the workspace manifests** —
  `jetli/wasm-pack-action@v0.4.0` could not resolve `version: latest` (the wasm-pack
  repo moved from `drager/wasm-pack` to `wasm-bindgen/wasm-pack`) and silently fell
  back to its hardcoded **wasm-pack 0.9.1** (2020), which predates Cargo workspace
  inheritance and rejected `license.workspace = true` with `invalid type: map,
  expected a string for key package.license`. All workflows now install wasm-pack via
  `taiki-e/install-action` (already used for `cargo-deny`/`cargo-machete`/
  `cargo-llvm-cov`/`cargo-fuzz`), which installs from GitHub Releases with checksum
  verification and tracks the current repo.

### Changed

- **CI tools are pinned to exact versions** (spec 06) — every
  `taiki-e/install-action` usage now pins the tool version
  (`wasm-pack@0.15.0`, `parse-changelog@0.6.17`, `cargo-deny@0.20.2`,
  `cargo-machete@0.9.2`, `cargo-llvm-cov@0.9.1`, `cargo-fuzz@0.13.2`). The unpinned
  form applies a dependency cooldown and can drift between runs; pinning keeps CI and
  release builds reproducible. All six were verified against this workspace at those
  versions (`cargo deny --all-features check`, `cargo machete`, and the wasm-pack
  builds all pass).

## [0.2.0] - 2026-09-29

### Added

- **Admin commands in the TS CLI** (spec 05) — `npx mosseal gen-secret`, `seal`, and
  `open` now expose the native `mosseal-cli` trusted-admin surface, so links can be
  sealed/opened **without a Rust toolchain**. Sealing/opening runs a precompiled admin
  wasm shipped in the package; `gen-secret` uses `node:crypto`. Epochs/domains resolve
  from `--epochs`/`--domains`, then `MOSSEAL_EPOCHS`/`MOSSEAL_ALLOWED_DOMAINS`, then the
  `.env` slots. `--password` takes an optional value (bare `--password` prompts on a TTY
  with echo off).
- **`mosseal-admin-wasm`** (crate) — the wasm-bindgen admin surface
  (`Admin::new/seal/open`) backing the TS CLI's admin commands. Epochs/domains are
  runtime arguments (no `obfuse!` codegen), and it mirrors `mosseal-cli`'s trusted-path
  semantics (`runtime_hostname: None`, `TimeMode::Lenient`, no-network fetcher).
- **`--kind <token|binary-blob>`** on the native `mosseal-cli seal` (spec 01), matching
  the TS CLI's `--kind`.
- **`--version` / `-V`** on the TS CLI, matching the native binary.
- **`scripts/sync-admin-wasm.mjs`** — builds + vendors the admin wasm (a derived
  artifact, not committed) at `npm pack`/publish time and in CI, mirroring
  `sync-core-crate.mjs`.

### Fixed

- **CLI error-format parity** — the native `mosseal-cli` printed lowercase prose
  (`Error: bad password: gcm tag mismatch`) while the TS CLI printed the bare stable
  code, contradicting spec 05's documented contract. Both surfaces now emit
  `Error: <CODE>: <detail>` (e.g. `Error: BAD_PASSWORD: gcm tag mismatch`) and exit
  non-zero, so scripts can match on the code regardless of surface.
- **TS CLI `--exp` silently dropped the expiry** — a non-integer value (e.g. `--exp abc`)
  coerced to `NaN`, which the wasm treated as "no expiry". It is now rejected, matching
  clap's `u64` parse.
- **TS CLI trimmed empty domain entries** — `--domains "a.test,"` was silently accepted
  while the native CLI rejects it. The admin wasm now splits on `,` preserving empty
  entries (matching clap's `value_delimiter`), so both fail with `DOMAIN_MISMATCH`.
- **TS CLI flag presence** — an explicit `--epochs ""` fell through to `.env` because
  presence was tested by truthiness; it now reaches the wasm and fails with the same
  `EPOCH_RETIRED` the native CLI reports.

### Changed

- **Native `mosseal-cli` error output** — errors are now `Error: <CODE>: <detail>`
  instead of `Error: <lowercase prose>`. The stable code is always the prefix; the
  human-readable detail follows. **Breaking for scripts that matched the old prose.**

## [0.1.0] - 2026-09-28

### Added

- **GitHub Packages distribution** — both packages now publish to
  `npm.pkg.github.com` (via `publishConfig`), and the `release` workflow gained a
  `release` mode that builds + packs both packages and creates a **draft GitHub
  Release** with the tarballs attached. Publishing to the registry stays manual.
- **`mosseal-core`** — platform-agnostic crypto engine (spec 02):
  - `envelope.rs` — spec 01 binary format, AAD = header prefix, base64url codec, u32 payload length prefix.
  - `binding.rs` — spec 03 sorted-whitelist binding string + exact-match runtime gate.
  - `epoch.rs` — spec 02 key-epoch registry with `EPOCH_RETIRED` semantics.
  - `kdf.rs` — HKDF-SHA256 default path, Argon2id password path (spec 02: replaces, not layers).
  - `time.rs` — spec 07 time sources/parsers, strict/lenient modes, cache, skew.
  - `seal.rs` — `SealContext::{seal, open}` orchestration and the full error taxonomy.
- **`mosseal-wasm`** — wasm-bindgen surface (`Mosseal::new/seal/open`,
  `register_time_fetcher` JS bridge) and the `secrets.rs` codegen slot.
- **`mosseal-cli`** (Rust) — `seal` / `open` / `gen-secret` trusted admin path.
- **`mosseal`** (npm CLI builder, spec 05) — `init`, `build`, `rotate`, `doctor`;
  compile-time secret injection via generated `obfuse!` literals; `--dry-run` planner.
- **`@mosseal/core`** (npm TS wrapper, spec 04) — `Mosseal.load()`, URL layer
  (`generateShareUrl`, `openFromUrl`, `isMossealUrl`, `scrubFragmentFromUrl`),
  `MossealError` mirroring the wasm taxonomy, and the JS time-fetcher bridge.
- **Conformance vectors** (spec 08) — `crates/mosseal-vectors` generates the checked-in
  `vectors.json`; `tests/drift.rs` is the format-drift tripwire; the Node suite
  reproduces seal/open byte-exactly against the real wasm.
- **Robustness / fuzz coverage** (spec 08) — `fuzz/` holds nightly `cargo fuzz` targets
  (`decode`, `open`); `crates/mosseal-core/tests/fuzz_smoke.rs` is the stable-toolchain
  deterministic counterpart (arbitrary bytes, mutated envelopes, hostile fragments,
  every truncation boundary → no panics, taxonomy-only errors).
- **URL/QR budget test** (spec 08) — QR-friendly payload (255 B + password) → URL ≤ 512 bytes
  and a `qrcode`/`jsqr` roundtrip that decodes back to the exact URL.
- **Browser suite** (spec 08, Playwright) — `packages/core/e2e/` drives the real wrapper
  against the real consumer-compiled wasm in Chromium: cross-host portability +
  `DOMAIN_MISMATCH` via `page.route`-fulfilled fake hosts (`a.test`/`b.test`/`c.test`),
  the strict/lenient net-time matrix (spec 07) via mocked time sources, and a network-tab
  assertion that no `#ms=` fragment ever appears in an outgoing request.
- **Argon2id timing assertion** (spec 08) — password mode must dominate HKDF and stay
  under the UX ceiling (see the timing note under *Changed*).
- **CI** (`.github/workflows/ci.yml`) — `rust-native` (fmt/clippy/test incl. `fuzz_smoke`/
  vectors drift on win+linux), `fuzz-smoke` (nightly `cargo fuzz`, Linux), `wasm-node`
  (conformance wasm + vitest + URL/QR budget + timing), `wasm-browser` (Playwright),
  `packages` (CLI unit tests + `npm pack --dry-run`), and `doctor-clean` (`mosseal doctor`
  + an end-to-end `init`/`build` from the packed tarball inside a `node:22-bookworm`
  container).
- **Supply-chain gate** (spec 06) — `deny.toml` (advisories, license allow-list, banned
  crates, crates.io-only sources) + a `supply-chain` CI job running `cargo deny` and
  `cargo machete` (the manual unused-dep audit is now enforced).
- **Coverage report** (spec 08) — a report-only `coverage` CI job uploads the
  `cargo llvm-cov` summary as an artifact. No hard floor yet (deliberate).
- **Browser `wasm-bindgen-test` leg** (spec 08) — the `wasm-test` job is now a
  node/chrome matrix, so browser-only paths (`web_sys::window` hostname detection) run
  where they actually execute.
- **Release automation** (spec 06) — `scripts/release.mjs` (`--check` / `--version X.Y.Z`)
  bumps all manifests in lockstep, regenerates `vectors.json`, and refreshes the vendored
  crate; a `release.yml` `workflow_dispatch` job wires it up. Publishing stays manual.
- **Package READMEs** — `packages/mosseal/README.md` (CLI usage, env vars,
  prerequisites, **consumer GitHub Actions snippet** with `rust-cache` +
  `jetli/wasm-pack-action`) and `packages/core/README.md` (wrapper API, error codes,
  notes). Both ship in the npm tarballs and render on the package pages.
- **Docs** — `docs/versioning.md` (semver + envelope-version policy) and
  `docs/epoch-rotation.md` (rotation runbook).
- **Full Rust test-coverage pass** — the workspace went from 45 to **100 tests**:
  `mosseal-cli` gained a `src/lib.rs` + thin bin and is now covered by 10 unit and
  8 `assert_cmd` integration tests; `mosseal-core` gained 26 unit + 9 end-to-end
  integration tests (incl. a golden-fragment lock, a no-leak assertion, and the
  full error taxonomy); `mosseal-vectors` gained an `UNSUPPORTED_KIND` vector,
  roundtrip re-open checks, and `--check`/`--stdout` coverage; `mosseal-wasm` gained
  `wasm-bindgen-test` coverage (new `wasm-test` CI job). Native coverage is
  **91.6% regions / 91.2% lines** (`cargo llvm-cov`).
- **`mosseal doctor --network`** — opt-in time-source reachability probe (spec 05). The
  default `doctor` run stays fast and air-gapped-CI-safe; `--network` adds a check that
  fails with a hint when the network is unreachable (strict-time builds would fail
  `open()`).
- **Vendored `mosseal-core` crate is now generated, not committed** — the
  `packages/mosseal/template/mosseal-core-<ver>.crate` snapshot is a derived artifact
  and is no longer tracked in git. It is regenerated automatically by `npm pack` /
  `npm publish` (the `prepack` script → `scripts/sync-core-crate.mjs`), by the
  conformance-wasm builder when missing (so `packages/core` tests work on a fresh
  clone), and on demand via `npm run sync:core` — so it can no longer drift from
  `crates/mosseal-core`. The `packages` CI job packs the CLI and asserts the crate
  lands in the tarball.

### Fixed

- **CI `install-action` shorthand** — `taiki-e/install-action@<tool>` only resolves
  when a tag with that exact tool name exists, and `cargo-fuzz` is not in the action's
  supported-tools list, so the workflow failed with *"Missing required input `tool`"*.
  All three usages now use the documented `@v2` + `tool:` form (`cargo-fuzz` falls back
  to cargo-binstall/source; `cargo-deny`/`cargo-machete` install together).
- **`MOSSEAL_TIME_SOURCES` was a no-op** — the env var was validated by `mosseal build`
  but never consumed, so the wasm crates always used the three default time sources.
  It is now wired end-to-end: the builder bakes a third `secrets.rs` slot
  (`time_sources_str()`), `mosseal-core::time::parse_time_sources()` turns it into
  sources, `SealContext.time_sources` carries them, and the resolver uses them instead
  of `DEFAULT_TIME_SOURCES` when non-empty (spec 07). Covered by core unit tests and
  three new Playwright cases against a custom-source build.
- **wasm build** — activate `getrandom` `wasm_js`/`js` features and pass the required
  `wasm-opt` feature flags so `mosseal build` compiles the template end-to-end.
- **Error-code contract** — `js_err` now emits the stable machine-readable code
  (`BAD_PASSWORD`) instead of thiserror's `Display` prose.
- **wasm clock panic** — `SystemTime::now()` panics on `wasm32-unknown-unknown`; the wasm
  fetchers now use `js_sys::Date::now()` via `FetchTimes::system_now_secs()`.
- **Time-source loop** — a failed source now `continue`s instead of aborting the whole
  loop, so "first success wins across sources" (spec 07) actually holds.
- **Epoch list validation** — `mosseal build` rejects a malformed epoch list (a
  non-32-byte secret, an empty registry) instead of silently truncating. Note: this
  originally *rejected gaps* like `{0, 2}`, but that was superseded by the sparse
  registry (see *Changed*) — gaps are now preserved as retired holes.
- **Codegen escaping** — generated `secrets.rs` literals are escaped defensively.
- **`mosseal open --ignore-expiry` was a no-op** — the flag returned before
  enforcing (and before printing) anything, so expired links could never be opened
  for admin debugging. `SealContext::open_ignoring_expiry()` now skips only the
  expiry check; domain binding, key-epoch, password, and the AEAD tag are still
  fully verified.
- **Doc drift** — corrected stale statements that contradicted shipped code:
  `MOSSEAL_TIME_SOURCES` is no longer described as "not yet wired" (spec 05), the URL
  shape in specs 00/08 is `#ms=<base64url(envelope)>` (not `#ms=1.<...>`), spec 08's CI
  table lists the `wasm-test` node+chrome matrix plus the `supply-chain`/`coverage` jobs,
  and spec 01 no longer calls the `0x02` kind "(future)".

### Changed

- **Envelope payload length prefix is now `u32`** (spec 01) — the inner payload's `data_len`
  field widened from `u8` to a little-endian `u32`, removing the old 255-byte ceiling. The
  seal API still enforces a practical `MAX_PAYLOAD_BYTES` cap (now **4096 bytes**) and errors
  with `PAYLOAD_TOO_LARGE` beyond it; the URL layer keeps its advisory 512-byte warning.
  **Breaking wire-format change** — the envelope `version` byte stays `0x01` (no package has
  been published yet), so links sealed by an older build will not open. `MAX_PAYLOAD_BYTES`
  is exported from `mosseal-core` for callers that need the current cap.
- **Argon2id timing assertion (spec 08)** — the original `≥ 250 ms` floor was
  unreachable: the `minimum` profile is the OWASP floor (19 MiB, t=2, p=1, spec 02),
  which measures ~30–60 ms in wasm. The assertion now checks the *relative* signal
  (Argon2 ≫ HKDF) plus the `< 1.5 s` UX ceiling, which is what actually catches a
  compiled-out Argon2.
- **Sparse key-epoch registry** — the epoch registry is now **sparse**: a
  retired epoch is a *hole* (an empty entry in the `;`-joined registry string),
  so links sealed under it fail with `EPOCH_RETIRED` while **every other epoch
  keeps its number and keeps opening**. Previously the registry was positional
  and contiguous-from-0, so retiring the oldest epoch either failed validation
  or silently re-keyed surviving links. `mosseal rotate` now appends past the
  highest slot and never renumbers; `mosseal build` reports active vs. retired
  epochs. See [`docs/epoch-rotation.md`](docs/epoch-rotation.md).
- **Toolchain** — JS/TS sources migrated to **TypeScript 7** built with **Vite 8**;
  lint via **oxlint**. Rust workspace MSRV is **1.85**.
- **Spec 01** — URL shape amended to `#ms=<base64url(envelope)>` (the format `version`
  byte lives inside the binary envelope; the earlier `#ms=<version-char>.<b64url>` draft
  was dropped).
- **`@mosseal/core` payload kind renamed** — the `0x02` kind is now `"binary_blob"`
  (was `"app_state"`), aligning the TS union with spec 01's canonical name. **Breaking
  for callers passing `kind: "app_state"`**; the wire byte (`0x02`) is unchanged, so
  existing links still open. The Rust constant is `kind::BINARY_BLOB`.
- **CLI package renamed `mosseal` → `@mosseal/cli`** — GitHub Packages requires scoped
  names. **Breaking for consumers**: `npm install -D mosseal` becomes
  `npm install -D @mosseal/cli`. The `bin` name is unchanged, so `npx mosseal …` still
  works after install.
- **Strict-mode cross-source drift sanity** (spec 07 § optional v1.1) — strict mode now
  parses every reachable time source and rejects with `STRICT_TIME_UNAVAILABLE` when two
  disagree by more than 90 s, defending against a single spoofed source. Lenient mode is
  unchanged (first success wins). `FetchTimes` gained `fetch_all_unix_secs` (defaulted,
  so existing fetchers are unaffected).

[Unreleased]: https://github.com/mosseal/mosseal/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/mosseal/mosseal/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/mosseal/mosseal/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/mosseal/mosseal/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/mosseal/mosseal/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/mosseal/mosseal/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/mosseal/mosseal/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mosseal/mosseal/commits/v0.1.0
