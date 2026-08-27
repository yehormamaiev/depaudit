# depaudit

[![CI](https://github.com/yehormamaiev/depaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/yehormamaiev/depaudit/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**Offline software-composition analysis for the JavaScript / npm ecosystem, in
Rust.** Give it a site's HTML and scripts, or a `package.json` / lockfile, and it
tells you which dependencies are known-vulnerable — with a CycloneDX SBOM of
everything it found.

It runs **fully offline**. A curated advisory list and a compressed OSV dataset
(~3 MB, ~223k npm advisories) are embedded in the crate, so there are no network
calls, no API keys, and no `npm` / `node` required. That makes it deterministic
and safe to drop into CI or an air-gapped box.

## What it does

```text
HTML / JS / package.json / lockfiles
  ├─ detector::   detect libraries from <script> tags, CDN URLs, JS version banners
  ├─ npm_audit::  parse package.json / package-lock.json / yarn.lock
  ├─ osv::        match against the embedded OSV dataset (real semver ranges)
  ├─ advisory::   plus a curated advisory list for common front-end libraries
  ├─ scanner::    one grouped finding per vulnerable package (+ upgrade advice)
  └─ sbom::       a CycloneDX bill of materials for the whole component set
```

It flags both **known vulnerabilities** and **malicious / compromised packages**
(typosquats, hijacked releases), scoping malware advisories to the exact bad
release so a benign version isn't falsely flagged.

## Example

```rust
use depaudit::ScaScanner;

let scanner = ScaScanner::new();
let package_json = r#"{ "dependencies": { "lodash": "4.17.10", "jquery": "3.3.1" } }"#;

let result = scanner.analyze_content(
    "https://example.com",
    &[],                                  // HTML pages
    &[],                                  // JS sources
    &[("package.json", package_json)],    // package files
);

for f in &result.findings {
    println!("[{}] {}", f.severity.as_str(), f.title);
    if let Some(rem) = &f.remediation {
        println!("    → {rem}");
    }
}

// A CycloneDX SBOM comes along for free.
let sbom = result.sbom.unwrap();
```

Run the bundled demo:

```sh
cargo run --example audit
```

```text
Detected 4 unique component(s):
  - express@4.16.0  (PackageJson)
  - jquery@2.2.4    (CdnUrl)
  - jquery@3.3.1    (PackageJson)
  - lodash@4.17.10  (PackageJson)

Advisories: 18 total  —  1 critical, 4 high, 12 medium, 1 low

  [CRITICAL] lodash@4.17.10 — 9 known vulnerabilities (direct dependency)
        → Upgrade `lodash` to 4.18.0 or later (resolves the listed advisories).
  [MEDIUM]   express@4.16.0 — 2 known vulnerabilities (direct dependency)
        → Upgrade `express` to 4.20.0 or later (resolves the listed advisories).
  ...

CycloneDX SBOM: 4 component(s), 18 vulnerability record(s).
```

## Findings

One [`ScaFinding`] is produced **per vulnerable package** (not per CVE), so a
package with nine advisories is one finding whose body lists all nine. Findings
are ordered direct-dependencies-first, then worst-severity-first — the things a
project can actually fix come first. Each finding carries its severity,
de-duplicated CWE ids, a citation of every advisory by id (GHSA / CVE / MAL), and
a concrete upgrade recommendation.

## Scope & honesty

- **JavaScript / npm only.** The embedded dataset and the version-detection
  heuristics are npm-ecosystem specific.
- **Detection is best-effort.** Library detection from HTML/JS relies on version
  banners, filenames, and CDN URLs; a minified bundle with the version stripped
  can be missed. `package.json` / lockfile parsing is exact.
- **A pinned snapshot.** The advisory data is vendored (like a lockfile) as of
  its snapshot date; it does not auto-update. Re-vendor it to stay current.
- It reports **known** issues from public advisory data — it is not a substitute
  for `npm audit` against a live registry, and finding nothing is not a proof of
  safety.

It's the SCA engine lifted out of a larger web security scanner and packaged on
its own.

## Data & attribution

The bundled advisory data (`data/osv-npm.json.gz`) is derived from the
[OSV](https://osv.dev) npm export, which aggregates the
[GitHub Advisory Database](https://github.com/github/advisory-database) and the
OSV malicious-packages feed. **That data is licensed CC-BY-4.0**, separately from
this crate's own MIT/Apache-2.0 license. See [`data/README.md`](data/README.md).

## Install

```toml
[dependencies]
depaudit = { git = "https://github.com/yehormamaiev/depaudit" }
```

Once published to crates.io: `depaudit = "0.1"`. Requires Rust 1.87+ (edition 2024).

## License

The crate is licensed under either of [Apache-2.0](LICENSE-APACHE) or
[MIT](LICENSE-MIT) at your option. The bundled advisory dataset is CC-BY-4.0 (see
above).
