# Advisory data

## `osv-npm.json.gz`

A compacted, gzip-compressed snapshot of the **OSV npm ecosystem** advisory
dataset, embedded into the library at build time (`src/osv.rs`, via
`include_bytes!`) and decompressed once at first use. It powers depaudit's
software-composition analysis entirely **offline** — nothing is queried at scan
time.

Each record is one advisory scoped to one npm package, keeping only the fields
the matcher needs:

```json
{ "id": "GHSA-…", "package": "express", "severity": "high",
  "ranges": [{"introduced": "0", "fixed": "4.20.0"}],
  "versions": ["1.4.44-liberty-2"],     // exact-version scope (else `ranges`)
  "aliases": ["CVE-…"], "cwe": [79],
  "summary": "…", "refs": ["https://…"],
  "malicious": true }                    // present only for malware/typosquat
```

Malware/typosquat entries keep their `ranges` / `versions` too, so a package that
only had **one** compromised release (e.g. `colors@1.4.x`) is flagged for that
release only — never its benign versions.

Snapshot (2026-07-01): **223 337 advisories** (215 467 malware, 7 870
vulnerabilities), gzip ≈ 3.2 MB. It is a **pinned, vendored snapshot** (committed
like a lockfile) and does not auto-update.

## Attribution & licence

Derived from the [OSV](https://osv.dev) npm ecosystem export, which aggregates
the [GitHub Advisory Database](https://github.com/github/advisory-database) and
the OSV malicious-packages feed. **This advisory data is licensed CC-BY-4.0**,
separately from the crate's own MIT/Apache-2.0 license; attribution is retained
here and in the `source` field inside the artifact.
