//! Offline OSV advisory index (`SCA_ADVISORY_ROADMAP`, A2).
//!
//! The scanner ships a compacted, gzip-compressed snapshot of the OSV npm
//! ecosystem (`data/osv-npm.json.gz`, produced by `scripts/refresh_advisories.py`)
//! embedded directly in the binary. On first use it is decompressed and parsed
//! **once** into an in-memory [`AdvisoryIndex`] — no network, no filesystem at
//! scan time. The dataset is split into detailed, version-ranged vulnerability
//! advisories and a compact name→id map of whole-package malware (the bulk of the
//! feed), keeping the resident set to a few tens of MB.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::io::Read;
use std::sync::OnceLock;

use semver::Version;
use serde::Deserialize;

/// The embedded compacted OSV dataset (gzip). Refreshed via
/// `scripts/refresh_advisories.py`; see `SCA_ADVISORY_ROADMAP.md`.
static EMBEDDED_GZ: &[u8] = include_bytes!("../data/osv-npm.json.gz");

/// One affected-version interval from an OSV `ranges[].events` sequence.
///
/// `introduced` `"0"` means "from the start"; a missing upper bound
/// (`fixed`/`last_affected`) means the range is open-ended (no fix published).
#[derive(Debug, Clone, Deserialize)]
pub struct VersionRange {
    pub introduced: String,
    #[serde(default)]
    pub fixed: Option<String>,
    #[serde(default)]
    pub last_affected: Option<String>,
}

/// A compacted OSV vulnerability advisory scoped to a single npm package.
#[derive(Debug, Clone, Deserialize)]
pub struct CompactAdvisory {
    pub id: String,
    pub package: String,
    /// Qualitative severity label: `critical` / `high` / `medium` / `low` / `info`.
    pub severity: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub ranges: Vec<VersionRange>,
    /// Explicit affected versions (used only when `ranges` is empty).
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub cwe: Vec<u32>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub refs: Vec<String>,
    /// Whole-package or version-scoped **malware / typosquat** (vs a plain
    /// vulnerability). Still version-matched via `ranges`/`versions` — a package
    /// that only had one compromised release must not flag its benign versions.
    #[serde(default)]
    pub malicious: bool,
}

impl CompactAdvisory {
    /// Whether this advisory affects `package@version`. Uses the OSV ranges when
    /// present, else the explicit `versions` list, else (no version scoping at
    /// all) treats every version as affected.
    #[must_use]
    pub fn is_affected(&self, version: &str) -> bool {
        if !self.ranges.is_empty() {
            version_affected(version, &self.ranges)
        } else if !self.versions.is_empty() {
            self.versions.iter().any(|v| v == version)
        } else {
            // A real advisory for this exact package with no version scoping —
            // surface it rather than silently drop.
            version.chars().any(|c| c.is_ascii_digit())
        }
    }
}

/// Whether `version` falls inside **any** of an advisory's affected intervals
/// (`ranges` are OR-combined). A version with no numeric component (`latest`,
/// `*`, a git URL, …) never matches.
#[must_use]
pub fn version_affected(version: &str, ranges: &[VersionRange]) -> bool {
    if !version.chars().any(|c| c.is_ascii_digit()) {
        return false;
    }
    ranges.iter().any(|r| in_range(version, r))
}

/// `introduced <= version < fixed` (or `<= last_affected`, or open-ended when no
/// upper bound is published). `introduced == "0"` means "from the start".
fn in_range(version: &str, r: &VersionRange) -> bool {
    if r.introduced != "0" && cmp_version(version, &r.introduced) == Ordering::Less {
        return false; // below the lower bound
    }
    if let Some(fixed) = &r.fixed {
        return cmp_version(version, fixed) == Ordering::Less;
    }
    if let Some(last) = &r.last_affected {
        return cmp_version(version, last) != Ordering::Greater;
    }
    true // introduced with no fix → every version at or above it is affected
}

/// Compare two version strings. Strict semver when both parse (correct
/// prerelease ordering); otherwise a lenient numeric-tuple compare that tolerates
/// 2-component versions (`4.16`) and trailing prerelease/build metadata.
pub(crate) fn cmp_version(a: &str, b: &str) -> Ordering {
    if let (Ok(va), Ok(vb)) = (Version::parse(a), Version::parse(b)) {
        return va.cmp(&vb);
    }
    let (ta, tb) = (version_tuple(a), version_tuple(b));
    let n = ta.len().max(tb.len());
    for i in 0..n {
        match ta
            .get(i)
            .copied()
            .unwrap_or(0)
            .cmp(&tb.get(i).copied().unwrap_or(0))
        {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

/// Numeric release components of a version, stopping at the first prerelease /
/// non-numeric segment. `"4.0.0-rc1"` → `[4, 0, 0]`, `"4.16"` → `[4, 16]`.
fn version_tuple(v: &str) -> Vec<u64> {
    let mut out = Vec::new();
    for part in v.split('.') {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            break;
        }
        if let Ok(n) = digits.parse::<u64>() {
            out.push(n);
        }
        if part.len() != digits.len() {
            break; // trailing prerelease/build on this component → stop
        }
    }
    out
}

#[derive(Debug, Deserialize)]
struct RawDataset {
    #[serde(default)]
    advisories: Vec<CompactAdvisory>,
}

/// In-memory, immutable advisory index. Build once via [`AdvisoryIndex::global`].
pub struct AdvisoryIndex {
    advisories: Vec<CompactAdvisory>,
    /// Lowercased package name → indices into `advisories`.
    by_package: HashMap<String, Vec<usize>>,
}

impl AdvisoryIndex {
    /// The process-wide index, built lazily from the embedded dataset on first
    /// call. A corrupt/unreadable embed yields an empty index rather than a panic
    /// (SCA degrades to the hand-written `ADVISORY_DB`, never crashes a scan).
    #[must_use]
    pub fn global() -> &'static Self {
        static INDEX: OnceLock<AdvisoryIndex> = OnceLock::new();
        INDEX.get_or_init(|| {
            Self::load_embedded().unwrap_or_else(|e| {
                tracing::warn!(error = %e, "OSV advisory dataset failed to load; SCA falls back to static DB");
                Self::empty()
            })
        })
    }

    fn empty() -> Self {
        Self {
            advisories: Vec::new(),
            by_package: HashMap::new(),
        }
    }

    fn load_embedded() -> Result<Self, String> {
        Self::from_gzip(EMBEDDED_GZ)
    }

    /// Decompress + parse a gzip'd compact dataset into an index. Exposed for
    /// tests / alternative data sources.
    ///
    /// # Errors
    /// Returns a message if the bytes are not valid gzip or the inner JSON does
    /// not match the compact-dataset schema.
    pub fn from_gzip(bytes: &[u8]) -> Result<Self, String> {
        let mut buf = String::new();
        flate2::read::GzDecoder::new(bytes)
            .read_to_string(&mut buf)
            .map_err(|e| format!("gzip decode: {e}"))?;
        let raw: RawDataset = serde_json::from_str(&buf).map_err(|e| format!("json parse: {e}"))?;
        Ok(Self::from_raw(raw))
    }

    fn from_raw(raw: RawDataset) -> Self {
        let advisories = raw.advisories;
        let mut by_package: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, a) in advisories.iter().enumerate() {
            by_package
                .entry(a.package.to_ascii_lowercase())
                .or_default()
                .push(i);
        }
        Self {
            advisories,
            by_package,
        }
    }

    /// Total advisories (vulnerabilities + malware).
    #[must_use]
    pub const fn advisory_count(&self) -> usize {
        self.advisories.len()
    }

    /// Every vulnerability advisory recorded for `package` (case-insensitive).
    /// Version matching against these ranges is the caller's job (A3).
    #[must_use]
    pub fn advisories_for(&self, package: &str) -> Vec<&CompactAdvisory> {
        self.by_package
            .get(&package.to_ascii_lowercase())
            .map(|idx| idx.iter().map(|&i| &self.advisories[i]).collect())
            .unwrap_or_default()
    }

    /// Advisories (vulnerabilities **and** malware) that actually affect
    /// `package@version` — case-insensitive package lookup combined with OSV
    /// range matching. This is the query A4 feeds into the finding pipeline;
    /// callers distinguish malware via [`CompactAdvisory::malicious`].
    #[must_use]
    pub fn vulns(&self, package: &str, version: &str) -> Vec<&CompactAdvisory> {
        self.advisories_for(package)
            .into_iter()
            .filter(|a| a.is_affected(version))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_dataset_loads() {
        let idx = AdvisoryIndex::global();
        // The npm OSV snapshot bundles thousands of vuln advisories plus the
        // (much larger) malware feed.
        assert!(
            idx.advisory_count() > 10_000,
            "advisories: {}",
            idx.advisory_count()
        );
    }

    #[test]
    fn known_packages_are_indexed() {
        let idx = AdvisoryIndex::global();
        // Case-insensitive lookup returns the recorded advisories.
        for pkg in [
            "express",
            "lodash",
            "jquery",
            "sanitize-html",
            "jsonwebtoken",
        ] {
            assert!(
                !idx.advisories_for(pkg).is_empty(),
                "no advisories for {pkg}"
            );
        }
        // Every returned advisory carries the fields the finding needs.
        let ex = idx.advisories_for("EXPRESS"); // upper-case → same result
        assert!(!ex.is_empty());
        assert!(
            ex.iter()
                .all(|a| !a.id.is_empty() && !a.severity.is_empty())
        );
        // At least one express advisory has a version range (for A3 matching).
        assert!(ex.iter().any(|a| !a.ranges.is_empty()));
    }

    #[test]
    fn malware_is_version_scoped_not_name_agnostic() {
        let idx = AdvisoryIndex::global();
        // The eslint-scope compromise shipped in 3.7.2 → flagged, and marked
        // malicious.
        let hits = idx.vulns("eslint-scope", "3.7.2");
        assert!(
            hits.iter().any(|a| a.malicious),
            "eslint-scope 3.7.2 = malware"
        );
        // Regression (A5 FP): a package that only had one sabotaged release must
        // NOT flag its benign versions. colors was sabotaged at 1.4.x — 1.1 is
        // clean; debug's malware/vuln ranges exclude 2.6.9.
        assert!(
            idx.vulns("colors", "1.1.0").is_empty(),
            "colors 1.1.0 is clean"
        );
        assert!(
            idx.vulns("debug", "2.6.9").is_empty(),
            "debug 2.6.9 is clean"
        );
        assert!(
            idx.vulns("this-package-does-not-exist-xyz", "1.0.0")
                .is_empty()
        );
    }

    #[test]
    fn corrupt_gzip_yields_error_not_panic() {
        assert!(AdvisoryIndex::from_gzip(b"not a gzip stream").is_err());
    }

    #[test]
    fn from_gzip_round_trip_locks_schema() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        // Synthetic dataset — exercises the loader + matcher without the big
        // embedded file (offline-CI-independent) and pins the on-disk field
        // names: a schema drift in the refresh script breaks this test.
        let json = r#"{"advisories":[
            {"id":"GHSA-x","package":"foo","severity":"high",
             "ranges":[{"introduced":"0","fixed":"2.0.0"}],"cwe":[79]},
            {"id":"MAL-1","package":"Evil","severity":"critical",
             "malicious":true,"versions":["1.0.0"]}
        ]}"#;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(json.as_bytes()).unwrap();
        let gz = enc.finish().unwrap();

        let idx = AdvisoryIndex::from_gzip(&gz).expect("valid dataset loads");
        assert_eq!(idx.advisory_count(), 2);

        // Vulnerability: range-matched.
        assert!(!idx.vulns("foo", "1.5.0").is_empty());
        assert!(idx.vulns("foo", "2.0.0").is_empty(), "==fixed is clean");

        // Malware: exact-version scoped + flagged, case-insensitive package name.
        let evil = idx.vulns("evil", "1.0.0");
        assert!(evil.iter().any(|a| a.malicious), "1.0.0 = flagged malware");
        assert!(
            idx.vulns("evil", "9.9.9").is_empty(),
            "other versions clean"
        );
    }

    // ── A3: version-range matching ──────────────────────────────────────────

    fn rng(introduced: &str, fixed: Option<&str>) -> VersionRange {
        VersionRange {
            introduced: introduced.into(),
            fixed: fixed.map(Into::into),
            last_affected: None,
        }
    }

    #[test]
    fn affected_below_fixed_upper_bound() {
        let r = [rng("0", Some("4.20.0"))];
        assert!(version_affected("4.16.0", &r)); // exact semver
        assert!(version_affected("4.16", &r)); // 2-component (package.json spec) → loose
        assert!(version_affected("0.0.1", &r));
        assert!(!version_affected("4.20.0", &r), "==fixed is NOT affected");
        assert!(!version_affected("4.20.1", &r));
        assert!(!version_affected("5.0.0", &r));
    }

    #[test]
    fn respects_lower_bound() {
        let r = [rng("4.0.0", Some("4.5.0"))];
        assert!(!version_affected("3.9.0", &r), "below introduced");
        assert!(version_affected("4.0.0", &r), "==introduced IS affected");
        assert!(version_affected("4.4.9", &r));
        assert!(!version_affected("4.5.0", &r));
    }

    #[test]
    fn open_ended_range_affects_everything_at_or_above() {
        let r = [rng("0.0.0", None)]; // introduced, no fix published
        assert!(version_affected("0.6.1", &r));
        assert!(version_affected("99.0.0", &r));
        let r2 = [rng("2.0.0", None)];
        assert!(!version_affected("1.9.9", &r2));
        assert!(version_affected("2.0.0", &r2));
    }

    #[test]
    fn last_affected_is_inclusive() {
        let r = [VersionRange {
            introduced: "1.0.0".into(),
            fixed: None,
            last_affected: Some("1.2.3".into()),
        }];
        assert!(version_affected("1.2.3", &r), "==last_affected IS affected");
        assert!(!version_affected("1.2.4", &r));
        assert!(version_affected("1.0.0", &r));
    }

    #[test]
    fn multiple_ranges_are_or_combined() {
        let r = [rng("0", Some("1.0.0")), rng("2.0.0", Some("2.5.0"))];
        assert!(version_affected("0.9.0", &r));
        assert!(!version_affected("1.5.0", &r), "in the gap between ranges");
        assert!(version_affected("2.4.0", &r));
        assert!(!version_affected("3.0.0", &r));
    }

    #[test]
    fn non_version_specs_never_match() {
        let r = [rng("0", Some("99.0.0"))];
        assert!(!version_affected("latest", &r));
        assert!(!version_affected("*", &r));
        assert!(!version_affected("", &r));
        assert!(!version_affected("github:foo/bar", &r));
    }

    #[test]
    fn prerelease_ordering_via_semver() {
        // Both parse as strict semver → prerelease sorts before the release.
        let r = [rng("0", Some("4.20.0"))];
        assert!(version_affected("4.20.0-rc1", &r), "4.20.0-rc1 < 4.20.0");
        assert!(!version_affected("4.20.0", &r));
    }

    #[test]
    fn index_matches_known_vulnerable_versions() {
        let idx = AdvisoryIndex::global();
        // Stable facts: these exact versions are known-vulnerable in OSV and will
        // stay so across refreshes.
        assert!(!idx.vulns("express", "4.16.0").is_empty(), "express 4.16.0");
        assert!(
            !idx.vulns("sanitize-html", "1.4.2").is_empty(),
            "sanitize-html 1.4.2"
        );
        assert!(!idx.vulns("lodash", "4.17.10").is_empty(), "lodash 4.17.10");
        // Case-insensitive package name.
        assert!(!idx.vulns("Express", "4.16.0").is_empty());
        // A package with no advisories yields nothing.
        assert!(idx.vulns("this-pkg-does-not-exist-xyz", "1.0.0").is_empty());
    }
}
