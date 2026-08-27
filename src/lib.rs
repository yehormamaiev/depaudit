//! # depaudit
//!
//! **Offline software-composition analysis for the JavaScript / npm ecosystem.**
//! Point it at a running site's HTML and scripts, or at `package.json` /
//! lockfiles, and it tells you which dependencies are known-vulnerable — plus a
//! CycloneDX SBOM of everything it found.
//!
//! Everything runs **fully offline**. A curated advisory list and a compressed
//! OSV dataset (~3 MB, npm ecosystem) are embedded in the binary, so there are
//! no network calls, no API keys, and no `npm` / `node` on the box. That makes
//! it deterministic and safe to run in CI or air-gapped.
//!
//! What it does:
//!
//! - **Detect** dependencies ([`detector`]) — from `<script>` tags and CDN URLs
//!   in HTML, version banners in JS source, and `package.json` /
//!   `package-lock.json` / `yarn.lock` ([`npm_audit`]).
//! - **Match** them against known advisories ([`osv`] + a curated [`advisory`]
//!   list), with real semver range checking.
//! - **Report** ([`scanner`]) — one grouped [`ScaFinding`] per vulnerable
//!   package (direct-first, worst-severity-first), each carrying its advisories,
//!   CWEs, and an upgrade recommendation.
//! - **SBOM** ([`sbom`]) — a CycloneDX bill of materials for the whole component
//!   set.
//!
//! ```
//! use depaudit::ScaScanner;
//!
//! let scanner = ScaScanner::new();
//! // A recovered manifest — but HTML and JS sources work the same way.
//! let pkg = r#"{"dependencies": {"jquery": "3.3.1"}}"#;
//! let result =
//!     scanner.analyze_content("https://example.com", &[], &[], &[("package.json", pkg)]);
//!
//! // jquery 3.3.1 has known advisories in the embedded dataset.
//! assert!(!result.findings.is_empty());
//! for f in &result.findings {
//!     println!("[{}] {}", f.severity.as_str(), f.title);
//! }
//!
//! // …and an SBOM of everything discovered.
//! assert!(result.sbom.is_some());
//! ```

#![allow(
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    clippy::items_after_statements
)]

pub mod advisory;
pub mod detector;
pub mod npm_audit;
pub mod osv;
pub mod sbom;
pub mod scanner;
pub mod types;

pub use advisory::{Advisory, AdvisoryMatch, advisory_count, lookup, lookup_all};
pub use detector::{
    DetectedLibrary, DetectionSource, detect_from_headers, detect_from_html, detect_from_js,
    merge_detections,
};
pub use npm_audit::{
    AuditResult, AuditSummary, PackageJson, PackageLock, VulnerableDependency, audit_dependencies,
    extract_dependencies, extract_from_lockfile, looks_like_manifest, parse_package_json,
    parse_package_lock, parse_yarn_lock,
};
pub use osv::{AdvisoryIndex, CompactAdvisory, VersionRange, version_affected};
pub use sbom::{Sbom, generate as generate_sbom, to_json as sbom_to_json};
pub use scanner::{ScaFinding, ScaResult, ScaScanConfig, ScaScanner, advisory_match_to_finding};
pub use types::{Confidence, Severity};
