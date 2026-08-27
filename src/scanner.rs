use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::types::{Confidence, Severity};

use crate::advisory::AdvisoryMatch;
use crate::detector::DetectedLibrary;
use crate::npm_audit::{AuditResult, DependencyAdvisory, VulnerableDependency};

/// A single SCA finding: one vulnerable dependency, with the advisories that
/// affect it collected into [`description`](Self::description).
///
/// The category is always "vulnerable / outdated component" (OWASP A06), so it
/// is not repeated on every finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScaFinding {
    /// Headline, e.g. `jquery@3.3.1 — 2 known vulnerabilities (direct dependency)`.
    pub title: String,
    /// Body: the affected package and one bullet per advisory.
    pub description: String,
    /// Highest severity across the package's advisories.
    pub severity: Severity,
    /// Confidence — direct dependencies rank higher than transitive.
    pub confidence: Confidence,
    /// The target the dependency was found on.
    pub url: String,
    /// De-duplicated CWE ids across the advisories.
    pub cwe_ids: Vec<u32>,
    /// Suggested remediation (upgrade target, or replace).
    pub remediation: Option<String>,
}

pub struct ScaScanner {
    config: ScaScanConfig,
}

#[derive(Debug, Clone)]
pub struct ScaScanConfig {
    pub scan_html: bool,
    pub scan_js_files: bool,
    pub scan_package_files: bool,
    pub generate_sbom: bool,
    pub min_confidence: f64,
}

impl Default for ScaScanConfig {
    fn default() -> Self {
        Self {
            scan_html: true,
            scan_js_files: true,
            scan_package_files: true,
            generate_sbom: true,
            min_confidence: 0.7,
        }
    }
}

impl ScaScanner {
    pub fn new() -> Self {
        Self {
            config: ScaScanConfig::default(),
        }
    }

    pub const fn with_config(config: ScaScanConfig) -> Self {
        Self { config }
    }

    pub fn analyze_content(
        &self,
        target_url: &str,
        html_pages: &[(String, String)],
        js_sources: &[(String, String)],
        package_files: &[(&str, &str)],
    ) -> ScaResult {
        let mut all_detections = Vec::new();

        if self.config.scan_html {
            for (url, html) in html_pages {
                let dets = crate::detector::detect_from_html(html);
                debug!(url, count = dets.len(), "Libraries detected from HTML");
                all_detections.extend(dets);
            }
        }

        if self.config.scan_js_files {
            for (url, js) in js_sources {
                let dets = crate::detector::detect_from_js(js, Some(url));
                debug!(url, count = dets.len(), "Libraries detected from JS");
                all_detections.extend(dets);
            }
        }

        if self.config.scan_package_files {
            for (filename, content) in package_files {
                let dets = parse_package_file(filename, content);
                debug!(
                    filename,
                    count = dets.len(),
                    "Dependencies from package file"
                );
                all_detections.extend(dets);
            }
        }

        let libraries = crate::detector::merge_detections(all_detections);
        info!(count = libraries.len(), "Total unique libraries detected");

        let audit = crate::npm_audit::audit_dependencies(&libraries);

        let sbom = if self.config.generate_sbom {
            Some(crate::sbom::generate(target_url, &libraries, Some(&audit)))
        } else {
            None
        };

        let findings = Self::build_findings(target_url, &audit);

        ScaResult {
            libraries,
            audit,
            sbom,
            findings,
        }
    }

    // One finding per vulnerable package (advisories grouped into its body),
    // ordered direct-dependencies-first then by descending severity. Grouping
    // collapses the per-CVE flood without dropping anything; direct-first surfaces
    // the components the target can actually fix over transitive ones.
    fn build_findings(target_url: &str, audit: &AuditResult) -> Vec<ScaFinding> {
        let mut deps: Vec<&VulnerableDependency> = audit.vulnerable.iter().collect();
        deps.sort_by(|a, b| {
            b.is_direct
                .cmp(&a.is_direct) // direct (true) before transitive
                .then(max_severity(b).cmp(&max_severity(a))) // higher severity first
                .then(a.name.cmp(&b.name))
        });

        let findings: Vec<ScaFinding> = deps
            .iter()
            .map(|dep| {
                let kind = if dep.is_direct {
                    "direct"
                } else {
                    "transitive"
                };
                let malware = dep.advisories.iter().any(is_malware_advisory);
                let n = dep.advisories.len();
                let title = if malware {
                    format!(
                        "{}@{} — malicious/compromised package ({kind} dependency)",
                        dep.name, dep.version
                    )
                } else {
                    format!(
                        "{}@{} — {n} known {} ({kind} dependency)",
                        dep.name,
                        dep.version,
                        if n == 1 {
                            "vulnerability"
                        } else {
                            "vulnerabilities"
                        },
                    )
                };

                let mut cwe_ids: Vec<u32> = dep
                    .advisories
                    .iter()
                    .flat_map(|a| a.cwe_ids.clone())
                    .collect();
                cwe_ids.sort_unstable();
                cwe_ids.dedup();

                ScaFinding {
                    title,
                    description: build_package_description(dep),
                    severity: max_severity(dep),
                    // Direct deps are actionable ⇒ higher confidence than transitive.
                    confidence: if dep.is_direct {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    },
                    url: target_url.to_string(),
                    cwe_ids,
                    remediation: Some(best_upgrade(dep)),
                }
            })
            .collect();

        if findings.is_empty() {
            debug!("No SCA findings generated");
        } else {
            warn!(
                packages = findings.len(),
                advisories = audit.summary.total,
                critical = audit.summary.critical,
                high = audit.summary.high,
                "SCA findings generated (grouped by package)"
            );
        }

        findings
    }
}

impl Default for ScaScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub struct ScaResult {
    pub libraries: Vec<DetectedLibrary>,
    pub audit: AuditResult,
    pub sbom: Option<crate::sbom::Sbom>,
    pub findings: Vec<ScaFinding>,
}

fn parse_package_file(filename: &str, content: &str) -> Vec<DetectedLibrary> {
    match filename {
        "package.json" => crate::npm_audit::parse_package_json(content).map_or_else(
            |_| {
                warn!("Failed to parse package.json");
                Vec::new()
            },
            |pkg| crate::npm_audit::extract_dependencies(&pkg),
        ),
        "package-lock.json" => crate::npm_audit::parse_package_lock(content).map_or_else(
            |_| {
                warn!("Failed to parse package-lock.json");
                Vec::new()
            },
            |lock| crate::npm_audit::extract_from_lockfile(&lock),
        ),
        "yarn.lock" => crate::npm_audit::parse_yarn_lock(content),
        _ => Vec::new(),
    }
}

/// The highest severity across a dependency's advisories.
fn max_severity(dep: &VulnerableDependency) -> Severity {
    dep.advisories
        .iter()
        .map(|a| a.severity)
        .max()
        .unwrap_or(Severity::Info)
}

/// Whether an advisory marks the package as malware / a compromised release
/// (as opposed to a plain vulnerability).
fn is_malware_advisory(adv: &DependencyAdvisory) -> bool {
    adv.cwe_ids.contains(&506) || adv.title.starts_with("Malicious package")
}

/// Remediation line: upgrade past the newest published fix, or replace when no
/// fix exists for some advisory.
fn best_upgrade(dep: &VulnerableDependency) -> String {
    let fixes: Vec<&str> = dep
        .advisories
        .iter()
        .filter_map(|a| a.patched_version.as_deref())
        .collect();
    match fixes.iter().max_by(|a, b| crate::osv::cmp_version(a, b)) {
        Some(target) if fixes.len() == dep.advisories.len() => {
            format!(
                "Upgrade `{}` to {target} or later (resolves the listed advisories).",
                dep.name
            )
        }
        Some(target) => format!(
            "Upgrade `{}` to at least {target}; some advisories have no published fix — \
             review and consider replacing the dependency.",
            dep.name
        ),
        None => format!(
            "No fix is published for `{}`; replace the dependency or remove it.",
            dep.name
        ),
    }
}

/// The grouped finding body: one bullet per advisory (severity, id, fix, title).
fn build_package_description(dep: &VulnerableDependency) -> String {
    use std::fmt::Write;

    let kind = if dep.is_direct {
        "direct"
    } else {
        "transitive"
    };
    let dev = if dep.is_dev { " dev" } else { "" };
    let n = dep.advisories.len();
    let mut desc = format!(
        "The {kind}{dev} dependency `{}@{}` has {n} known {}:\n",
        dep.name,
        dep.version,
        if n == 1 { "advisory" } else { "advisories" },
    );

    for adv in &dep.advisories {
        let fix = adv
            .patched_version
            .as_deref()
            .map_or_else(|| "no fix".to_string(), |v| format!("fixed in {v}"));
        let _ = write!(
            desc,
            "\n- [{}] {} ({fix}) — {}",
            severity_word(adv.severity),
            adv.id,
            adv.title,
        );
    }
    desc
}

const fn severity_word(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

pub fn advisory_match_to_finding(target_url: &str, adv_match: &AdvisoryMatch) -> ScaFinding {
    let adv = adv_match.advisory;

    ScaFinding {
        title: format!(
            "{}@{} — {}",
            adv_match.library, adv_match.version, adv.title
        ),
        description: format!(
            "The JavaScript library `{}@{}` is affected by {}.\n\n{}",
            adv_match.library, adv_match.version, adv.id, adv.description,
        ),
        severity: adv.severity,
        confidence: Confidence::High,
        url: target_url.to_string(),
        cwe_ids: adv.cwe_ids.clone(),
        remediation: adv
            .patched_version
            .as_ref()
            .map(|v| format!("Upgrade {} to version {v} or later.", adv_match.library)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanner_detects_from_html() {
        let scanner = ScaScanner::new();
        let html = r#"<script src="https://cdn.jsdelivr.net/npm/jquery@3.3.1/dist/jquery.min.js"></script>"#;
        let result = scanner.analyze_content(
            "https://example.com",
            &[("https://example.com".into(), html.into())],
            &[],
            &[],
        );
        assert!(
            result
                .libraries
                .iter()
                .any(|l| l.name == "jquery" && l.version == "3.3.1")
        );
        assert!(!result.findings.is_empty());
    }

    #[test]
    fn scanner_detects_from_package_json() {
        let scanner = ScaScanner::new();
        let pkg = r#"{"dependencies": {"jquery": "3.3.1", "lodash": "4.17.20"}}"#;
        let result =
            scanner.analyze_content("https://example.com", &[], &[], &[("package.json", pkg)]);
        assert!(result.libraries.iter().any(|l| l.name == "jquery"));
        assert!(result.libraries.iter().any(|l| l.name == "lodash"));
        assert!(!result.findings.is_empty());
    }

    #[test]
    fn scanner_osv_finds_vuln_and_malware() {
        // A recovered manifest with a version-vulnerable dependency and a
        // known-malicious one (A4 acceptance). Both must surface as Vulnerable
        // Components findings sourced from the embedded OSV dataset.
        let scanner = ScaScanner::new();
        let pkg = r#"{"dependencies": {"express": "4.16.0", "eslint-scope": "3.7.2"}}"#;
        let result = scanner.analyze_content("http://x", &[], &[], &[("package.json", pkg)]);

        assert!(
            result.findings.iter().any(|f| f.title.contains("express")),
            "express 4.16.0 must yield an OSV-matched vulnerability finding"
        );
        assert!(
            result.findings.iter().any(|f| {
                f.title.contains("eslint-scope") || f.description.contains("malicious-packages")
            }),
            "eslint-scope must yield a malicious-package finding"
        );
    }

    #[test]
    fn scanner_generates_sbom() {
        let scanner = ScaScanner::new();
        let html = r#"<script src="https://cdn.jsdelivr.net/npm/jquery@3.3.1/dist/jquery.min.js"></script>"#;
        let result = scanner.analyze_content(
            "https://example.com",
            &[("https://example.com".into(), html.into())],
            &[],
            &[],
        );
        assert!(result.sbom.is_some());
        let sbom = result.sbom.unwrap();
        assert!(!sbom.components.is_empty());
    }

    #[test]
    fn scanner_findings_sorted_by_severity() {
        let scanner = ScaScanner::new();
        let pkg = r#"{"dependencies": {"jquery": "2.2.4", "lodash": "4.17.10"}}"#;
        let result =
            scanner.analyze_content("https://example.com", &[], &[], &[("package.json", pkg)]);
        if result.findings.len() >= 2 {
            for w in result.findings.windows(2) {
                assert!(w[0].severity >= w[1].severity);
            }
        }
    }

    #[test]
    fn scanner_no_findings_for_clean_deps() {
        let scanner = ScaScanner::new();
        let pkg = r#"{"dependencies": {"jquery": "3.7.1"}}"#;
        let result =
            scanner.analyze_content("https://example.com", &[], &[], &[("package.json", pkg)]);
        assert!(result.findings.is_empty());
    }

    #[test]
    fn scanner_combined_sources() {
        let scanner = ScaScanner::new();
        let html = r#"<script src="https://cdn.jsdelivr.net/npm/jquery@3.3.1/dist/jquery.min.js"></script>"#;
        let js = r#"/*! lodash v4.17.20 */"#;
        let pkg = r#"{"dependencies": {"moment": "2.29.1"}}"#;
        let result = scanner.analyze_content(
            "https://example.com",
            &[("https://example.com".into(), html.into())],
            &[("https://example.com/lodash.js".into(), js.into())],
            &[("package.json", pkg)],
        );
        assert!(result.libraries.iter().any(|l| l.name == "jquery"));
        assert!(result.libraries.iter().any(|l| l.name == "lodash"));
        assert!(result.libraries.iter().any(|l| l.name == "moment"));
    }

    #[test]
    fn scanner_sbom_disabled() {
        let scanner = ScaScanner::with_config(ScaScanConfig {
            generate_sbom: false,
            ..ScaScanConfig::default()
        });
        let html = r#"<script src="https://cdn.jsdelivr.net/npm/jquery@3.3.1/dist/jquery.min.js"></script>"#;
        let result = scanner.analyze_content(
            "https://example.com",
            &[("https://example.com".into(), html.into())],
            &[],
            &[],
        );
        assert!(result.sbom.is_none());
    }

    #[test]
    fn advisory_match_to_finding_basic() {
        let adv_matches = crate::advisory::lookup("jquery", "3.3.1");
        assert!(!adv_matches.is_empty());

        let adv_match = crate::advisory::AdvisoryMatch {
            library: "jquery".into(),
            version: "3.3.1".into(),
            advisory: adv_matches[0],
        };

        let finding = advisory_match_to_finding("https://example.com", &adv_match);
        assert!(finding.title.contains("jquery"));
        assert_eq!(finding.confidence, Confidence::High);
    }

    #[test]
    fn finding_description_includes_references() {
        let scanner = ScaScanner::new();
        let pkg = r#"{"dependencies": {"jquery": "3.3.1"}}"#;
        let result =
            scanner.analyze_content("https://example.com", &[], &[], &[("package.json", pkg)]);
        let finding = result.findings.first().unwrap();
        // The grouped body cites each advisory by id (GHSA/CVE/MAL).
        assert!(
            finding.description.contains("GHSA-")
                || finding.description.contains("CVE-")
                || finding.description.contains("MAL-"),
            "description should cite advisory ids, got: {}",
            finding.description
        );
    }

    #[test]
    fn findings_grouped_one_per_package() {
        // A package with several advisories collapses into ONE finding whose body
        // lists them — the group-by-package taming.
        let scanner = ScaScanner::new();
        let pkg = r#"{"dependencies": {"jquery": "2.2.4"}}"#;
        let result = scanner.analyze_content("http://x", &[], &[], &[("package.json", pkg)]);
        let jq: Vec<_> = result
            .findings
            .iter()
            .filter(|f| f.title.contains("jquery"))
            .collect();
        assert_eq!(jq.len(), 1, "exactly one grouped finding per package");
        assert!(jq[0].title.contains("jquery@2.2.4"));
        assert!(jq[0].title.contains("direct"), "package.json dep is direct");
        // The body enumerates the individual advisories.
        assert!(jq[0].description.contains("GHSA-") || jq[0].description.contains("CVE-"));
    }

    #[test]
    fn finding_has_remediation() {
        let scanner = ScaScanner::new();
        let pkg = r#"{"dependencies": {"jquery": "3.3.1"}}"#;
        let result =
            scanner.analyze_content("https://example.com", &[], &[], &[("package.json", pkg)]);
        for finding in &result.findings {
            assert!(finding.remediation.is_some());
        }
    }
}
