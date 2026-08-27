use crate::types::Severity;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use tracing::{debug, warn};

use crate::advisory;
use crate::detector::{DetectedLibrary, DetectionSource};
use crate::osv::{AdvisoryIndex, CompactAdvisory};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageJson {
    pub name: Option<String>,
    pub version: Option<String>,
    #[serde(default)]
    pub dependencies: HashMap<String, String>,
    #[serde(default, rename = "devDependencies")]
    pub dev_dependencies: HashMap<String, String>,
    #[serde(default, rename = "peerDependencies")]
    pub peer_dependencies: HashMap<String, String>,
    #[serde(default, rename = "optionalDependencies")]
    pub optional_dependencies: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageLock {
    pub name: Option<String>,
    pub version: Option<String>,
    #[serde(default, rename = "lockfileVersion")]
    pub lockfile_version: Option<u32>,
    #[serde(default)]
    pub dependencies: HashMap<String, LockDependency>,
    #[serde(default)]
    pub packages: HashMap<String, PackageEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockDependency {
    pub version: String,
    #[serde(default)]
    pub resolved: Option<String>,
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub dev: bool,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub dependencies: HashMap<String, Self>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageEntry {
    pub version: Option<String>,
    #[serde(default)]
    pub resolved: Option<String>,
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub dev: bool,
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditResult {
    pub total_dependencies: usize,
    pub vulnerable: Vec<VulnerableDependency>,
    pub summary: AuditSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerableDependency {
    pub name: String,
    pub version: String,
    pub is_dev: bool,
    pub is_direct: bool,
    pub advisories: Vec<DependencyAdvisory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyAdvisory {
    pub id: String,
    pub title: String,
    pub severity: crate::types::Severity,
    pub cvss_score: Option<f64>,
    pub cwe_ids: Vec<u32>,
    pub patched_version: Option<String>,
    pub description: String,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditSummary {
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

pub fn parse_package_json(content: &str) -> Result<PackageJson, serde_json::Error> {
    serde_json::from_str(content)
}

/// Cheap check that an HTTP body is a real dependency manifest of the named kind
/// (`package.json` / `package-lock.json` / `yarn.lock`), not an SPA/error shell.
///
/// Lets a caller probe candidate paths — direct exposure, `.bak` backups, a
/// poison-null-byte bypass of a static-server extension allowlist — and discard
/// catch-all HTML before parsing.
#[must_use]
pub fn looks_like_manifest(kind: &str, body: &str) -> bool {
    let trimmed = body.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    // Reject HTML (SPA shell / error page).
    let head = trimmed
        .get(..trimmed.len().min(512))
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if head.starts_with('<') || head.contains("<!doctype") || head.contains("<html") {
        return false;
    }
    match kind {
        "package.json" => {
            trimmed.starts_with('{')
                && (body.contains("\"dependencies\"")
                    || body.contains("\"devDependencies\"")
                    || body.contains("\"name\""))
        }
        "package-lock.json" => {
            trimmed.starts_with('{')
                && (body.contains("\"lockfileVersion\"")
                    || body.contains("\"dependencies\"")
                    || body.contains("\"packages\""))
        }
        "yarn.lock" => body.contains("# yarn lockfile") || body.contains("\n  version "),
        _ => false,
    }
}

pub fn parse_package_lock(content: &str) -> Result<PackageLock, serde_json::Error> {
    serde_json::from_str(content)
}

pub fn extract_dependencies(pkg: &PackageJson) -> Vec<DetectedLibrary> {
    let mut result = Vec::new();

    for (name, version_spec) in &pkg.dependencies {
        let version = clean_version_spec(version_spec);
        result.push(DetectedLibrary {
            name: name.clone(),
            version,
            source: DetectionSource::PackageJson,
            confidence: 0.8,
            location: Some("package.json:dependencies".into()),
        });
    }

    for (name, version_spec) in &pkg.dev_dependencies {
        let version = clean_version_spec(version_spec);
        result.push(DetectedLibrary {
            name: name.clone(),
            version,
            source: DetectionSource::PackageJson,
            confidence: 0.8,
            location: Some("package.json:devDependencies".into()),
        });
    }

    result
}

pub fn extract_from_lockfile(lock: &PackageLock) -> Vec<DetectedLibrary> {
    let mut result = Vec::new();

    if lock.packages.is_empty() {
        extract_lock_deps_recursive("", &lock.dependencies, &mut result);
    } else {
        for (key, entry) in &lock.packages {
            if key.is_empty() {
                continue;
            }
            let name = key.strip_prefix("node_modules/").unwrap_or(key).to_string();
            if let Some(version) = &entry.version {
                result.push(DetectedLibrary {
                    name,
                    version: version.clone(),
                    source: DetectionSource::PackageLock,
                    confidence: 1.0,
                    location: Some("package-lock.json".into()),
                });
            }
        }
    }

    result
}

fn extract_lock_deps_recursive(
    _prefix: &str,
    deps: &HashMap<String, LockDependency>,
    result: &mut Vec<DetectedLibrary>,
) {
    for (name, dep) in deps {
        result.push(DetectedLibrary {
            name: name.clone(),
            version: dep.version.clone(),
            source: DetectionSource::PackageLock,
            confidence: 1.0,
            location: Some("package-lock.json".into()),
        });
        if !dep.dependencies.is_empty() {
            extract_lock_deps_recursive(name, &dep.dependencies, result);
        }
    }
}

pub fn parse_yarn_lock(content: &str) -> Vec<DetectedLibrary> {
    let mut results = Vec::new();
    let mut current_name: Option<String> = None;

    for line in content.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }

        if !line.starts_with(' ') && !line.starts_with('\t') {
            let entry = line.trim_matches('"').trim();
            if let Some(name) = extract_yarn_package_name(entry) {
                current_name = Some(name);
            }
        } else if let Some(ref name) = current_name {
            let trimmed = line.trim();
            if trimmed.starts_with("version ") || trimmed.starts_with("version:") {
                let version = trimmed
                    .trim_start_matches("version")
                    .trim_start_matches(':')
                    .trim()
                    .trim_matches('"')
                    .to_string();
                if !version.is_empty() {
                    results.push(DetectedLibrary {
                        name: name.clone(),
                        version,
                        source: DetectionSource::YarnLock,
                        confidence: 1.0,
                        location: Some("yarn.lock".into()),
                    });
                }
                current_name = None;
            }
        }
    }

    results
}

fn extract_yarn_package_name(entry: &str) -> Option<String> {
    let clean = entry.trim_end_matches(':');

    if let Some(rest) = clean.strip_prefix('@')
        && let Some(slash_pos) = rest.find('/')
    {
        let after_slash = &rest[slash_pos + 1..];
        let name_end = after_slash.find('@').unwrap_or(after_slash.len());
        let full_name = format!("@{}", &rest[..slash_pos + 1 + name_end]);
        return Some(full_name);
    }

    let at_pos = clean.find('@');
    if let Some(pos) = at_pos
        && pos > 0
    {
        return Some(clean[..pos].to_string());
    }

    if !clean.is_empty() && !clean.contains(' ') {
        return Some(clean.to_string());
    }

    None
}

pub fn audit_dependencies(deps: &[DetectedLibrary]) -> AuditResult {
    let idx = AdvisoryIndex::global();

    // (name, version) → advisories, from OSV (primary) ∪ static DB (supplement).
    let mut by_dep: HashMap<(String, String), Vec<DependencyAdvisory>> = HashMap::new();

    for d in deps {
        let mut das: Vec<DependencyAdvisory> = Vec::new();
        // Ids/aliases already covered for this dependency (OSV first → primary),
        // so the static DB only supplements what OSV lacks.
        let mut seen: HashSet<String> = HashSet::new();

        // OSV vulnerabilities AND malware, both version-matched (malware is
        // scoped to its compromised release, not the whole package name).
        for a in idx.vulns(&d.name, &d.version) {
            if seen.insert(a.id.clone()) {
                das.push(osv_to_dep_advisory(&d.name, a));
            }
            for al in &a.aliases {
                seen.insert(al.clone());
            }
        }

        // Static ADVISORY_DB — add only advisories OSV did not already cover.
        for m in advisory::lookup(&d.name, &d.version) {
            if seen.insert(m.id.clone()) {
                das.push(static_to_dep_advisory(m));
            }
        }

        if !das.is_empty() {
            by_dep
                .entry((d.name.clone(), d.version.clone()))
                .or_default()
                .extend(das);
        }
    }

    let mut summary = AuditSummary::default();
    let mut vulnerable = Vec::new();

    for ((name, version), mut advisories) in by_dep {
        // The same (name, version) can arrive from both package.json and the
        // lockfile → dedup by advisory id.
        advisories.sort_by(|a, b| a.id.cmp(&b.id));
        advisories.dedup_by(|a, b| a.id == b.id);

        for ad in &advisories {
            bump_summary(&mut summary, ad.severity);
        }

        let dep = deps.iter().find(|d| d.name == name && d.version == version);
        let is_dev = dep
            .and_then(|d| d.location.as_ref())
            .is_some_and(|loc| loc.contains("devDependencies"));
        let is_direct = dep.is_some_and(|d| d.source == DetectionSource::PackageJson);

        vulnerable.push(VulnerableDependency {
            name,
            version,
            is_dev,
            is_direct,
            advisories,
        });
    }

    vulnerable.sort_by(|a, b| {
        let max_sev_a = a.advisories.iter().map(|ad| ad.severity).max();
        let max_sev_b = b.advisories.iter().map(|ad| ad.severity).max();
        max_sev_b.cmp(&max_sev_a).then(a.name.cmp(&b.name))
    });

    if vulnerable.is_empty() {
        debug!("No vulnerable dependencies found");
    } else {
        warn!(
            count = vulnerable.len(),
            critical = summary.critical,
            high = summary.high,
            "Vulnerable dependencies found"
        );
    }

    AuditResult {
        total_dependencies: deps.len(),
        vulnerable,
        summary,
    }
}

const fn bump_summary(s: &mut AuditSummary, sev: Severity) {
    match sev {
        Severity::Critical => s.critical += 1,
        Severity::High => s.high += 1,
        Severity::Medium => s.medium += 1,
        Severity::Low => s.low += 1,
        Severity::Info => s.info += 1,
    }
    s.total += 1;
}

fn severity_from_str(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" | "moderate" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

/// The upgrade target for an OSV advisory: the newest published `fixed` version
/// across its ranges (OSV events are ordered ascending, so the last one is
/// highest). `None` when no fix has been published.
fn patched_from(a: &CompactAdvisory) -> Option<String> {
    a.ranges.iter().filter_map(|r| r.fixed.clone()).next_back()
}

fn osv_to_dep_advisory(name: &str, a: &CompactAdvisory) -> DependencyAdvisory {
    if a.malicious {
        return DependencyAdvisory {
            id: a.id.clone(),
            title: format!("Malicious package '{name}' (supply-chain / typosquat)"),
            severity: Severity::Critical,
            cvss_score: None,
            cwe_ids: if a.cwe.is_empty() {
                vec![506]
            } else {
                a.cwe.clone()
            },
            patched_version: None,
            description: format!(
                "This release of `{name}` is listed in the OSV malicious-packages feed \
                 ({}) — known malware, typosquat, or supply-chain compromise. Remove it \
                 immediately and audit affected systems for compromise.",
                a.id
            ),
            references: vec![format!("https://osv.dev/vulnerability/{}", a.id)],
        };
    }

    let title = if a.summary.is_empty() {
        format!("Known vulnerability {}", a.id)
    } else {
        a.summary.clone()
    };
    DependencyAdvisory {
        id: a.id.clone(),
        title,
        severity: severity_from_str(&a.severity),
        cvss_score: None,
        cwe_ids: a.cwe.clone(),
        patched_version: patched_from(a),
        description: a.summary.clone(),
        references: a.refs.clone(),
    }
}

fn static_to_dep_advisory(m: &advisory::Advisory) -> DependencyAdvisory {
    DependencyAdvisory {
        id: m.id.clone(),
        title: m.title.clone(),
        severity: m.severity,
        cvss_score: m.cvss_score,
        cwe_ids: m.cwe_ids.clone(),
        patched_version: m.patched_version.clone(),
        description: m.description.clone(),
        references: m.references.clone(),
    }
}

fn clean_version_spec(spec: &str) -> String {
    let cleaned = spec
        .trim_start_matches('^')
        .trim_start_matches('~')
        .trim_start_matches(">=")
        .trim_start_matches('>')
        .trim_start_matches("<=")
        .trim_start_matches('<')
        .trim_start_matches('=')
        .trim();

    cleaned
        .find(' ')
        .map_or_else(|| cleaned.to_string(), |idx| cleaned[..idx].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_like_manifest_accepts_real_rejects_shell() {
        // Real manifests.
        assert!(looks_like_manifest(
            "package.json",
            r#"{"name":"x","dependencies":{"express":"4.16.0"}}"#
        ));
        assert!(looks_like_manifest(
            "package-lock.json",
            r#"{"lockfileVersion":2,"packages":{}}"#
        ));
        assert!(looks_like_manifest(
            "yarn.lock",
            "# yarn lockfile v1\nexpress@4.16.0:\n  version \"4.16.0\""
        ));
        // SPA shell / error HTML must be rejected (the recovery probe hits these
        // on every catch-all path).
        let shell = "<!DOCTYPE html><html><head><title>App</title></head><body></body></html>";
        assert!(!looks_like_manifest("package.json", shell));
        assert!(!looks_like_manifest("package.json", "   <html>...</html>"));
        assert!(!looks_like_manifest("package.json", ""));
        // Right format, wrong kind routing.
        assert!(!looks_like_manifest("yarn.lock", r#"{"name":"x"}"#));
        assert!(!looks_like_manifest("package.json", "# yarn lockfile v1"));
    }

    fn sample_package_json() -> &'static str {
        r#"{
            "name": "test-app",
            "version": "1.0.0",
            "dependencies": {
                "jquery": "^3.3.1",
                "lodash": "~4.17.20",
                "express": "4.17.1"
            },
            "devDependencies": {
                "webpack": "5.0.0",
                "mocha": "9.0.0"
            }
        }"#
    }

    #[test]
    fn parse_package_json_basic() {
        let pkg = parse_package_json(sample_package_json()).unwrap();
        assert_eq!(pkg.name.as_deref(), Some("test-app"));
        assert_eq!(pkg.dependencies.len(), 3);
        assert_eq!(pkg.dev_dependencies.len(), 2);
    }

    #[test]
    fn extract_deps_from_package_json() {
        let pkg = parse_package_json(sample_package_json()).unwrap();
        let deps = extract_dependencies(&pkg);
        assert_eq!(deps.len(), 5);
        assert!(
            deps.iter()
                .any(|d| d.name == "jquery" && d.version == "3.3.1")
        );
        assert!(
            deps.iter()
                .any(|d| d.name == "lodash" && d.version == "4.17.20")
        );
        assert!(
            deps.iter()
                .any(|d| d.name == "express" && d.version == "4.17.1")
        );
    }

    #[test]
    fn clean_version_specs() {
        assert_eq!(clean_version_spec("^3.3.1"), "3.3.1");
        assert_eq!(clean_version_spec("~4.17.20"), "4.17.20");
        assert_eq!(clean_version_spec(">=1.0.0"), "1.0.0");
        assert_eq!(clean_version_spec("1.2.3"), "1.2.3");
        assert_eq!(clean_version_spec(">=1.0.0 <2.0.0"), "1.0.0");
    }

    #[test]
    fn audit_finds_vulnerable_deps() {
        let deps = vec![
            DetectedLibrary {
                name: "jquery".into(),
                version: "3.3.1".into(),
                source: DetectionSource::PackageJson,
                confidence: 1.0,
                location: Some("package.json:dependencies".into()),
            },
            DetectedLibrary {
                name: "lodash".into(),
                version: "4.17.20".into(),
                source: DetectionSource::PackageJson,
                confidence: 1.0,
                location: Some("package.json:dependencies".into()),
            },
        ];
        let result = audit_dependencies(&deps);
        assert!(!result.vulnerable.is_empty());
        assert!(result.vulnerable.iter().any(|v| v.name == "jquery"));
        assert!(result.vulnerable.iter().any(|v| v.name == "lodash"));
    }

    #[test]
    fn audit_clean_deps() {
        let deps = vec![DetectedLibrary {
            name: "jquery".into(),
            version: "3.7.1".into(),
            source: DetectionSource::PackageJson,
            confidence: 1.0,
            location: None,
        }];
        let result = audit_dependencies(&deps);
        assert!(result.vulnerable.is_empty());
        assert_eq!(result.summary.total, 0);
    }

    #[test]
    fn audit_summary_counts() {
        let deps = vec![DetectedLibrary {
            name: "lodash".into(),
            version: "4.17.10".into(),
            source: DetectionSource::PackageJson,
            confidence: 1.0,
            location: None,
        }];
        let result = audit_dependencies(&deps);
        assert!(result.summary.critical > 0);
    }

    #[test]
    fn parse_package_lock_v2() {
        let content = r#"{
            "name": "test",
            "lockfileVersion": 2,
            "packages": {
                "": {},
                "node_modules/jquery": {
                    "version": "3.3.1",
                    "resolved": "https://registry.npmjs.org/jquery/-/jquery-3.3.1.tgz"
                },
                "node_modules/lodash": {
                    "version": "4.17.20"
                }
            }
        }"#;
        let lock = parse_package_lock(content).unwrap();
        let deps = extract_from_lockfile(&lock);
        assert_eq!(deps.len(), 2);
        assert!(
            deps.iter()
                .any(|d| d.name == "jquery" && d.version == "3.3.1")
        );
        assert!(
            deps.iter()
                .any(|d| d.name == "lodash" && d.version == "4.17.20")
        );
    }

    #[test]
    fn parse_package_lock_v1() {
        let content = r#"{
            "name": "test",
            "lockfileVersion": 1,
            "dependencies": {
                "jquery": {
                    "version": "3.3.1",
                    "resolved": "https://registry.npmjs.org/jquery/-/jquery-3.3.1.tgz"
                },
                "express": {
                    "version": "4.17.1",
                    "dependencies": {
                        "body-parser": {
                            "version": "1.19.0"
                        }
                    }
                }
            }
        }"#;
        let lock = parse_package_lock(content).unwrap();
        let deps = extract_from_lockfile(&lock);
        assert!(deps.len() >= 3);
        assert!(deps.iter().any(|d| d.name == "body-parser"));
    }

    #[test]
    fn parse_yarn_lock_basic() {
        let content = r#"# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1

jquery@^3.3.1:
  version "3.3.1"
  resolved "https://registry.yarnpkg.com/jquery/-/jquery-3.3.1.tgz"

lodash@^4.17.20:
  version "4.17.20"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz"
"#;
        let deps = parse_yarn_lock(content);
        assert_eq!(deps.len(), 2);
        assert!(
            deps.iter()
                .any(|d| d.name == "jquery" && d.version == "3.3.1")
        );
    }

    #[test]
    fn vulnerable_deps_sorted_by_severity() {
        let deps = vec![
            DetectedLibrary {
                name: "jquery".into(),
                version: "3.3.1".into(),
                source: DetectionSource::PackageJson,
                confidence: 1.0,
                location: None,
            },
            DetectedLibrary {
                name: "lodash".into(),
                version: "4.17.10".into(),
                source: DetectionSource::PackageJson,
                confidence: 1.0,
                location: None,
            },
        ];
        let result = audit_dependencies(&deps);
        if result.vulnerable.len() >= 2 {
            let first_max = result.vulnerable[0]
                .advisories
                .iter()
                .map(|a| a.severity)
                .max();
            let second_max = result.vulnerable[1]
                .advisories
                .iter()
                .map(|a| a.severity)
                .max();
            assert!(first_max >= second_max);
        }
    }

    #[test]
    fn dev_dependency_flagged() {
        let deps = vec![DetectedLibrary {
            name: "lodash".into(),
            version: "4.17.20".into(),
            source: DetectionSource::PackageJson,
            confidence: 1.0,
            location: Some("package.json:devDependencies".into()),
        }];
        let result = audit_dependencies(&deps);
        if let Some(vuln) = result.vulnerable.first() {
            assert!(vuln.is_dev);
        }
    }

    #[test]
    fn empty_package_json() {
        let content = r#"{"name": "empty"}"#;
        let pkg = parse_package_json(content).unwrap();
        let deps = extract_dependencies(&pkg);
        assert!(deps.is_empty());
    }
}
