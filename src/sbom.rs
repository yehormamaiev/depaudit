use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::detector::DetectedLibrary;
use crate::npm_audit::AuditResult;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sbom {
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    #[serde(rename = "serialNumber")]
    pub serial_number: String,
    pub version: u32,
    pub metadata: SbomMetadata,
    pub components: Vec<SbomComponent>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vulnerabilities: Vec<SbomVulnerability>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomMetadata {
    pub timestamp: String,
    pub tools: Vec<SbomTool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<SbomComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomTool {
    pub vendor: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    pub version: String,
    #[serde(rename = "bom-ref", skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<SbomHash>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomHash {
    pub alg: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomVulnerability {
    pub id: String,
    pub source: SbomVulnSource,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ratings: Vec<SbomRating>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cwes: Vec<u32>,
    pub description: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recommendation: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub affects: Vec<SbomAffects>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomVulnSource {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomRating {
    pub score: f64,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomAffects {
    #[serde(rename = "ref")]
    pub bom_ref: String,
}

pub fn generate(target: &str, libraries: &[DetectedLibrary], audit: Option<&AuditResult>) -> Sbom {
    let components: Vec<SbomComponent> = libraries
        .iter()
        .map(|lib| {
            let bom_ref = format!("pkg:npm/{}@{}", lib.name, lib.version);
            let purl = format!("pkg:npm/{}@{}", lib.name, lib.version);

            let mut hasher = Sha256::new();
            hasher.update(format!("{}@{}", lib.name, lib.version).as_bytes());
            let hash = format!("{:x}", hasher.finalize());

            SbomComponent {
                component_type: "library".into(),
                name: lib.name.clone(),
                version: lib.version.clone(),
                bom_ref: Some(bom_ref),
                purl: Some(purl),
                hashes: vec![SbomHash {
                    alg: "SHA-256".into(),
                    content: hash,
                }],
                description: None,
                scope: detect_scope(lib),
            }
        })
        .collect();

    let vulnerabilities = audit.map(build_vulnerabilities).unwrap_or_default();

    Sbom {
        bom_format: "CycloneDX".into(),
        spec_version: "1.5".into(),
        serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
        version: 1,
        metadata: SbomMetadata {
            timestamp: Utc::now().to_rfc3339(),
            tools: vec![SbomTool {
                vendor: "Fyrvex".into(),
                name: "vex_sca".into(),
                version: env!("CARGO_PKG_VERSION").into(),
            }],
            component: Some(SbomComponent {
                component_type: "application".into(),
                name: target.into(),
                version: "0.0.0".into(),
                bom_ref: Some(format!("target:{target}")),
                purl: None,
                hashes: Vec::new(),
                description: Some(format!("SCA scan target: {target}")),
                scope: None,
            }),
        },
        components,
        vulnerabilities,
    }
}

pub fn to_json(sbom: &Sbom) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(sbom)
}

pub fn to_json_compact(sbom: &Sbom) -> Result<String, serde_json::Error> {
    serde_json::to_string(sbom)
}

fn detect_scope(lib: &DetectedLibrary) -> Option<String> {
    lib.location.as_ref().and_then(|loc| {
        if loc.contains("devDependencies") {
            Some("optional".into())
        } else if loc.contains("dependencies") || loc.contains("package") {
            Some("required".into())
        } else {
            None
        }
    })
}

fn build_vulnerabilities(audit: &AuditResult) -> Vec<SbomVulnerability> {
    audit
        .vulnerable
        .iter()
        .flat_map(|dep| {
            dep.advisories.iter().map(move |adv| {
                let bom_ref = format!("pkg:npm/{}@{}", dep.name, dep.version);

                let ratings = adv.cvss_score.map_or_else(Vec::new, |score| {
                    vec![SbomRating {
                        score,
                        severity: format!("{:?}", adv.severity).to_lowercase(),
                        method: Some("CVSSv3".into()),
                    }]
                });

                let recommendation = adv.patched_version.as_ref().map_or_else(Vec::new, |v| {
                    vec![format!("Upgrade {} to version {v} or later", dep.name)]
                });

                SbomVulnerability {
                    id: adv.id.clone(),
                    source: SbomVulnSource {
                        name: if adv.id.starts_with("CVE-") {
                            "NVD".into()
                        } else {
                            "GHSA".into()
                        },
                        url: adv.references.first().cloned(),
                    },
                    ratings,
                    cwes: adv.cwe_ids.clone(),
                    description: adv.description.clone(),
                    recommendation,
                    affects: vec![SbomAffects { bom_ref }],
                }
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::DetectionSource;

    fn sample_libraries() -> Vec<DetectedLibrary> {
        vec![
            DetectedLibrary {
                name: "jquery".into(),
                version: "3.3.1".into(),
                source: DetectionSource::CdnUrl,
                confidence: 0.95,
                location: None,
            },
            DetectedLibrary {
                name: "lodash".into(),
                version: "4.17.20".into(),
                source: DetectionSource::PackageJson,
                confidence: 1.0,
                location: Some("package.json:dependencies".into()),
            },
        ]
    }

    #[test]
    fn generate_sbom_basic() {
        let sbom = generate("example.com", &sample_libraries(), None);
        assert_eq!(sbom.bom_format, "CycloneDX");
        assert_eq!(sbom.spec_version, "1.5");
        assert_eq!(sbom.components.len(), 2);
        assert!(sbom.vulnerabilities.is_empty());
    }

    #[test]
    fn sbom_has_purls() {
        let sbom = generate("example.com", &sample_libraries(), None);
        for comp in &sbom.components {
            assert!(comp.purl.is_some());
            assert!(comp.purl.as_ref().unwrap().starts_with("pkg:npm/"));
        }
    }

    #[test]
    fn sbom_has_bom_refs() {
        let sbom = generate("example.com", &sample_libraries(), None);
        for comp in &sbom.components {
            assert!(comp.bom_ref.is_some());
        }
    }

    #[test]
    fn sbom_has_hashes() {
        let sbom = generate("example.com", &sample_libraries(), None);
        for comp in &sbom.components {
            assert!(!comp.hashes.is_empty());
            assert_eq!(comp.hashes[0].alg, "SHA-256");
            assert!(!comp.hashes[0].content.is_empty());
        }
    }

    #[test]
    fn sbom_has_metadata() {
        let sbom = generate("example.com", &sample_libraries(), None);
        assert!(!sbom.metadata.timestamp.is_empty());
        assert_eq!(sbom.metadata.tools.len(), 1);
        assert_eq!(sbom.metadata.tools[0].name, "vex_sca");
    }

    #[test]
    fn sbom_scope_detection() {
        let sbom = generate("example.com", &sample_libraries(), None);
        let lodash = sbom.components.iter().find(|c| c.name == "lodash").unwrap();
        assert_eq!(lodash.scope.as_deref(), Some("required"));
    }

    #[test]
    fn sbom_with_audit_results() {
        let libs = sample_libraries();
        let audit = crate::npm_audit::audit_dependencies(&libs);
        let sbom = generate("example.com", &libs, Some(&audit));
        assert!(!sbom.vulnerabilities.is_empty());
    }

    #[test]
    fn sbom_vulnerability_has_affects() {
        let libs = sample_libraries();
        let audit = crate::npm_audit::audit_dependencies(&libs);
        let sbom = generate("example.com", &libs, Some(&audit));
        for vuln in &sbom.vulnerabilities {
            assert!(!vuln.affects.is_empty());
            assert!(!vuln.affects[0].bom_ref.is_empty());
        }
    }

    #[test]
    fn sbom_to_json_valid() {
        let sbom = generate("example.com", &sample_libraries(), None);
        let json = to_json(&sbom).unwrap();
        assert!(json.contains("CycloneDX"));
        assert!(json.contains("jquery"));
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed.is_object());
    }

    #[test]
    fn sbom_to_json_compact_valid() {
        let sbom = generate("example.com", &sample_libraries(), None);
        let json = to_json_compact(&sbom).unwrap();
        assert!(!json.contains('\n'));
    }

    #[test]
    fn sbom_serial_number_is_uuid() {
        let sbom = generate("example.com", &sample_libraries(), None);
        assert!(sbom.serial_number.starts_with("urn:uuid:"));
    }

    #[test]
    fn sbom_empty_libraries() {
        let sbom = generate("example.com", &[], None);
        assert!(sbom.components.is_empty());
        assert!(sbom.vulnerabilities.is_empty());
    }
}
