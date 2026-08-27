#![allow(clippy::doc_markdown)]

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedLibrary {
    pub name: String,
    pub version: String,
    pub source: DetectionSource,
    pub confidence: f64,
    pub location: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DetectionSource {
    CdnUrl,
    ScriptComment,
    GlobalVariable,
    PackageJson,
    PackageLock,
    YarnLock,
    HtmlMeta,
    InlineVersion,
    BowerJson,
    FileHash,
}

struct LibraryPattern {
    name: &'static str,
    patterns: Vec<Regex>,
    confidence: f64,
}

#[allow(clippy::too_many_lines)]
fn build_patterns() -> Vec<LibraryPattern> {
    vec![
        LibraryPattern {
            name: "jquery",
            patterns: vec![
                Regex::new(r"(?i)jquery[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"(?i)jquery\.min\.js.*?v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"jQuery\s+v(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"jQuery JavaScript Library v(\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "lodash",
            patterns: vec![
                Regex::new(r"(?i)lodash[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"lodash v(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"@license.*lodash.*?(\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "angular",
            patterns: vec![
                Regex::new(r"(?i)angular[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"AngularJS v(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r#"angular\.version.*?full:\s*['"](\d+\.\d+\.\d+)['"]"#).unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "bootstrap",
            patterns: vec![
                Regex::new(r"(?i)bootstrap[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"Bootstrap v(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"\*\s*Bootstrap\s+v(\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "react",
            patterns: vec![
                Regex::new(r"(?i)react[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"React v(\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.85,
        },
        LibraryPattern {
            name: "react-dom",
            patterns: vec![
                Regex::new(r"(?i)react-dom[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"ReactDOM.*?(\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.85,
        },
        LibraryPattern {
            name: "vue",
            patterns: vec![
                Regex::new(r"(?i)vue[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"Vue\.js v(\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "moment",
            patterns: vec![
                Regex::new(r"(?i)moment[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"//! moment\.js\s+//! version\s*:\s*(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r#"moment\.version\s*=\s*['"](\d+\.\d+\.\d+)['"]"#).unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "underscore",
            patterns: vec![
                Regex::new(r"(?i)underscore[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"Underscore\.js (\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "backbone",
            patterns: vec![
                Regex::new(r"(?i)backbone[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"Backbone\.js (\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "handlebars",
            patterns: vec![
                Regex::new(r"(?i)handlebars[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"Handlebars v(\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "ember-source",
            patterns: vec![
                Regex::new(r"(?i)ember[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"Ember\s+:\s+(\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.85,
        },
        LibraryPattern {
            name: "d3",
            patterns: vec![
                Regex::new(r"(?i)d3[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r#"d3\.version\s*=\s*['"](\d+\.\d+\.\d+)['"]"#).unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "dompurify",
            patterns: vec![
                Regex::new(r"(?i)(?:dompurify|purify)[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"DOMPurify.*?(\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "axios",
            patterns: vec![Regex::new(r"(?i)axios[.\-/]v?(\d+\.\d+\.\d+)").unwrap()],
            confidence: 0.85,
        },
        LibraryPattern {
            name: "socket.io",
            patterns: vec![Regex::new(r"(?i)socket\.?io[.\-/]v?(\d+\.\d+\.\d+)").unwrap()],
            confidence: 0.85,
        },
        LibraryPattern {
            name: "knockout",
            patterns: vec![
                Regex::new(r"(?i)knockout[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r#"Knockout.*?version\s*['"](\d+\.\d+\.\d+)"#).unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "tinymce",
            patterns: vec![Regex::new(r"(?i)tinymce[.\-/]v?(\d+\.\d+\.\d+)").unwrap()],
            confidence: 0.85,
        },
        LibraryPattern {
            name: "ckeditor",
            patterns: vec![
                Regex::new(r"(?i)ckeditor[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r#"CKEDITOR\.version\s*=\s*['"](\d+\.\d+\.\d+)"#).unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "chart.js",
            patterns: vec![Regex::new(r"(?i)chart\.?js[.\-/]v?(\d+\.\d+\.\d+)").unwrap()],
            confidence: 0.85,
        },
        LibraryPattern {
            name: "marked",
            patterns: vec![Regex::new(r"(?i)marked[.\-/]v?(\d+\.\d+\.\d+)").unwrap()],
            confidence: 0.85,
        },
        LibraryPattern {
            name: "highlight.js",
            patterns: vec![Regex::new(r"(?i)highlight\.?js[.\-/]v?(\d+\.\d+\.\d+)").unwrap()],
            confidence: 0.85,
        },
        LibraryPattern {
            name: "ejs",
            patterns: vec![Regex::new(r"(?i)ejs[.\-/]v?(\d+\.\d+\.\d+)").unwrap()],
            confidence: 0.85,
        },
        LibraryPattern {
            name: "prototype",
            patterns: vec![
                Regex::new(r"(?i)prototype[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(
                    r"Prototype JavaScript framework,\s*version\s+(\d+\.\d+\.\d+(?:\.\d+)?)",
                )
                .unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "yui",
            patterns: vec![
                Regex::new(r"(?i)yui[.\-/]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"YUI (\d+\.\d+\.\d+)").unwrap(),
            ],
            confidence: 0.9,
        },
        LibraryPattern {
            name: "next",
            patterns: vec![Regex::new(r"(?i)next[.\-/]v?(\d+\.\d+\.\d+)").unwrap()],
            confidence: 0.7,
        },
        LibraryPattern {
            name: "express",
            patterns: vec![
                Regex::new(r"[Ee]xpress[/ ]v?(\d+\.\d+\.\d+)").unwrap(),
                Regex::new(r"X-Powered-By:\s*Express").unwrap(),
            ],
            confidence: 0.7,
        },
    ]
}

static LIBRARY_PATTERNS: LazyLock<Vec<LibraryPattern>> = LazyLock::new(build_patterns);

struct CdnEntry {
    regex: Regex,
    name: &'static str,
}

fn build_cdn_patterns() -> Vec<CdnEntry> {
    let cdn_hosts = [
        "cdnjs.cloudflare.com",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "ajax.googleapis.com",
        "code.jquery.com",
        "maxcdn.bootstrapcdn.com",
        "stackpath.bootstrapcdn.com",
        "cdn.bootcss.com",
        "cdn.bootcdn.net",
        "lib.sinaapp.com",
        "ajax.aspnetcdn.com",
    ];

    let libs: &[(&str, &[&str])] = &[
        ("jquery", &["jquery"]),
        ("lodash", &["lodash"]),
        ("angular", &["angular", "angularjs"]),
        ("bootstrap", &["bootstrap"]),
        ("react-dom", &["react-dom"]),
        ("react", &["react"]),
        ("vue", &["vue"]),
        ("moment", &["moment"]),
        ("underscore", &["underscore"]),
        ("backbone", &["backbone"]),
        ("handlebars", &["handlebars"]),
        ("d3", &["d3"]),
        ("dompurify", &["dompurify", "purify"]),
        ("axios", &["axios"]),
        ("socket.io", &["socket\\.?io"]),
        ("knockout", &["knockout"]),
        ("tinymce", &["tinymce"]),
        ("ckeditor", &["ckeditor"]),
        ("chart.js", &["chart\\.?js"]),
        ("highlight.js", &["highlight\\.?js"]),
        ("marked", &["marked"]),
        ("ejs", &["ejs"]),
    ];

    let hosts_pattern = cdn_hosts
        .iter()
        .map(|h| regex::escape(h))
        .collect::<Vec<_>>()
        .join("|");

    libs.iter()
        .flat_map(|(name, patterns)| {
            let hp = hosts_pattern.clone();
            patterns.iter().map(move |pat| {
                let re = format!(r#"(?i)(?:{hp})/[^'"]*{pat}[^'"]*?(?:@|/|-)v?(\d+\.\d+\.\d+)"#);
                CdnEntry {
                    regex: Regex::new(&re).unwrap(),
                    name,
                }
            })
        })
        .collect()
}

static CDN_PATTERNS: LazyLock<Vec<CdnEntry>> = LazyLock::new(build_cdn_patterns);

pub fn detect_from_html(html: &str) -> Vec<DetectedLibrary> {
    let mut results = Vec::new();
    let mut seen: HashMap<(String, String), f64> = HashMap::new();

    for entry in CDN_PATTERNS.iter() {
        for cap in entry.regex.captures_iter(html) {
            if let Some(version) = cap.get(1) {
                let key = (entry.name.to_string(), version.as_str().to_string());
                let confidence = 0.95;
                let existing = seen.entry(key.clone()).or_insert(0.0);
                if confidence > *existing {
                    *existing = confidence;
                    let whole_match = cap.get(0).map(|m| m.as_str().to_string());
                    results.retain(|d: &DetectedLibrary| !(d.name == key.0 && d.version == key.1));
                    results.push(DetectedLibrary {
                        name: key.0,
                        version: key.1,
                        source: DetectionSource::CdnUrl,
                        confidence,
                        location: whole_match,
                    });
                }
            }
        }
    }

    for entry in LIBRARY_PATTERNS.iter() {
        for pat in &entry.patterns {
            for cap in pat.captures_iter(html) {
                if let Some(version) = cap.get(1) {
                    let key = (entry.name.to_string(), version.as_str().to_string());
                    if seen.contains_key(&key) {
                        continue;
                    }
                    seen.insert(key.clone(), entry.confidence);
                    results.push(DetectedLibrary {
                        name: key.0,
                        version: key.1,
                        source: DetectionSource::ScriptComment,
                        confidence: entry.confidence,
                        location: cap.get(0).map(|m| m.as_str().to_string()),
                    });
                }
            }
        }
    }

    results
}

pub fn detect_from_js(js_source: &str, url: Option<&str>) -> Vec<DetectedLibrary> {
    let mut results = Vec::new();
    let mut seen: HashMap<(String, String), f64> = HashMap::new();

    if let Some(u) = url {
        for entry in CDN_PATTERNS.iter() {
            if let Some(cap) = entry.regex.captures(u)
                && let Some(version) = cap.get(1)
            {
                let key = (entry.name.to_string(), version.as_str().to_string());
                seen.insert(key.clone(), 0.95);
                results.push(DetectedLibrary {
                    name: key.0,
                    version: key.1,
                    source: DetectionSource::CdnUrl,
                    confidence: 0.95,
                    location: Some(u.to_string()),
                });
            }
        }
    }

    for entry in LIBRARY_PATTERNS.iter() {
        for pat in &entry.patterns {
            for cap in pat.captures_iter(js_source) {
                if let Some(version) = cap.get(1) {
                    let key = (entry.name.to_string(), version.as_str().to_string());
                    if seen.contains_key(&key) {
                        continue;
                    }
                    seen.insert(key.clone(), entry.confidence);
                    results.push(DetectedLibrary {
                        name: key.0,
                        version: key.1,
                        source: DetectionSource::InlineVersion,
                        confidence: entry.confidence,
                        location: url.map(String::from),
                    });
                }
            }
        }
    }

    results
}

pub fn detect_from_headers(headers: &[(String, String)]) -> Vec<DetectedLibrary> {
    static HEADER_PATTERNS: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
        vec![
            (
                Regex::new(r"(?i)X-Powered-By:\s*Express/?(\d+\.\d+\.\d+)?").unwrap(),
                "express",
            ),
            (
                Regex::new(r"(?i)X-Powered-By:\s*Next\.js\s*(\d+\.\d+\.\d+)?").unwrap(),
                "next",
            ),
        ]
    });

    let mut results = Vec::new();
    for (key, value) in headers {
        let combined = format!("{key}: {value}");
        for (pat, name) in HEADER_PATTERNS.iter() {
            if let Some(cap) = pat.captures(&combined) {
                let version = cap
                    .get(1)
                    .map_or_else(|| "unknown".to_string(), |m| m.as_str().to_string());
                if version != "unknown" {
                    results.push(DetectedLibrary {
                        name: (*name).to_string(),
                        version,
                        source: DetectionSource::HtmlMeta,
                        confidence: 0.7,
                        location: Some(format!("header:{key}")),
                    });
                }
            }
        }
    }
    results
}

pub fn merge_detections(detections: Vec<DetectedLibrary>) -> Vec<DetectedLibrary> {
    let mut best: HashMap<(String, String), DetectedLibrary> = HashMap::new();

    for det in detections {
        let key = (det.name.clone(), det.version.clone());
        let entry = best.entry(key);
        entry
            .and_modify(|existing| {
                if det.confidence > existing.confidence {
                    *existing = det.clone();
                }
            })
            .or_insert(det);
    }

    let mut result: Vec<_> = best.into_values().collect();
    result.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_jquery_from_cdn_jsdelivr() {
        let html = r#"<script src="https://cdn.jsdelivr.net/npm/jquery@3.3.1/dist/jquery.min.js"></script>"#;
        let results = detect_from_html(html);
        assert!(
            results
                .iter()
                .any(|d| d.name == "jquery" && d.version == "3.3.1")
        );
    }

    #[test]
    fn detect_jquery_from_cdnjs() {
        let html = r#"<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js"></script>"#;
        let results = detect_from_html(html);
        assert!(
            results
                .iter()
                .any(|d| d.name == "jquery" && d.version == "3.4.1")
        );
    }

    #[test]
    fn detect_jquery_from_code_jquery_com() {
        let html = r#"<script src="https://code.jquery.com/jquery-2.2.4.min.js"></script>"#;
        let results = detect_from_html(html);
        assert!(
            results
                .iter()
                .any(|d| d.name == "jquery" && d.version == "2.2.4")
        );
    }

    #[test]
    fn detect_jquery_from_comment() {
        let js = r#"/*! jQuery v3.3.1 | (c) JS Foundation | jquery.org/license */"#;
        let results = detect_from_js(js, None);
        assert!(
            results
                .iter()
                .any(|d| d.name == "jquery" && d.version == "3.3.1")
        );
    }

    #[test]
    fn detect_bootstrap_cdn() {
        let html = r#"<link href="https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css">"#;
        let results = detect_from_html(html);
        assert!(
            results
                .iter()
                .any(|d| d.name == "bootstrap" && d.version == "3.3.7")
        );
    }

    #[test]
    fn detect_angular_comment() {
        let js = r#"/**
 * @license AngularJS v1.5.8
 */"#;
        let results = detect_from_js(js, None);
        assert!(
            results
                .iter()
                .any(|d| d.name == "angular" && d.version == "1.5.8")
        );
    }

    #[test]
    fn detect_lodash_cdn() {
        let html =
            r#"<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.20/lodash.min.js"></script>"#;
        let results = detect_from_html(html);
        assert!(
            results
                .iter()
                .any(|d| d.name == "lodash" && d.version == "4.17.20")
        );
    }

    #[test]
    fn detect_vue_cdn() {
        let html = r#"<script src="https://unpkg.com/vue@2.6.14/dist/vue.min.js"></script>"#;
        let results = detect_from_html(html);
        assert!(
            results
                .iter()
                .any(|d| d.name == "vue" && d.version == "2.6.14")
        );
    }

    #[test]
    fn detect_moment_from_inline() {
        let js = r#"moment.version = '2.29.1';"#;
        let results = detect_from_js(js, None);
        assert!(
            results
                .iter()
                .any(|d| d.name == "moment" && d.version == "2.29.1")
        );
    }

    #[test]
    fn detect_from_js_url() {
        let results = detect_from_js(
            "",
            Some("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js"),
        );
        assert!(
            results
                .iter()
                .any(|d| d.name == "jquery" && d.version == "3.6.0")
        );
    }

    #[test]
    fn no_duplicates_in_merge() {
        let dets = vec![
            DetectedLibrary {
                name: "jquery".into(),
                version: "3.3.1".into(),
                source: DetectionSource::CdnUrl,
                confidence: 0.95,
                location: None,
            },
            DetectedLibrary {
                name: "jquery".into(),
                version: "3.3.1".into(),
                source: DetectionSource::ScriptComment,
                confidence: 0.9,
                location: None,
            },
        ];
        let merged = merge_detections(dets);
        assert_eq!(merged.len(), 1);
        assert!((merged[0].confidence - 0.95).abs() < f64::EPSILON);
    }

    #[test]
    fn no_detections_on_clean_html() {
        let html = r#"<html><head><title>Clean</title></head><body><p>Hello</p></body></html>"#;
        let results = detect_from_html(html);
        assert!(results.is_empty());
    }

    #[test]
    fn multiple_libraries_detected() {
        let html = r#"
        <script src="https://cdn.jsdelivr.net/npm/jquery@3.3.1/dist/jquery.min.js"></script>
        <script src="https://cdn.jsdelivr.net/npm/lodash@4.17.20/lodash.min.js"></script>
        <link href="https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css">
        "#;
        let results = detect_from_html(html);
        assert!(results.iter().any(|d| d.name == "jquery"));
        assert!(results.iter().any(|d| d.name == "lodash"));
        assert!(results.iter().any(|d| d.name == "bootstrap"));
    }

    #[test]
    fn cdn_detection_high_confidence() {
        let html = r#"<script src="https://cdn.jsdelivr.net/npm/jquery@3.3.1/dist/jquery.min.js"></script>"#;
        let results = detect_from_html(html);
        assert!(results[0].confidence >= 0.9);
        assert_eq!(results[0].source, DetectionSource::CdnUrl);
    }
}
