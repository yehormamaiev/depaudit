#![allow(clippy::doc_markdown)]

use crate::types::Severity;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub library: String,
    pub affected_versions: String,
    pub patched_version: Option<String>,
    pub severity: Severity,
    pub cvss_score: Option<f64>,
    pub cwe_ids: Vec<u32>,
    pub title: String,
    pub description: String,
    pub references: Vec<String>,
}

impl Advisory {
    pub fn matches_version(&self, version: &str) -> bool {
        let Ok(ver) = Version::parse(version) else {
            return self.matches_version_loose(version);
        };
        for range in self.affected_versions.split("||") {
            let trimmed = range.trim();
            if let Ok(req) = VersionReq::parse(trimmed)
                && req.matches(&ver)
            {
                return true;
            }
        }
        false
    }

    fn matches_version_loose(&self, version: &str) -> bool {
        for range in self.affected_versions.split("||") {
            let trimmed = range.trim();
            if trimmed == "*" {
                return true;
            }
            if trimmed.starts_with("<=") {
                let bound = trimmed.trim_start_matches("<=").trim();
                if version_lte_loose(version, bound) {
                    return true;
                }
            } else if trimmed.starts_with('<') {
                let bound = trimmed.trim_start_matches('<').trim();
                if version_lt_loose(version, bound) {
                    return true;
                }
            } else if version == trimmed {
                return true;
            }
        }
        false
    }
}

fn parse_version_tuple(v: &str) -> Vec<u64> {
    v.split('.')
        .filter_map(|s| {
            s.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse::<u64>()
                .ok()
        })
        .collect()
}

fn version_lte_loose(a: &str, b: &str) -> bool {
    let va = parse_version_tuple(a);
    let vb = parse_version_tuple(b);
    va <= vb
}

fn version_lt_loose(a: &str, b: &str) -> bool {
    let va = parse_version_tuple(a);
    let vb = parse_version_tuple(b);
    va < vb
}

pub fn lookup(library: &str, version: &str) -> Vec<&'static Advisory> {
    ADVISORY_DB
        .iter()
        .filter(|a| a.library.eq_ignore_ascii_case(library) && a.matches_version(version))
        .collect()
}

pub fn lookup_all(components: &[(String, String)]) -> Vec<AdvisoryMatch> {
    components
        .iter()
        .flat_map(|(lib, ver)| {
            lookup(lib, ver).into_iter().map(move |adv| AdvisoryMatch {
                library: lib.clone(),
                version: ver.clone(),
                advisory: adv,
            })
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct AdvisoryMatch {
    pub library: String,
    pub version: String,
    pub advisory: &'static Advisory,
}

#[allow(clippy::too_many_lines)]
fn build_advisory_db() -> Vec<Advisory> {
    vec![
        // ─── jQuery ───
        Advisory {
            id: "CVE-2020-11022".into(),
            library: "jquery".into(),
            affected_versions: ">=1.2.0, <3.5.0".into(),
            patched_version: Some("3.5.0".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "jQuery Cross-Site Scripting via HTML sanitization bypass".into(),
            description: "Passing HTML from untrusted sources to jQuery DOM manipulation methods may execute untrusted code due to regex-based HTML parsing.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2020-11022".into(),
                "https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2".into(),
            ],
        },
        Advisory {
            id: "CVE-2020-11023".into(),
            library: "jquery".into(),
            affected_versions: ">=1.0.3, <3.5.0".into(),
            patched_version: Some("3.5.0".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "jQuery XSS via <option> element injection".into(),
            description: "Passing malicious HTML containing <option> elements to jQuery DOM manipulation methods can lead to script execution.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2020-11023".into(),
                "https://github.com/jquery/jquery/security/advisories/GHSA-jpcq-cgw6-v4j6".into(),
            ],
        },
        Advisory {
            id: "CVE-2019-11358".into(),
            library: "jquery".into(),
            affected_versions: "<3.4.0".into(),
            patched_version: Some("3.4.0".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![1321],
            title: "jQuery prototype pollution via $.extend".into(),
            description: "jQuery.extend(true, {}, ...) allows prototype pollution when a crafted __proto__ property is present in the source object.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2019-11358".into(),
            ],
        },
        Advisory {
            id: "CVE-2015-9251".into(),
            library: "jquery".into(),
            affected_versions: "<3.0.0".into(),
            patched_version: Some("3.0.0".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "jQuery XSS when performing Ajax requests to untrusted domains".into(),
            description: "jQuery before 3.0.0 executes script in responses to cross-domain Ajax requests when the dataType is not specified.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2015-9251".into(),
            ],
        },

        // ─── Lodash ───
        Advisory {
            id: "CVE-2021-23337".into(),
            library: "lodash".into(),
            affected_versions: "<4.17.21".into(),
            patched_version: Some("4.17.21".into()),
            severity: Severity::High,
            cvss_score: Some(7.2),
            cwe_ids: vec![77],
            title: "Lodash command injection via template function".into(),
            description: "Lodash template function allows command injection through the options argument when source property is set.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2021-23337".into(),
            ],
        },
        Advisory {
            id: "CVE-2020-28500".into(),
            library: "lodash".into(),
            affected_versions: "<4.17.21".into(),
            patched_version: Some("4.17.21".into()),
            severity: Severity::Medium,
            cvss_score: Some(5.3),
            cwe_ids: vec![400],
            title: "Lodash ReDoS in toNumber, trim, trimEnd functions".into(),
            description: "Lodash is vulnerable to Regular Expression Denial of Service via the toNumber, trim, and trimEnd functions.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2020-28500".into(),
            ],
        },
        Advisory {
            id: "CVE-2019-10744".into(),
            library: "lodash".into(),
            affected_versions: "<4.17.12".into(),
            patched_version: Some("4.17.12".into()),
            severity: Severity::Critical,
            cvss_score: Some(9.1),
            cwe_ids: vec![1321],
            title: "Lodash prototype pollution in defaultsDeep".into(),
            description: "Lodash defaultsDeep allows modification of the Object prototype properties through __proto__ which can lead to denial of service or remote code execution.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2019-10744".into(),
            ],
        },

        // ─── AngularJS ───
        Advisory {
            id: "CVE-2022-25869".into(),
            library: "angular".into(),
            affected_versions: ">=1.0.0, <1.8.4".into(),
            patched_version: None,
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "AngularJS XSS via $sanitize bypass".into(),
            description: "AngularJS 1.x is vulnerable to cross-site scripting via the $sanitize service bypassed with SVG elements.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2022-25869".into(),
            ],
        },
        Advisory {
            id: "CVE-2023-26116".into(),
            library: "angular".into(),
            affected_versions: ">=1.0.0, <1.8.4".into(),
            patched_version: None,
            severity: Severity::Medium,
            cvss_score: Some(5.3),
            cwe_ids: vec![1333],
            title: "AngularJS ReDoS via angular.copy".into(),
            description: "AngularJS is vulnerable to Regular Expression Denial of Service via angular.copy when handling deeply nested objects.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2023-26116".into(),
            ],
        },

        // ─── Bootstrap ───
        Advisory {
            id: "CVE-2019-8331".into(),
            library: "bootstrap".into(),
            affected_versions: "<3.4.1 || >=4.0.0, <4.3.1".into(),
            patched_version: Some("4.3.1".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "Bootstrap XSS in tooltip/popover data-template attribute".into(),
            description: "Bootstrap tooltip and popover plugins allow XSS through the data-template attribute.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2019-8331".into(),
            ],
        },
        Advisory {
            id: "CVE-2018-14040".into(),
            library: "bootstrap".into(),
            affected_versions: "<4.1.2".into(),
            patched_version: Some("4.1.2".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "Bootstrap XSS in collapse data-parent attribute".into(),
            description: "Bootstrap allows XSS via the collapse data-parent attribute.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2018-14040".into(),
            ],
        },

        // ─── Moment.js ───
        Advisory {
            id: "CVE-2022-31129".into(),
            library: "moment".into(),
            affected_versions: "<2.29.4".into(),
            patched_version: Some("2.29.4".into()),
            severity: Severity::High,
            cvss_score: Some(7.5),
            cwe_ids: vec![1333],
            title: "Moment.js ReDoS in date string parsing".into(),
            description: "Moment.js is vulnerable to a Regular Expression Denial of Service when parsing user-provided date strings with rfc2822 format.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2022-31129".into(),
            ],
        },
        Advisory {
            id: "CVE-2022-24785".into(),
            library: "moment".into(),
            affected_versions: "<2.29.2".into(),
            patched_version: Some("2.29.2".into()),
            severity: Severity::High,
            cvss_score: Some(7.5),
            cwe_ids: vec![22, 27],
            title: "Moment.js path traversal in locale loading".into(),
            description: "Moment.js allows path traversal via moment.locale() with a user-controlled locale string when bundled with Node.js.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2022-24785".into(),
            ],
        },

        // ─── Vue.js ───
        Advisory {
            id: "CVE-2024-6783".into(),
            library: "vue".into(),
            affected_versions: ">=2.0.0, <2.7.17".into(),
            patched_version: Some("2.7.17".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "Vue.js XSS via v-bind with user-controlled attribute values".into(),
            description: "Vue 2 does not properly sanitize attribute values in v-bind directives which can allow XSS in SSR-rendered templates.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2024-6783".into(),
            ],
        },

        // ─── Handlebars ───
        Advisory {
            id: "CVE-2021-23369".into(),
            library: "handlebars".into(),
            affected_versions: "<4.7.7".into(),
            patched_version: Some("4.7.7".into()),
            severity: Severity::Critical,
            cvss_score: Some(9.8),
            cwe_ids: vec![94],
            title: "Handlebars RCE via template compilation".into(),
            description: "Handlebars is vulnerable to remote code execution when compiling templates from untrusted sources.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2021-23369".into(),
            ],
        },
        Advisory {
            id: "CVE-2019-19919".into(),
            library: "handlebars".into(),
            affected_versions: "<3.0.8 || >=4.0.0, <4.5.3".into(),
            patched_version: Some("4.5.3".into()),
            severity: Severity::Critical,
            cvss_score: Some(9.8),
            cwe_ids: vec![1321],
            title: "Handlebars prototype pollution".into(),
            description: "Handlebars allows prototype pollution via crafted template leading to arbitrary code execution.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2019-19919".into(),
            ],
        },

        // ─── DOMPurify ───
        Advisory {
            id: "CVE-2024-47875".into(),
            library: "dompurify".into(),
            affected_versions: "<2.5.7 || >=3.0.0, <3.1.7".into(),
            patched_version: Some("3.1.7".into()),
            severity: Severity::High,
            cvss_score: Some(7.3),
            cwe_ids: vec![79],
            title: "DOMPurify mutation XSS bypass".into(),
            description: "DOMPurify can be bypassed using nested noscript/style elements leading to mutation XSS.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2024-47875".into(),
            ],
        },

        // ─── Axios ───
        Advisory {
            id: "CVE-2023-45857".into(),
            library: "axios".into(),
            affected_versions: ">=0.8.1, <1.6.0".into(),
            patched_version: Some("1.6.0".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.5),
            cwe_ids: vec![352],
            title: "Axios XSRF token exposure to third-party hosts".into(),
            description: "Axios inadvertently leaks the XSRF-TOKEN cookie value as an HTTP header to any host, not just the target origin.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2023-45857".into(),
            ],
        },

        // ─── underscore ───
        Advisory {
            id: "CVE-2021-23358".into(),
            library: "underscore".into(),
            affected_versions: ">=1.13.0-0, <1.13.1 || >=1.3.2, <1.12.1".into(),
            patched_version: Some("1.13.1".into()),
            severity: Severity::High,
            cvss_score: Some(7.2),
            cwe_ids: vec![94],
            title: "Underscore.js arbitrary code execution via template".into(),
            description: "Underscore template function allows arbitrary code execution through the variable option.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2021-23358".into(),
            ],
        },

        // ─── Prototype.js ───
        Advisory {
            id: "CVE-2007-2383".into(),
            library: "prototype".into(),
            affected_versions: "<=1.5.1".into(),
            patched_version: Some("1.5.1.1".into()),
            severity: Severity::Medium,
            cvss_score: Some(5.0),
            cwe_ids: vec![79],
            title: "Prototype.js XSS via Ajax Updater".into(),
            description: "Prototype.js Ajax Updater does not properly sanitize response content, allowing XSS.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2007-2383".into(),
            ],
        },

        // ─── Knockout.js ───
        Advisory {
            id: "CVE-2019-14862".into(),
            library: "knockout".into(),
            affected_versions: "<3.5.1".into(),
            patched_version: Some("3.5.1".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "Knockout.js XSS via binding expressions".into(),
            description: "Knockout.js before 3.5.1 allows XSS via binding expressions in data-bind attributes.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2019-14862".into(),
            ],
        },

        // ─── YUI ───
        Advisory {
            id: "CVE-2013-4942".into(),
            library: "yui".into(),
            affected_versions: "<3.12.0".into(),
            patched_version: Some("3.12.0".into()),
            severity: Severity::Medium,
            cvss_score: Some(4.3),
            cwe_ids: vec![79],
            title: "YUI XSS via chart axis label".into(),
            description: "YUI library before 3.12.0 is vulnerable to XSS through chart axis label configuration.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2013-4942".into(),
            ],
        },

        // ─── TinyMCE ───
        Advisory {
            id: "CVE-2024-38357".into(),
            library: "tinymce".into(),
            affected_versions: "<7.2.0".into(),
            patched_version: Some("7.2.0".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "TinyMCE XSS via undo/redo content parsing".into(),
            description: "TinyMCE is vulnerable to XSS through the undo/redo content parsing when pasting crafted HTML.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2024-38357".into(),
            ],
        },

        // ─── CKEditor ───
        Advisory {
            id: "CVE-2024-24816".into(),
            library: "ckeditor".into(),
            affected_versions: "<4.24.0-lts".into(),
            patched_version: Some("4.24.0-lts".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "CKEditor 4 XSS via samples content".into(),
            description: "CKEditor 4 is vulnerable to XSS in sample pages when deployed with the samples directory.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2024-24816".into(),
            ],
        },

        // ─── React ───
        Advisory {
            id: "CVE-2018-6341".into(),
            library: "react-dom".into(),
            affected_versions: "<16.4.2".into(),
            patched_version: Some("16.4.2".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "ReactDOM XSS via SSR attribute injection".into(),
            description: "react-dom server renderer allows XSS via crafted attribute names during server-side rendering.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2018-6341".into(),
            ],
        },

        // ─── Next.js ───
        Advisory {
            id: "CVE-2024-34351".into(),
            library: "next".into(),
            affected_versions: ">=13.4.0, <14.1.1".into(),
            patched_version: Some("14.1.1".into()),
            severity: Severity::High,
            cvss_score: Some(7.5),
            cwe_ids: vec![918],
            title: "Next.js SSRF via Server Actions".into(),
            description: "Next.js Server Actions can be exploited for SSRF via the Host header when using middleware rewrites.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2024-34351".into(),
            ],
        },

        // ─── Express ───
        Advisory {
            id: "CVE-2024-29041".into(),
            library: "express".into(),
            affected_versions: "<4.19.2".into(),
            patched_version: Some("4.19.2".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![601],
            title: "Express open redirect via res.redirect".into(),
            description: "Express res.redirect allows open redirect via URL with host starting with double slash.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2024-29041".into(),
            ],
        },

        // ─── socket.io ───
        Advisory {
            id: "CVE-2024-38355".into(),
            library: "socket.io".into(),
            affected_versions: "<4.6.2".into(),
            patched_version: Some("4.6.2".into()),
            severity: Severity::High,
            cvss_score: Some(7.3),
            cwe_ids: vec![754],
            title: "Socket.IO uncaught exception denial of service".into(),
            description: "Socket.IO server can be crashed by a specially crafted Socket.IO packet leading to denial of service.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2024-38355".into(),
            ],
        },

        // ─── Marked (markdown) ───
        Advisory {
            id: "CVE-2022-21681".into(),
            library: "marked".into(),
            affected_versions: "<4.0.10".into(),
            patched_version: Some("4.0.10".into()),
            severity: Severity::High,
            cvss_score: Some(7.5),
            cwe_ids: vec![1333],
            title: "Marked ReDoS via heading parsing".into(),
            description: "Marked is vulnerable to Regular Expression Denial of Service when parsing crafted markdown headings.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2022-21681".into(),
            ],
        },

        // ─── highlight.js ───
        Advisory {
            id: "CVE-2021-3572".into(),
            library: "highlight.js".into(),
            affected_versions: "<10.4.1".into(),
            patched_version: Some("10.4.1".into()),
            severity: Severity::Medium,
            cvss_score: Some(5.4),
            cwe_ids: vec![79],
            title: "highlight.js prototype pollution".into(),
            description: "highlight.js is vulnerable to prototype pollution via the highlight function when processing user-controlled input.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2021-3572".into(),
            ],
        },

        // ─── Ember.js ───
        Advisory {
            id: "CVE-2021-4200".into(),
            library: "ember-source".into(),
            affected_versions: "<3.24.7 || >=3.25.0, <3.28.10 || >=4.0.0, <4.1.1".into(),
            patched_version: Some("4.1.1".into()),
            severity: Severity::Medium,
            cvss_score: Some(5.4),
            cwe_ids: vec![79],
            title: "Ember.js XSS via <LinkTo> component".into(),
            description: "Ember.js allows XSS through the <LinkTo> component when href attributes contain user-controlled values.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2021-4200".into(),
            ],
        },

        // ─── EJS ───
        Advisory {
            id: "CVE-2024-33883".into(),
            library: "ejs".into(),
            affected_versions: "<3.1.10".into(),
            patched_version: Some("3.1.10".into()),
            severity: Severity::Medium,
            cvss_score: Some(4.0),
            cwe_ids: vec![1321],
            title: "EJS template engine prototype pollution".into(),
            description: "EJS allows prototype pollution via the render function options parameter.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2024-33883".into(),
            ],
        },

        // ─── Chart.js (no severe CVEs, but version < 2.9.4 has ReDoS) ───
        Advisory {
            id: "GHSA-7clv-fh5j-3c2c".into(),
            library: "chart.js".into(),
            affected_versions: "<2.9.4".into(),
            patched_version: Some("2.9.4".into()),
            severity: Severity::Low,
            cvss_score: Some(3.7),
            cwe_ids: vec![1333],
            title: "Chart.js ReDoS in color string parser".into(),
            description: "Chart.js before 2.9.4 is vulnerable to ReDoS when processing color strings with specific patterns.".into(),
            references: vec![
                "https://github.com/chartjs/Chart.js/security/advisories/GHSA-7clv-fh5j-3c2c".into(),
            ],
        },

        // ─── Backbone.js ───
        Advisory {
            id: "CVE-2016-9077".into(),
            library: "backbone".into(),
            affected_versions: "<1.2.0".into(),
            patched_version: Some("1.2.0".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "Backbone.js XSS in model attribute rendering".into(),
            description: "Backbone.js before 1.2.0 does not properly escape model attributes in certain view rendering patterns.".into(),
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2016-9077".into(),
            ],
        },

        // ─── D3.js ───
        Advisory {
            id: "GHSA-36jr-mh4h-2g58".into(),
            library: "d3".into(),
            affected_versions: "<7.0.0".into(),
            patched_version: Some("7.0.0".into()),
            severity: Severity::Medium,
            cvss_score: Some(6.1),
            cwe_ids: vec![79],
            title: "D3.js XSS via SVG injection".into(),
            description: "D3.js allows XSS when binding user-controlled data to SVG elements without sanitization.".into(),
            references: vec![
                "https://github.com/d3/d3/issues/3631".into(),
            ],
        },
    ]
}

static ADVISORY_DB: LazyLock<Vec<Advisory>> = LazyLock::new(build_advisory_db);

pub fn advisory_count() -> usize {
    ADVISORY_DB.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_jquery_vulnerable() {
        let advisories = lookup("jquery", "3.3.1");
        assert!(!advisories.is_empty());
        assert!(advisories.iter().any(|a| a.id == "CVE-2020-11022"));
        assert!(advisories.iter().any(|a| a.id == "CVE-2020-11023"));
        assert!(advisories.iter().any(|a| a.id == "CVE-2019-11358"));
    }

    #[test]
    fn lookup_jquery_patched() {
        let advisories = lookup("jquery", "3.7.1");
        assert!(advisories.is_empty());
    }

    #[test]
    fn lookup_jquery_very_old() {
        let advisories = lookup("jquery", "1.6.4");
        assert!(advisories.len() >= 3);
    }

    #[test]
    fn lookup_lodash_vulnerable() {
        let advisories = lookup("lodash", "4.17.20");
        assert!(advisories.iter().any(|a| a.id == "CVE-2021-23337"));
        assert!(advisories.iter().any(|a| a.id == "CVE-2020-28500"));
    }

    #[test]
    fn lookup_lodash_patched() {
        let advisories = lookup("lodash", "4.17.21");
        assert!(advisories.is_empty());
    }

    #[test]
    fn lookup_lodash_critical() {
        let advisories = lookup("lodash", "4.17.10");
        assert!(advisories.iter().any(|a| a.id == "CVE-2019-10744"));
        assert!(advisories.iter().any(|a| a.severity == Severity::Critical));
    }

    #[test]
    fn lookup_angular_vulnerable() {
        let advisories = lookup("angular", "1.5.8");
        assert!(!advisories.is_empty());
    }

    #[test]
    fn lookup_bootstrap_vulnerable() {
        let advisories = lookup("bootstrap", "3.3.7");
        assert!(!advisories.is_empty());
    }

    #[test]
    fn lookup_moment_vulnerable() {
        let advisories = lookup("moment", "2.29.1");
        assert!(advisories.iter().any(|a| a.id == "CVE-2022-31129"));
        assert!(advisories.iter().any(|a| a.id == "CVE-2022-24785"));
    }

    #[test]
    fn lookup_unknown_library() {
        let advisories = lookup("unknown-lib", "1.0.0");
        assert!(advisories.is_empty());
    }

    #[test]
    fn lookup_all_components() {
        let components = vec![
            ("jquery".into(), "3.3.1".into()),
            ("lodash".into(), "4.17.21".into()),
            ("moment".into(), "2.20.0".into()),
        ];
        let matches = lookup_all(&components);
        assert!(matches.iter().any(|m| m.library == "jquery"));
        assert!(!matches.iter().any(|m| m.library == "lodash"));
        assert!(matches.iter().any(|m| m.library == "moment"));
    }

    #[test]
    fn advisory_matches_semver_range() {
        let adv = &ADVISORY_DB[0]; // jQuery CVE-2020-11022: >=1.2.0, <3.5.0
        assert!(adv.matches_version("3.4.1"));
        assert!(!adv.matches_version("3.5.0"));
        assert!(adv.matches_version("1.2.0"));
        assert!(!adv.matches_version("1.1.0"));
    }

    #[test]
    fn advisory_count_nonzero() {
        assert!(advisory_count() > 30);
    }

    #[test]
    fn version_comparison_loose() {
        assert!(version_lte_loose("1.2.3", "1.2.4"));
        assert!(version_lte_loose("1.2.3", "1.2.3"));
        assert!(!version_lte_loose("1.2.4", "1.2.3"));
        assert!(version_lt_loose("1.2.3", "1.2.4"));
        assert!(!version_lt_loose("1.2.3", "1.2.3"));
    }

    #[test]
    fn handlebars_critical() {
        let advisories = lookup("handlebars", "4.0.0");
        assert!(advisories.iter().any(|a| a.severity == Severity::Critical));
    }

    #[test]
    fn dompurify_bypass() {
        let advisories = lookup("dompurify", "3.0.0");
        assert!(advisories.iter().any(|a| a.id == "CVE-2024-47875"));
    }

    #[test]
    fn axios_vulnerable() {
        let advisories = lookup("axios", "1.5.0");
        assert!(!advisories.is_empty());
    }

    #[test]
    fn axios_patched() {
        let advisories = lookup("axios", "1.6.0");
        assert!(advisories.is_empty());
    }
}
