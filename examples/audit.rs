//! Run an offline SCA over a sample manifest + a page, and print the results.
//!
//! Everything here is offline — the advisory data is embedded in the crate.
//!
//! ```text
//! cargo run --example audit
//! ```

use depaudit::{ScaScanner, sbom_to_json};

fn main() {
    let scanner = ScaScanner::new();

    // A recovered manifest with a couple of known-vulnerable deps…
    let package_json = r#"{
        "dependencies": { "jquery": "3.3.1", "lodash": "4.17.10" },
        "devDependencies": { "express": "4.16.0" }
    }"#;
    // …and a page that loads another library straight off a CDN.
    let html =
        r#"<script src="https://cdn.jsdelivr.net/npm/jquery@2.2.4/dist/jquery.min.js"></script>"#;

    let result = scanner.analyze_content(
        "https://shop.example",
        &[("https://shop.example/".into(), html.into())],
        &[],
        &[("package.json", package_json)],
    );

    println!("Detected {} unique component(s):", result.libraries.len());
    for lib in &result.libraries {
        println!("  - {}@{}  ({:?})", lib.name, lib.version, lib.source);
    }

    let s = &result.audit.summary;
    println!(
        "\nAdvisories: {} total  —  {} critical, {} high, {} medium, {} low",
        s.total, s.critical, s.high, s.medium, s.low
    );

    println!("\n{} vulnerable package(s):", result.findings.len());
    for f in &result.findings {
        println!("\n  [{}] {}", f.severity.as_str().to_uppercase(), f.title);
        if let Some(rem) = &f.remediation {
            println!("        → {rem}");
        }
    }

    if let Some(sbom) = &result.sbom {
        println!(
            "\nCycloneDX SBOM: {} component(s), {} vulnerability record(s).",
            sbom.components.len(),
            sbom.vulnerabilities.len()
        );
        // The SBOM is plain serde — write it anywhere.
        if let Ok(json) = sbom_to_json(sbom) {
            println!("(SBOM is {} bytes of JSON)", json.len());
        }
    }
}
