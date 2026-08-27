//! Shared severity and confidence types for findings.

use serde::{Deserialize, Serialize};

/// How serious a vulnerability is, ordered `Info < Low < Medium < High < Critical`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub enum Severity {
    /// Informational.
    #[default]
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical — highest.
    Critical,
}

impl Severity {
    /// A small integer weight (`Info` = 0 … `Critical` = 4), handy for thresholds.
    #[must_use]
    pub const fn weight(self) -> u32 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    /// Map a CVSS base score (0.0–10.0) to a severity band.
    #[must_use]
    pub fn from_cvss(score: f64) -> Self {
        match score {
            s if s >= 9.0 => Self::Critical,
            s if s >= 7.0 => Self::High,
            s if s >= 4.0 => Self::Medium,
            s if s > 0.0 => Self::Low,
            _ => Self::Info,
        }
    }

    /// The SARIF `level` this severity maps to (`note` / `warning` / `error`).
    #[must_use]
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Info | Self::Low => "note",
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }

    /// Lowercase word form (`"critical"`, `"high"`, …).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// How sure we are that a finding is real, ordered `Low < Medium < High < Confirmed`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub enum Confidence {
    /// Low confidence.
    Low,
    /// Medium confidence.
    #[default]
    Medium,
    /// High confidence.
    High,
    /// Confirmed — as certain as this analysis gets.
    Confirmed,
}

impl Confidence {
    /// A 0.0–1.0 numeric score for this confidence level.
    #[must_use]
    pub const fn score(self) -> f64 {
        match self {
            Self::Low => 0.3,
            Self::Medium => 0.5,
            Self::High => 0.8,
            Self::Confirmed => 0.95,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_orders_and_maps() {
        assert!(Severity::Critical > Severity::High);
        assert_eq!(Severity::from_cvss(9.5), Severity::Critical);
        assert_eq!(Severity::from_cvss(6.1), Severity::Medium);
        assert_eq!(Severity::High.sarif_level(), "error");
        assert_eq!(Severity::Low.as_str(), "low");
    }

    #[test]
    fn confidence_orders_and_scores() {
        assert!(Confidence::Confirmed > Confidence::Low);
        assert!((Confidence::High.score() - 0.8).abs() < f64::EPSILON);
    }
}
