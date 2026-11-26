use serde::{Deserialize, Serialize};
use std::fmt;

pub use secrecy::SecretString;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Low => f.write_str("low"),
            Self::Medium => f.write_str("medium"),
            Self::High => f.write_str("high"),
            Self::Critical => f.write_str("critical"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Unverified,
    ActiveCritical {
        provider: String,
        identity: Option<String>,
    },
    InactiveOrRevoked {
        provider: String,
    },
    TestOrPlaceholder,
    RateLimitedOrUnknown {
        reason: String,
    },
}

/// Safe, redacted finding representation. Never stores raw secret plaintext.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub description: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub uri: String,
    pub line: u32,
    pub column: u32,
    pub byte_range: std::ops::Range<usize>,
    pub secret_blake3: [u8; 32],
    pub masked_preview: String,
    pub entropy: Option<f32>,
    pub verification: VerificationStatus,
}

/// Internal candidate carrying the sensitive value wrapped in `SecretString`
/// so `Debug` output never leaks raw secret bytes.
pub struct MatchCandidate {
    pub finding: Finding,
    pub secret: SecretString,
}

impl fmt::Debug for MatchCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MatchCandidate")
            .field("finding", &self.finding)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub scanned_units: usize,
    pub scanned_lines: usize,
    pub findings_count: usize,
    pub duration_ms: f64,
}

/// Masks a secret for safe terminal/JSON/cache display.
pub fn redact_secret(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 12 {
        return "****".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}****{suffix}")
}

pub fn hash_secret(raw: &[u8]) -> [u8; 32] {
    *blake3::hash(raw).as_bytes()
}
