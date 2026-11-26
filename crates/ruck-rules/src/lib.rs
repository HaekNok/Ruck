pub mod entropy;
pub mod rules;

use aho_corasick::{AhoCorasick, MatchKind};
use regex::bytes::Regex;
use ruck_core::{
    hash_secret, redact_secret, Confidence, Finding, MatchCandidate, SecretString, Severity,
    VerificationStatus,
};
use rules::V1_RULES;
use std::sync::OnceLock;

pub struct FastRuleEngine {
    prefilter: AhoCorasick,
    compiled_rules: Vec<OnceLock<Regex>>,
    entropy_threshold: f32,
}

impl Default for FastRuleEngine {
    fn default() -> Self {
        Self::new(3.7)
    }
}

impl FastRuleEngine {
    pub fn new(entropy_threshold: f32) -> Self {
        let anchors: Vec<&str> = V1_RULES.iter().map(|r| r.anchor).collect();
        let prefilter = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .build(anchors)
            .expect("valid V1 rule anchors");
        let compiled_rules = (0..V1_RULES.len()).map(|_| OnceLock::new()).collect();
        Self {
            prefilter,
            compiled_rules,
            entropy_threshold,
        }
    }

    /// Scans a single added/modified line from a staged diff.
    /// Skips obvious single-line comments before running regex/entropy checks.
    pub fn scan_line(&self, uri: &str, line_num: u32, line: &[u8]) -> Vec<MatchCandidate> {
        let trimmed = trim_ascii_start(line);
        if trimmed.is_empty() || is_comment_line(trimmed) {
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut matched_rule_indices = Vec::new();

        for mat in self.prefilter.find_iter(line) {
            let idx = mat.pattern().as_usize();
            if !matched_rule_indices.contains(&idx) {
                matched_rule_indices.push(idx);
            }
        }

        for idx in matched_rule_indices {
            let spec = &V1_RULES[idx];
            let re = self.compiled_rules[idx].get_or_init(|| {
                Regex::new(spec.pattern).expect("valid static V1 regex")
            });
            for caps in re.captures_iter(line) {
                let m = caps.get(1).unwrap_or_else(|| caps.get(0).unwrap());
                let raw = m.as_bytes();
                let ent = entropy::shannon_entropy(raw);
                if let Some(min_ent) = spec.min_entropy {
                    if ent < min_ent {
                        continue;
                    }
                }
                let secret_str = String::from_utf8_lossy(raw).into_owned();
                out.push(MatchCandidate {
                    finding: Finding {
                        rule_id: spec.id.to_string(),
                        description: spec.description.to_string(),
                        severity: spec.severity,
                        confidence: Confidence::High,
                        uri: uri.to_string(),
                        line: line_num,
                        column: (m.start() + 1) as u32,
                        byte_range: m.start()..m.end(),
                        secret_blake3: hash_secret(raw),
                        masked_preview: redact_secret(raw),
                        entropy: Some(ent),
                        verification: VerificationStatus::Unverified,
                    },
                    secret: SecretString::from(secret_str),
                });
            }
        }

        // Only run entropy if no high-precision rule already matched on this line.
        if out.is_empty() && (line.contains(&b'=') || line.contains(&b':')) {
            if let Some(hit) = entropy::scan_line_entropy(line, self.entropy_threshold) {
                let secret_str = String::from_utf8_lossy(hit.value).into_owned();
                out.push(MatchCandidate {
                    finding: Finding {
                        rule_id: "generic-high-entropy-secret".to_string(),
                        description: format!(
                            "High-entropy literal assigned to '{}'",
                            String::from_utf8_lossy(hit.key)
                        ),
                        severity: Severity::Medium,
                        confidence: Confidence::Medium,
                        uri: uri.to_string(),
                        line: line_num,
                        column: (hit.value_offset + 1) as u32,
                        byte_range: hit.value_offset..(hit.value_offset + hit.value.len()),
                        secret_blake3: hash_secret(hit.value),
                        masked_preview: redact_secret(hit.value),
                        entropy: Some(hit.entropy),
                        verification: VerificationStatus::Unverified,
                    },
                    secret: SecretString::from(secret_str),
                });
            }
        }

        out
    }
}

fn trim_ascii_start(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    &bytes[start..]
}

fn is_comment_line(trimmed: &[u8]) -> bool {
    trimmed.starts_with(b"//")
        || trimmed.starts_with(b"# ")
        || trimmed.starts_with(b"/*")
        || trimmed.starts_with(b"* ")
        || trimmed.starts_with(b"-- ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_aws_and_github_and_redacts_debug() {
        let engine = FastRuleEngine::default();
        let aws_line = b"const AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\";";
        let hits = engine.scan_line("src/config.rs", 12, aws_line);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].finding.rule_id, "aws-access-key-id");
        assert_eq!(hits[0].finding.masked_preview, "AKIA****MPLE");
        let dbg_str = format!("{:?}", hits[0]);
        assert!(!dbg_str.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn skips_comments_and_uuids_and_placeholders() {
        let engine = FastRuleEngine::default();
        assert!(engine.scan_line("src/lib.rs", 1, b"// AKIAIOSFODNN7EXAMPLE").is_empty());
        assert!(engine
            .scan_line("src/lib.rs", 2, b"let api_key = \"550e8400-e29b-41d4-a716-446655440000\";")
            .is_empty());
        assert!(engine
            .scan_line("src/lib.rs", 3, b"let secret = \"your_api_key_placeholder_value\";")
            .is_empty());
    }

    #[test]
    fn detects_high_entropy_assigned_to_suspicious_key() {
        let engine = FastRuleEngine::default();
        let line = b"db_password = \"xK9#mP2qL8vR4nZ7wB5tY1cF6hJ3dG0s\"";
        let hits = engine.scan_line(".env", 5, line);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].finding.rule_id, "generic-high-entropy-secret");
    }

    #[test]
    fn ignores_high_entropy_on_non_secret_key() {
        let engine = FastRuleEngine::default();
        let line = b"svg_path_data = \"M12aB9xK4mP2qL8vR4nZ7wB5tY1cF6hJ3dG0s\"";
        assert!(engine.scan_line("src/icon.ts", 10, line).is_empty());
    }
}
