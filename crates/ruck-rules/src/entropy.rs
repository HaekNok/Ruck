use regex::bytes::Regex;
use std::sync::OnceLock;

/// Suspicious variable/key identifiers for V1 fast-path entropy checks.
const SUSPICIOUS_KEYS: &[&str] = &[
    "secret",
    "token",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "pwd",
    "dsn",
    "private_key",
    "client_secret",
    "access_key",
    "auth_key",
    "signing_key",
    "encryption_key",
    "bearer",
    "credential",
];

const PLACEHOLDER_TOKENS: &[&str] = &[
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "your_api_key",
    "your_secret",
    "dummy",
    "test_key",
    "xxxxxxxx",
    "00000000",
];

/// Computes Shannon entropy in bits per byte.
pub fn shannon_entropy(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f32;
    let mut entropy = 0.0f32;
    for &c in &counts {
        if c > 0 {
            let p = c as f32 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn is_likely_noise(token: &[u8]) -> bool {
    if token.len() < 16 || token.len() > 256 {
        return true;
    }
    // Reject whitespace or obvious path/URL characters in generic secrets.
    if token.iter().any(|b| b.is_ascii_whitespace()) {
        return true;
    }
    let lower = String::from_utf8_lossy(token).to_ascii_lowercase();
    if PLACEHOLDER_TOKENS.iter().any(|p| lower.contains(p)) {
        return true;
    }
    // Reject pure hex hashes (e.g. git SHA-1/SHA-256) and UUIDs.
    if is_uuid(&lower) || is_pure_hex(token) {
        return true;
    }
    false
}

fn is_pure_hex(bytes: &[u8]) -> bool {
    matches!(bytes.len(), 32 | 40 | 64 | 128) && bytes.iter().all(|b| b.is_ascii_hexdigit())
}

fn is_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    let b = s.as_bytes();
    b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter().enumerate().all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

pub struct EntropyHit<'a> {
    pub key: &'a [u8],
    pub value: &'a [u8],
    pub value_offset: usize,
    pub entropy: f32,
}

static ASSIGN_RE: OnceLock<Regex> = OnceLock::new();

/// Extracts `key = "literal"` / `key: 'literal'` / `KEY=literal` on a single line
/// and evaluates Shannon entropy only when `key` matches suspicious identifiers.
pub fn scan_line_entropy(line: &[u8], threshold: f32) -> Option<EntropyHit<'_>> {
    let re = ASSIGN_RE.get_or_init(|| {
        Regex::new(r#"(?i)([a-z0-9_.-]{3,48})\s*[:=]\s*(?:"([^\s"]{16,256})"|'([^\s']{16,256})'|([A-Za-z0-9+/=_\-.]{16,256}))"#)
            .expect("valid assignment regex")
    });

    for caps in re.captures_iter(line) {
        let key = caps.get(1)?;
        let val = caps.get(2).or_else(|| caps.get(3)).or_else(|| caps.get(4))?;

        let key_lower = String::from_utf8_lossy(key.as_bytes()).to_ascii_lowercase();
        if !SUSPICIOUS_KEYS.iter().any(|k| key_lower.contains(k)) {
            continue;
        }
        if is_likely_noise(val.as_bytes()) {
            continue;
        }
        let entropy = shannon_entropy(val.as_bytes());
        if entropy >= threshold {
            return Some(EntropyHit {
                key: key.as_bytes(),
                value: val.as_bytes(),
                value_offset: val.start(),
                entropy,
            });
        }
    }
    None
}
