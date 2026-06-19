//! The request-scoped [`Anonymizer`]: the server's replacement for the desktop
//! per-conversation `DictionaryManager`.
//!
//! Lifecycle for a request:
//! 1. `scan(leaf)` once per anonymizable text leaf, in a stable traversal order.
//! 2. `freeze()` — register every scanned secret deterministically (by global
//!    offset) and build the forward replacer.
//! 3. `anonymize_leaf(leaf)` per leaf to substitute tokens.
//! 4. `deanonymizer()` to get a frozen reverse map for the (possibly streaming)
//!    response, then drop the anonymizer.

use crate::deanon_stream::Deanonymizer;
use crate::dictionary::{detect, DetectedMatch, Replacer, TokenDictionary};

/// What anonymization to apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Every pattern fires (default chat behaviour).
    Full,
    /// Only `agent_safe` patterns fire; connection strings, URIs, hosts, IPs,
    /// identifiers, paths and contact PII pass through verbatim for tool calls.
    Agent,
}

impl Mode {
    fn agent_only(self) -> bool {
        matches!(self, Mode::Agent)
    }
}

/// Accumulates detections across a whole payload, then anonymizes each leaf
/// against one deterministic, frozen dictionary.
pub struct Anonymizer {
    mode: Mode,
    dict: TokenDictionary,
    matches: Vec<DetectedMatch>,
    cursor: usize,
    replacer: Option<Replacer>,
    frozen: bool,
}

impl Anonymizer {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            dict: TokenDictionary::new(),
            matches: Vec::new(),
            cursor: 0,
            replacer: None,
            frozen: false,
        }
    }

    /// Detect secrets in one leaf, recording matches in global traversal order.
    /// Call once per anonymizable leaf, in a stable order, **before** [`Self::freeze`].
    pub fn scan(&mut self, leaf: &str) {
        debug_assert!(!self.frozen, "scan() called after freeze()");
        let mut ms = detect(leaf, self.mode.agent_only());
        for m in &mut ms {
            m.start += self.cursor;
        }
        self.matches.append(&mut ms);
        // Advance by at least 1 so empty leaves still produce strictly increasing
        // offsets and never collide with the next leaf's offset 0.
        self.cursor += leaf.len().max(1);
    }

    /// Register every scanned secret deterministically and build the forward
    /// replacer. Idempotent.
    pub fn freeze(&mut self) {
        if self.frozen {
            return;
        }
        let matches = std::mem::take(&mut self.matches);
        self.dict.register_matches(matches);
        self.replacer = self.dict.forward_replacer();
        self.frozen = true;
    }

    /// Replace known secrets in `leaf` with their tokens. Must be called after
    /// [`Self::freeze`]; before freezing there is no replacer and the leaf is
    /// returned unchanged.
    pub fn anonymize_leaf(&self, leaf: &str) -> String {
        match &self.replacer {
            Some(r) => r.replace(leaf),
            None => leaf.to_string(),
        }
    }

    /// Number of distinct secrets registered.
    pub fn entry_count(&self) -> usize {
        self.dict.len()
    }

    /// Build the frozen reverse de-anonymizer for the response path. Cheap to
    /// call; the returned value shares an `Arc` of the compiled automaton.
    pub fn deanonymizer(&self) -> Deanonymizer {
        Deanonymizer::from_reverse(self.dict.reverse())
    }

    /// One-shot helper: anonymize a single string and return the sanitized text
    /// plus a matching de-anonymizer. Useful for tests and simple call sites.
    pub fn anonymize_once(mode: Mode, text: &str) -> (String, Deanonymizer) {
        let mut a = Anonymizer::new(mode);
        a.scan(text);
        a.freeze();
        let sanitized = a.anonymize_leaf(text);
        (sanitized, a.deanonymizer())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each of the three base64url segments must be 20+ chars after the leading `eyJ`/dot.
    const JWT_A: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFBQSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const JWT_B: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIwMDAwMDAwMDAwIiwibmFtZSI6IkJCQiJ9.QmZ9kx1Lom7Bq3vK2mJ8sd9fkLqweRtYuiOPasdfghj";

    #[test]
    fn round_trip_restores_original() {
        let original =
            format!("connect postgres://user:pass@db.example.com:5432/app with token {JWT_A} from 10.0.0.5");
        let (sanitized, deanon) = Anonymizer::anonymize_once(Mode::Full, &original);
        assert_ne!(sanitized, original, "expected tokenisation");
        assert!(!sanitized.contains(JWT_A));
        assert!(!sanitized.contains("postgres://user:pass"));
        assert_eq!(deanon.deanonymize(&sanitized), original);
    }

    #[test]
    fn deterministic_token_numbering_across_instances() {
        let payload = format!("a {JWT_A} b 10.0.0.1 c {JWT_B} d 10.0.0.2 e");
        let (s1, _) = Anonymizer::anonymize_once(Mode::Full, &payload);
        let (s2, _) = Anonymizer::anonymize_once(Mode::Full, &payload);
        assert_eq!(s1, s2, "numbering must be reproducible from the payload");
        // First appearances define the numbers, in document order.
        let j1 = s1.find("[JWT_1]").unwrap();
        let j2 = s1.find("[JWT_2]").unwrap();
        assert!(j1 < j2, "JWT_1 must precede JWT_2: {s1}");
        let i1 = s1.find("[IP_1]").unwrap();
        let i2 = s1.find("[IP_2]").unwrap();
        assert!(i1 < i2, "IP_1 must precede IP_2: {s1}");
    }

    #[test]
    fn agent_mode_keeps_actionable_values_but_redacts_secrets() {
        let original = format!("db postgres://u:p@host.example.com:5432/x token {JWT_A} ip 10.0.0.9");
        let (sanitized, deanon) = Anonymizer::anonymize_once(Mode::Agent, &original);
        // Secret redacted; connection string + IP pass through verbatim.
        assert!(!sanitized.contains(JWT_A));
        assert!(sanitized.contains("postgres://u:p@host.example.com:5432/x"));
        assert!(sanitized.contains("10.0.0.9"));
        // The full original is still restorable.
        assert_eq!(deanon.deanonymize(&sanitized), original);
    }

    #[test]
    fn benign_text_is_untouched() {
        let text = "The quick brown fox jumps over the lazy dog. 2 + 2 = 4.";
        let (sanitized, _) = Anonymizer::anonymize_once(Mode::Full, text);
        assert_eq!(sanitized, text);
    }

    #[test]
    fn multi_leaf_shares_one_dictionary() {
        // The same secret in two leaves must reuse one token; numbering is global.
        let mut a = Anonymizer::new(Mode::Full);
        let leaf1 = format!("first {JWT_A}");
        let leaf2 = format!("again {JWT_A} and 10.0.0.7");
        a.scan(&leaf1);
        a.scan(&leaf2);
        a.freeze();
        let o1 = a.anonymize_leaf(&leaf1);
        let o2 = a.anonymize_leaf(&leaf2);
        assert!(o1.contains("[JWT_1]"));
        assert!(o2.contains("[JWT_1]"), "repeated secret reuses its token: {o2}");
        assert!(o2.contains("[IP_1]"));
        assert_eq!(a.entry_count(), 2, "JWT + IP");
    }
}
