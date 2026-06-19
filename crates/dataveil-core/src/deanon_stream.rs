//! De-anonymization: whole-string ([`Deanonymizer`]) and streaming
//! ([`StreamDeanonymizer`]).
//!
//! **Bracketed-only by default.** Only the bracketed token form `[JWT_1]` is
//! matched. The desktop engine also matched the bare `JWT_1`, but over arbitrary
//! model output that silently corrupts legitimate text (e.g. a variable named
//! `CONN_STR_2`) by splicing a real secret into it. Bracketed-only matching is
//! collision-free because no token is a substring-prefix of another (they all
//! start with `[` and end with `]`).
//!
//! The streaming transform keeps a minimal carry-over tail so a token split
//! across SSE events (`...[JW` then `T_1]...`) is never emitted half-rewritten.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use aho_corasick::{AhoCorasick, MatchKind};

struct DeanonInner {
    ac: AhoCorasick,
    keys: Vec<String>,
    values: Vec<String>,
    max_key_len: usize,
}

/// A frozen reverse map (token -> original) for one request, cheaply cloneable.
#[derive(Clone, Default)]
pub struct Deanonymizer {
    inner: Option<Arc<DeanonInner>>,
}

impl Deanonymizer {
    /// Build from a reverse map. Returns an inert de-anonymizer (passthrough) if
    /// the map is empty.
    pub fn from_reverse(reverse: &HashMap<String, String>) -> Self {
        if reverse.is_empty() {
            return Self { inner: None };
        }
        let mut keys: Vec<String> = reverse.keys().cloned().collect();
        keys.sort_by_key(|k| std::cmp::Reverse(k.len())); // longest first
        let values: Vec<String> = keys.iter().map(|k| reverse[k].clone()).collect();
        let max_key_len = keys.iter().map(|k| k.len()).max().unwrap_or(0);
        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(keys.iter().map(|k| k.as_str()))
            .expect("de-anon automaton failed to build");
        Self {
            inner: Some(Arc::new(DeanonInner {
                ac,
                keys,
                values,
                max_key_len,
            })),
        }
    }

    /// Restore originals in a complete string.
    pub fn deanonymize(&self, text: &str) -> String {
        match &self.inner {
            None => text.to_string(),
            Some(i) => i.ac.replace_all(text, &i.values),
        }
    }

    /// Whether this de-anonymizer has any mappings.
    pub fn is_empty(&self) -> bool {
        self.inner.is_none()
    }

    /// Create a streaming transform that shares this de-anonymizer's automaton.
    pub fn stream(&self) -> StreamDeanonymizer {
        StreamDeanonymizer::new(self.inner.clone())
    }
}

/// Incrementally de-anonymizes a text stream, holding back only the minimal tail
/// that could still be the start of a token.
pub struct StreamDeanonymizer {
    inner: Option<Arc<DeanonInner>>,
    /// All *proper* prefixes (length 1..len-1) of every token key. A trailing
    /// buffer suffix is retained iff it is in this set (i.e. it could still grow
    /// into a token). A *complete* token is never a proper prefix of another
    /// token, so complete tokens are always flushed and replaced.
    prefixes: HashSet<String>,
    carry: String,
}

impl StreamDeanonymizer {
    fn new(inner: Option<Arc<DeanonInner>>) -> Self {
        let mut prefixes = HashSet::new();
        if let Some(i) = &inner {
            for k in &i.keys {
                for end in 1..k.len() {
                    if k.is_char_boundary(end) {
                        prefixes.insert(k[..end].to_string());
                    }
                }
            }
        }
        Self {
            inner,
            prefixes,
            carry: String::new(),
        }
    }

    /// Feed the next text delta; returns the portion safe to emit now.
    pub fn push(&mut self, delta: &str) -> String {
        let Some(inner) = self.inner.clone() else {
            // No mappings -> nothing to de-anonymize, nothing to hold back.
            return delta.to_string();
        };
        if delta.is_empty() {
            return String::new();
        }

        let mut buf = std::mem::take(&mut self.carry);
        buf.push_str(delta);

        // Longest suffix (<= max_key_len-1, on a char boundary) that is a live
        // token prefix gets held back as the new carry.
        let max_tail = inner.max_key_len.saturating_sub(1).min(buf.len());
        let mut keep = 0usize;
        for len in 1..=max_tail {
            let idx = buf.len() - len;
            if !buf.is_char_boundary(idx) {
                continue;
            }
            if self.prefixes.contains(&buf[idx..]) {
                keep = len;
            }
        }

        let flush_end = buf.len() - keep; // at a char boundary by construction
        let flushed = inner.ac.replace_all(&buf[..flush_end], &inner.values);
        self.carry = buf[flush_end..].to_string();
        flushed
    }

    /// Flush whatever remains at end-of-stream. After this, no more bytes can
    /// arrive, so any leftover `[JW`-like fragment is genuinely literal text.
    pub fn finish(&mut self) -> String {
        let carry = std::mem::take(&mut self.carry);
        if carry.is_empty() {
            return String::new();
        }
        match &self.inner {
            Some(i) => i.ac.replace_all(&carry, &i.values),
            None => carry,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn bracketed_only_does_not_corrupt_bare_lookalikes() {
        let d = Deanonymizer::from_reverse(&map(&[("[CONN_STR_2]", "postgres://secret")]));
        // Bare identifier must pass through untouched.
        assert_eq!(d.deanonymize("let CONN_STR_2 = 5;"), "let CONN_STR_2 = 5;");
        // Bracketed token is restored.
        assert_eq!(
            d.deanonymize("use [CONN_STR_2] now"),
            "use postgres://secret now"
        );
    }

    #[test]
    fn unknown_tokens_pass_through() {
        let d = Deanonymizer::from_reverse(&map(&[("[JWT_1]", "AAA")]));
        assert_eq!(d.deanonymize("see [JWT_9] please"), "see [JWT_9] please");
    }

    #[test]
    fn stream_matches_whole_string_for_every_split() {
        let d = Deanonymizer::from_reverse(&map(&[
            ("[JWT_1]", "AAAAA"),
            ("[IP_1]", "1.2.3.4"),
            ("[CONN_STR_1]", "postgres://u:p@h/db"),
        ]));
        let sanitized = "before [JWT_1] middle [IP_1] tail [CONN_STR_1] end café 日本 [JWT_1]!";
        let expected = d.deanonymize(sanitized);

        let boundaries: Vec<usize> = (0..=sanitized.len())
            .filter(|i| sanitized.is_char_boundary(*i))
            .collect();
        for &i in &boundaries {
            let mut s = d.stream();
            let mut out = String::new();
            out.push_str(&s.push(&sanitized[..i]));
            out.push_str(&s.push(&sanitized[i..]));
            out.push_str(&s.finish());
            assert_eq!(out, expected, "split at byte {i}");
        }
    }

    #[test]
    fn stream_char_by_char() {
        let d = Deanonymizer::from_reverse(&map(&[("[JWT_1]", "AAAAA"), ("[IP_1]", "1.2.3.4")]));
        let sanitized = "x [JWT_1] y [IP_1] z";
        let expected = d.deanonymize(sanitized);
        let mut s = d.stream();
        let mut out = String::new();
        for ch in sanitized.chars() {
            out.push_str(&s.push(&ch.to_string()));
        }
        out.push_str(&s.finish());
        assert_eq!(out, expected);
    }

    #[test]
    fn stream_never_emits_partial_token() {
        // Feeding a token one byte at a time, no intermediate emission may contain
        // an opening '[' without its matching token already resolved.
        let d = Deanonymizer::from_reverse(&map(&[("[JWT_1]", "SECRET")]));
        let sanitized = "ok [JWT_1] done";
        let mut s = d.stream();
        let mut emitted = String::new();
        for ch in sanitized.chars() {
            let piece = s.push(&ch.to_string());
            // Any '[' that escapes mid-stream would be a half-token bug.
            assert!(!piece.contains('['), "leaked partial token in {piece:?}");
            emitted.push_str(&piece);
        }
        emitted.push_str(&s.finish());
        assert_eq!(emitted, "ok SECRET done");
    }

    #[test]
    fn empty_map_is_passthrough() {
        let d = Deanonymizer::from_reverse(&HashMap::new());
        assert!(d.is_empty());
        let mut s = d.stream();
        assert_eq!(s.push("anything [JWT_1]"), "anything [JWT_1]");
        assert_eq!(s.finish(), "");
    }
}
