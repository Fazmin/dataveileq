//! Detection + the forward (original -> token) dictionary and single-pass replacer.
//!
//! Detection is split from registration so the multi-leaf [`crate::engine::Anonymizer`]
//! can collect matches across an entire request payload and register them in a
//! single deterministic, offset-ordered pass (see [`TokenDictionary::register_matches`]).

use std::collections::HashMap;

use aho_corasick::{AhoCorasick, MatchKind};

use crate::patterns::{PATTERNS, PATTERN_SET};

/// One detected sensitive value, with enough context to register deterministically.
#[derive(Debug, Clone)]
pub struct DetectedMatch {
    /// Byte offset of the (capture-group) match start. Callers add a per-leaf
    /// cursor so offsets order matches globally across a multi-leaf payload.
    pub start: usize,
    /// Index into [`PATTERNS`]; lower index wins ties (first-pattern-wins).
    pub pattern_index: usize,
    /// The exact substring to tokenise.
    pub value: String,
    /// The token prefix for this pattern (e.g. `JWT`).
    pub prefix: &'static str,
}

/// Scan `text` for sensitive values. With `agent_only`, patterns flagged
/// `agent_safe == false` are skipped so the model still sees those values
/// verbatim (needed for tool calls). Uses the [`PATTERN_SET`] prefilter so only
/// patterns that actually match run their capturing regex.
pub fn detect(text: &str, agent_only: bool) -> Vec<DetectedMatch> {
    let mut out = Vec::new();
    for idx in PATTERN_SET.matches(text).iter() {
        let p = &PATTERNS[idx];
        if agent_only && !p.agent_safe {
            continue;
        }
        for caps in p.regex.captures_iter(text) {
            let m = match p.capture_group {
                Some(g) => caps.get(g),
                None => caps.get(0),
            };
            if let Some(m) = m {
                if !m.as_str().is_empty() {
                    out.push(DetectedMatch {
                        start: m.start(),
                        pattern_index: idx,
                        value: m.as_str().to_string(),
                        prefix: p.token_prefix,
                    });
                }
            }
        }
    }
    out
}

/// Forward / reverse maps and per-prefix counters for a single request.
#[derive(Debug, Default)]
pub struct TokenDictionary {
    forward: HashMap<String, String>,
    reverse: HashMap<String, String>,
    counters: HashMap<String, usize>,
}

impl TokenDictionary {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.forward.len()
    }

    pub fn is_empty(&self) -> bool {
        self.forward.is_empty()
    }

    pub fn forward(&self) -> &HashMap<String, String> {
        &self.forward
    }

    pub fn reverse(&self) -> &HashMap<String, String> {
        &self.reverse
    }

    /// Register one value under `prefix`, returning its token. Deduplicates by
    /// value (a repeated secret reuses its token). Returns `None` for values of
    /// 2 chars or fewer (tokenising those would garble ordinary prose).
    pub fn register(&mut self, prefix: &str, value: &str) -> Option<String> {
        if value.chars().count() <= 2 {
            return None;
        }
        if let Some(existing) = self.forward.get(value) {
            return Some(existing.clone());
        }
        let counter = self.counters.entry(prefix.to_string()).or_insert(0);
        *counter += 1;
        let token = format!("[{}_{}]", prefix, counter);
        self.forward.insert(value.to_string(), token.clone());
        self.reverse.insert(token.clone(), value.to_string());
        Some(token)
    }

    /// Register a batch of matches deterministically: ascending `start` offset,
    /// ties broken by lowest `pattern_index` (first-pattern-wins). Because token
    /// numbers are assigned strictly in this order, the numbering is reproducible
    /// from the payload alone — independent of HashMap iteration order, run, or
    /// process instance.
    pub fn register_matches(&mut self, mut matches: Vec<DetectedMatch>) {
        matches.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then_with(|| a.pattern_index.cmp(&b.pattern_index))
        });
        for m in matches {
            self.register(m.prefix, &m.value);
        }
    }

    /// Build the forward replacer (original -> token), or `None` if empty.
    pub fn forward_replacer(&self) -> Option<Replacer> {
        Replacer::build(&self.forward)
    }

    /// Convenience: detect + register + replace a single string in one call.
    /// (The proxy uses the multi-leaf [`crate::engine::Anonymizer`] instead.)
    pub fn anonymize(&mut self, text: &str, agent_only: bool) -> String {
        self.register_matches(detect(text, agent_only));
        match self.forward_replacer() {
            Some(r) => r.replace(text),
            None => text.to_string(),
        }
    }
}

/// A single-pass literal replacer over a `key -> value` map. Keys are sorted
/// longest-first and matched `LeftmostLongest`, so an outer match (e.g. a whole
/// connection string) always wins over an inner one (e.g. an embedded key).
pub struct Replacer {
    ac: AhoCorasick,
    values: Vec<String>,
}

impl Replacer {
    pub fn build(map: &HashMap<String, String>) -> Option<Replacer> {
        if map.is_empty() {
            return None;
        }
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort_by_key(|k| std::cmp::Reverse(k.len()));
        let values: Vec<String> = keys.iter().map(|k| map[*k].clone()).collect();
        AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(keys.iter().map(|k| k.as_str()))
            .ok()
            .map(|ac| Replacer { ac, values })
    }

    pub fn replace(&self, text: &str) -> String {
        self.ac.replace_all(text, &self.values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    #[test]
    fn detect_finds_jwt() {
        let ms = detect(&format!("token {JWT} end"), false);
        assert!(ms.iter().any(|m| m.prefix == "JWT" && m.value == JWT));
    }

    #[test]
    fn first_pattern_wins_for_openai_key() {
        // An `sk-...` 40+ key matches both #8i OPENAI_KEY and the #29 catch-all.
        let key = "sk-abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123456789";
        let mut d = TokenDictionary::new();
        let out = d.anonymize(&format!("key={key}"), false);
        assert!(out.contains("[OPENAI_KEY_1]"), "got: {out}");
        assert!(!out.contains(key));
    }

    #[test]
    fn short_values_are_not_registered() {
        let mut d = TokenDictionary::new();
        let _ = d.register("X", "ab");
        assert!(d.is_empty());
    }
}
