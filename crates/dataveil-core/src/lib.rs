//! # dataveil-core
//!
//! The DataVeil anonymization engine, with no async or HTTP dependencies so it
//! can be unit-tested and embedded independently of the proxy.
//!
//! - [`patterns`] — the curated detection catalog (regex + token prefix + agent-safe flag).
//! - [`dictionary`] — detection and the forward (original -> token) map + single-pass replacer.
//! - [`engine`] — the request-scoped [`Anonymizer`] with deterministic, offset-ordered registration.
//! - [`deanon_stream`] — whole-string and streaming de-anonymization (bracketed-only by default).
//!
//! Typical request flow (driven by the providers/proxy crates):
//! `Anonymizer::new(mode)` -> `scan` each text leaf -> `freeze` -> `anonymize_leaf`
//! each leaf -> forward to provider -> `deanonymizer()` -> restore the response
//! (streaming via [`Deanonymizer::stream`]).

pub mod deanon_stream;
pub mod dictionary;
pub mod engine;
pub mod patterns;

pub use deanon_stream::{Deanonymizer, StreamDeanonymizer};
pub use dictionary::{detect, DetectedMatch, Replacer, TokenDictionary};
pub use engine::{Anonymizer, Mode};
