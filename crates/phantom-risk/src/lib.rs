//! Explainable, deterministic risk and confidence for investigations.

pub mod rules;

pub use rules::{assess, level_for, RULES_VERSION};
