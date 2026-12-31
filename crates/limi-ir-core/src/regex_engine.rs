use std::borrow::Cow;

use regex::RegexBuilder;

/// Hybrid compiled regular expression:
///
/// 1. Fast path: Rust's linear-time `regex::Regex` (zero backtracking, SIMD accelerated,
///    immune to ReDoS; handles 100% of ClearURLs, 100% of Brave Debounce, and ~97% of Untracker).
/// 2. Fallback path: `fancy_regex::Regex` for patterns using lookarounds (e.g. Untracker's
///    `(?<=/)ref=.+$` and `(?<=/)sent/?$`) or backreferences.
#[derive(Debug)]
pub enum CompiledRegex {
    Fast(regex::Regex),
    Fancy(fancy_regex::Regex),
}

impl CompiledRegex {
    /// Compiles a substring-matching regex (equivalent to Kotlin `Regex.containsMatchIn`).
    pub fn compile_substring(pattern: &str, case_insensitive: bool) -> Option<Self> {
        if pattern.trim().is_empty() {
            return None;
        }
        let normalized = normalize_portable_regex(pattern);
        if let Ok(re) = RegexBuilder::new(&normalized)
            .case_insensitive(case_insensitive)
            .build()
        {
            return Some(CompiledRegex::Fast(re));
        }

        let fancy_pattern = if case_insensitive {
            format!("(?i){normalized}")
        } else {
            normalized
        };
        fancy_regex::Regex::new(&fancy_pattern)
            .ok()
            .map(CompiledRegex::Fancy)
    }

    /// Compiles a full-string-anchored regex (equivalent to Kotlin `Regex.matches`).
    pub fn compile_full_match(pattern: &str, case_insensitive: bool) -> Option<Self> {
        if pattern.trim().is_empty() {
            return None;
        }
        let normalized = normalize_portable_regex(pattern);
        let anchored = format!(r"\A(?:{normalized})\z");
        if let Ok(re) = RegexBuilder::new(&anchored)
            .case_insensitive(case_insensitive)
            .build()
        {
            return Some(CompiledRegex::Fast(re));
        }

        let fancy_pattern = if case_insensitive {
            format!(r"(?i)\A(?:{normalized})\z")
        } else {
            anchored
        };
        fancy_regex::Regex::new(&fancy_pattern)
            .ok()
            .map(CompiledRegex::Fancy)
    }

    pub fn is_match(&self, text: &str) -> bool {
        match self {
            CompiledRegex::Fast(re) => re.is_match(text),
            CompiledRegex::Fancy(re) => re.is_match(text).unwrap_or(false),
        }
    }

    pub fn capture_group(&self, text: &str, group: usize) -> Option<String> {
        match self {
            CompiledRegex::Fast(re) => re
                .captures(text)
                .and_then(|caps| caps.get(group))
                .map(|m| m.as_str().to_string()),
            CompiledRegex::Fancy(re) => re
                .captures(text)
                .ok()
                .flatten()
                .and_then(|caps| caps.get(group))
                .map(|m| m.as_str().to_string()),
        }
    }

    /// Returns capture groups `1..N` (excluding group 0) as strings, preserving empty captures.
    pub fn capture_groups_1_to_n(&self, text: &str) -> Option<Vec<String>> {
        match self {
            CompiledRegex::Fast(re) => re.captures(text).map(|caps| {
                (1..caps.len())
                    .map(|idx| {
                        caps.get(idx)
                            .map(|m| m.as_str().to_string())
                            .unwrap_or_default()
                    })
                    .collect()
            }),
            CompiledRegex::Fancy(re) => re.captures(text).ok().flatten().map(|caps| {
                (1..caps.len())
                    .map(|idx| {
                        caps.get(idx)
                            .map(|m| m.as_str().to_string())
                            .unwrap_or_default()
                    })
                    .collect()
            }),
        }
    }

    pub fn replace_all<'a>(&self, text: &'a str, replacement: &str) -> Cow<'a, str> {
        match self {
            CompiledRegex::Fast(re) => re.replace_all(text, replacement),
            CompiledRegex::Fancy(re) => re.replace_all(text, replacement),
        }
    }
}

/// Normalizes JS-escaped `\/` to portable `/` (matching `LimiIrLinker::normalize_portable_regex`).
pub fn normalize_portable_regex(pattern: &str) -> String {
    pattern.replace(r"\/", "/")
}

/// Returns true if `pattern` compiles under the hybrid regex engine.
pub fn is_valid_regex(pattern: &str) -> bool {
    CompiledRegex::compile_substring(pattern, true).is_some()
}
