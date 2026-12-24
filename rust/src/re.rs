//! `re`, on top of fancy-regex, which hands patterns without lookarounds or
//! backreferences to the regex crate. The patterns are the Python ones.

use fancy_regex::{Captures, Match, Regex, RegexBuilder};

pub struct Re(Regex);

fn build(pattern: &str, flags: &str) -> Re {
    let flags = if flags.is_empty() {
        String::new()
    } else {
        format!("(?{flags})")
    };
    let regex = RegexBuilder::new(&format!("{flags}{pattern}"))
        // Python's re has no limit on backtracking.
        .backtrack_limit(usize::MAX)
        .build();
    Re(regex.unwrap_or_else(|err| panic!("bad pattern {pattern}: {err}")))
}

/// `flags` are inline flag letters: `i` for IGNORECASE, `m` for MULTILINE, `s` for DOTALL.
pub fn compile(pattern: &str, flags: &str) -> Re {
    build(pattern, flags)
}

/// For patterns used with `re.match`.
pub fn anchored(pattern: &str, flags: &str) -> Re {
    build(&format!(r"\A(?:{pattern})"), flags)
}

/// For patterns used with `re.fullmatch`.
pub fn full(pattern: &str, flags: &str) -> Re {
    build(&format!(r"\A(?:{pattern})\z"), flags)
}

pub fn escape(text: &str) -> String {
    fancy_regex::escape(text).into_owned()
}

const FAILED: &str = "regex engine failed";

impl Re {
    pub fn is_match(&self, text: &str) -> bool {
        self.0.is_match(text).expect(FAILED)
    }

    pub fn find<'t>(&self, text: &'t str) -> Option<Match<'t>> {
        self.0.find(text).expect(FAILED)
    }

    pub fn find_at<'t>(&self, text: &'t str, pos: usize) -> Option<Match<'t>> {
        self.0.find_from_pos(text, pos).expect(FAILED)
    }

    pub fn find_iter<'t>(&self, text: &'t str) -> impl Iterator<Item = Match<'t>> {
        self.0.find_iter(text).map(|m| m.expect(FAILED))
    }

    pub fn captures<'t>(&self, text: &'t str) -> Option<Captures<'t, str>> {
        self.0.captures(text).expect(FAILED)
    }

    pub fn captures_iter<'t>(&self, text: &'t str) -> impl Iterator<Item = Captures<'t, str>> {
        self.0.captures_iter(text).map(|c| c.expect(FAILED))
    }

    pub fn replace_all(&self, text: &str, with: &str) -> String {
        self.0.replace_all(text, with).into_owned()
    }
}

macro_rules! regex {
    ($name:ident, $pattern:expr) => {
        regex!($name, $pattern, "");
    };
    ($name:ident, $pattern:expr, $flags:expr) => {
        static $name: std::sync::LazyLock<$crate::re::Re> =
            std::sync::LazyLock::new(|| $crate::re::compile($pattern, $flags));
    };
}

macro_rules! regex_match {
    ($name:ident, $pattern:expr) => {
        static $name: std::sync::LazyLock<$crate::re::Re> =
            std::sync::LazyLock::new(|| $crate::re::anchored($pattern, ""));
    };
}

macro_rules! regex_full {
    ($name:ident, $pattern:expr) => {
        regex_full!($name, $pattern, "");
    };
    ($name:ident, $pattern:expr, $flags:expr) => {
        static $name: std::sync::LazyLock<$crate::re::Re> =
            std::sync::LazyLock::new(|| $crate::re::full($pattern, $flags));
    };
}

pub(crate) use {regex, regex_full, regex_match};
