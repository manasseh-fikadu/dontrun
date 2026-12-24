//! The finding model shared by every check and report.

use crate::pystr;
use crate::rules;
pub use crate::rules::Severity;

/// One place where code could run on its own, or where dontrun couldn't look.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Finding {
    pub severity: Severity,
    pub rule_id: &'static str,
    /// Relative to the scanned folder or zip, with `/` separators.
    pub path: String,
    pub message: String,
    /// 1-based, or None when the finding is about the whole file.
    pub line: Option<usize>,
    pub snippet: Option<String>,
    /// Branches and tags the finding is on, when it's not in the working tree.
    pub refs: Vec<String>,
}

impl Finding {
    pub fn new(
        severity: Severity,
        rule_id: &'static str,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Finding {
        let known = rules::find(rule_id).is_some_and(|r| r.severities.contains(&severity));
        assert!(
            known,
            "unregistered rule or severity: {rule_id} {severity:?}"
        );
        Finding {
            severity,
            rule_id,
            path: path.into(),
            message: message.into(),
            line: None,
            snippet: None,
            refs: Vec::new(),
        }
    }

    pub fn line(mut self, line: impl Into<Option<usize>>) -> Finding {
        self.line = line.into();
        self
    }

    pub fn snippet(mut self, text: &str) -> Finding {
        self.snippet = Some(make_snippet(text));
        self
    }

    pub fn sort_key(&self) -> (std::cmp::Reverse<Severity>, bool, &str, usize, &str) {
        (
            std::cmp::Reverse(self.severity),
            !self.refs.is_empty(),
            &self.path,
            self.line.unwrap_or(0),
            self.rule_id,
        )
    }
}

const SNIPPET_MAX: usize = 160;

/// Trim a line of scanned text for display.
pub fn make_snippet(text: &str) -> String {
    let text = pystr::strip(text);
    if text.chars().count() > SNIPPET_MAX {
        return format!("{}...", pystr::head(text, SNIPPET_MAX - 3));
    }
    text.to_string()
}
