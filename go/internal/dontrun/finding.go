package dontrun

import (
	"cmp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Finding is one place where code could run on its own, or where dontrun
// couldn't look.
type Finding struct {
	Severity Severity
	Rule     string
	// Path is relative to the scanned folder or zip, with / separators.
	Path    string
	Message string
	// Line is 1-based, or 0 when the finding is about the whole file.
	Line int
	// Snippet is nil when there's none to show.
	Snippet *string
	// Refs are the branches and tags the finding is on, when it's not in the
	// working tree.
	Refs []string
}

func newFinding(severity Severity, rule, path, message string) Finding {
	known := ruleByID[rule]
	if known == nil || !slices.Contains(known.Severities, severity) {
		panic("unregistered rule or severity: " + rule + " " + severity.label())
	}
	return Finding{Severity: severity, Rule: rule, Path: path, Message: message}
}

func (f Finding) at(line int) Finding {
	f.Line = line
	return f
}

func (f Finding) snippet(text string) Finding {
	text = makeSnippet(text)
	f.Snippet = &text
	return f
}

func (f Finding) snippetText() string {
	if f.Snippet == nil {
		return ""
	}
	return *f.Snippet
}

// key identifies a finding when looking for duplicates.
func (f Finding) key() string {
	snippet := "-"
	if f.Snippet != nil {
		snippet = "+" + *f.Snippet
	}
	return strings.Join([]string{
		f.Severity.label(), f.Rule, f.Path, f.Message, itoa(f.Line), snippet, strings.Join(f.Refs, "\x01"),
	}, "\x00")
}

func sortFindings(findings []Finding) {
	slices.SortStableFunc(findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(b.Severity, a.Severity),
			cmp.Compare(min(len(a.Refs), 1), min(len(b.Refs), 1)),
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Rule, b.Rule),
		)
	})
}

const snippetMax = 160

// makeSnippet trims a line of scanned text for display.
func makeSnippet(text string) string {
	text = strip(text)
	if utf8.RuneCountInString(text) > snippetMax {
		return head(text, snippetMax-3) + "..."
	}
	return text
}
