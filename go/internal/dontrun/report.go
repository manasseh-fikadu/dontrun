package dontrun

import (
	"fmt"
	"strings"
)

// Version matches the Python package.
const Version = "0.3.0"

const maxRefsShown = 5

// safe escapes every non-printable character, keeping plain spaces.
//
// Paths and snippets come from the scanned files. Without this, a hostile file
// could hide a line or rewrite the terminal with escape codes.
func safe(text string) string {
	var out strings.Builder
	for _, r := range text {
		if isPrintable(r) {
			out.WriteRune(r)
		} else {
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return out.String()
}

func exitCode(findings []Finding) int {
	code := 0
	for _, f := range findings {
		code = max(code, int(f.Severity))
	}
	return code
}

func count(findings []Finding, severity Severity) int {
	n := 0
	for _, f := range findings {
		if f.Severity == severity {
			n++
		}
	}
	return n
}

// orNull is nil, which prints as null, for a zero value.
func orNull[T comparable](value T) any {
	var zero T
	if value == zero {
		return nil
	}
	return value
}

func toJSON(target string, findings []Finding, refsScanned []string) string {
	rows := []any{}
	for _, f := range findings {
		var snippet any
		if f.Snippet != nil {
			snippet = *f.Snippet
		}
		rows = append(rows, object(
			"severity", f.Severity.label(),
			"rule_id", f.Rule,
			"path", f.Path,
			"line", orNull(f.Line),
			"message", f.Message,
			"snippet", snippet,
			"refs", f.Refs,
		))
	}
	return dumps(object(
		"schema_version", 1,
		"tool", "dontrun",
		"version", Version,
		"target", target,
		"summary", object("warning", count(findings, Warning), "critical", count(findings, Critical)),
		"refs_scanned", refsScanned,
		"findings", rows,
	))
}

// shownRefs is the first few refs, and how many more there are.
func shownRefs(refs []string) string {
	if more := len(refs) - maxRefsShown; more > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(refs[:maxRefsShown], ", "), more)
	}
	return strings.Join(refs, ", ")
}

func toText(target string, findings []Finding, color bool, refsScanned []string) string {
	paint := func(code, text string) string {
		if color {
			return code + text + "\x1b[0m"
		}
		return text
	}
	var out []string
	for _, f := range findings {
		label := paint("\x1b[33m", "WARNING ")
		if f.Severity == Critical {
			label = paint("\x1b[1;31m", "CRITICAL")
		}
		line := ""
		if f.Line > 0 {
			line = ":" + itoa(f.Line)
		}
		out = append(out, fmt.Sprintf("%s  %s%s  [%s]", label, safe(f.Path), line, f.Rule))
		out = append(out, "          "+safe(f.Message))
		if snippet := f.snippetText(); snippet != "" {
			out = append(out, paint("\x1b[2m", "          > "+safe(snippet)))
		}
		if len(f.Refs) > 0 {
			out = append(out, "          only on "+safe(shownRefs(f.Refs))+"; checking it out brings this in")
		}
		out = append(out, "")
	}
	if len(refsScanned) > 0 {
		out = append(out, fmt.Sprintf(
			"Also scanned %d branches and tags without checking them out.", len(refsScanned)))
	}
	target = safe(target)
	critical, warnings := count(findings, Critical), plural(count(findings, Warning), "warning")
	switch {
	case len(findings) == 0:
		out = append(out, target+": nothing found that runs on its own.")
	case critical > 0:
		out = append(out, fmt.Sprintf("%s: %d critical, %s. Don't open, install, test or commit in "+
			"this project until you've read each finding.", target, critical, warnings))
	default:
		out = append(out, fmt.Sprintf("%s: %s, no critical findings.", target, warnings))
	}
	return strings.Join(out, "\n")
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
