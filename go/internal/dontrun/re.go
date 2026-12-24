package dontrun

import (
	"iter"
	"regexp"
	"strings"
	"sync"

	"github.com/dlclark/regexp2/v2"
)

// Re is a Python pattern. Go's regexp package runs it, or regexp2 when it has
// a lookaround or a backreference, which regexp doesn't support.
type Re struct {
	compile func() (*regexp.Regexp, *regexp2.Regexp)
}

// Match is one match, with its position in bytes. Groups that took no part in
// the match are nil.
type Match struct {
	start, end int
	text       string
	groups     []*string
}

// group is the text of a group, or "" if it took no part.
func (m *Match) group(n int) string {
	if m.groups[n] == nil {
		return ""
	}
	return *m.groups[n]
}

var needsBacktracking = regexp.MustCompile(`\(\?<?[=!]|\\[1-9]`)

// newRe takes flags as inline flag letters: i for IGNORECASE, m for MULTILINE,
// s for DOTALL. The pattern is compiled on first use.
func newRe(pattern, flags string) *Re {
	if flags != "" {
		flags = "(?" + flags + ")"
	}
	return &Re{sync.OnceValues(func() (*regexp.Regexp, *regexp2.Regexp) {
		if needsBacktracking.MatchString(pattern) {
			return nil, regexp2.MustCompile(flags + pattern)
		}
		return regexp.MustCompile(flags + unicodeClasses(pattern)), nil
	})}
}

// matchRe is for patterns used with re.match.
func matchRe(pattern, flags string) *Re { return newRe(`\A(?:`+pattern+`)`, flags) }

// fullRe is for patterns used with re.fullmatch.
func fullRe(pattern, flags string) *Re { return newRe(`\A(?:`+pattern+`)\z`, flags) }

// unicodeClasses makes \s, \w and \d cover Unicode as in Python. In Go they are
// ASCII only. \b stays ASCII, so it can match next to a non-ASCII letter.
func unicodeClasses(pattern string) string {
	const (
		space = `\t-\r\x1c-\x20\x{85}\p{Z}`
		word  = `\p{L}\p{N}_`
		digit = `\p{Nd}`
	)
	var out strings.Builder
	inClass := false
	class := func(set string) {
		if inClass {
			out.WriteString(set)
		} else {
			out.WriteString("[" + set + "]")
		}
	}
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if c == '[' && !inClass {
			inClass = true
		} else if c == ']' {
			inClass = false
		}
		if c != '\\' {
			out.WriteByte(c)
			continue
		}
		i++
		switch pattern[i] {
		case 's':
			class(space)
		case 'w':
			class(word)
		case 'd':
			class(digit)
		case 'S':
			if inClass {
				panic(`\S in a class: ` + pattern)
			}
			out.WriteString("[^" + space + "]")
		case 'u':
			out.WriteString(`\x{` + pattern[i+1:i+5] + `}`)
			i += 4
		default:
			out.WriteString(pattern[i-1 : i+1])
		}
	}
	return out.String()
}

func quoteMeta(s string) string { return regexp.QuoteMeta(s) }

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func (r *Re) matches(s string) bool {
	std, alt := r.compile()
	if std != nil {
		return std.MatchString(s)
	}
	return must(alt.MatchString(s))
}

// find is the first match, or nil.
func (r *Re) find(s string) *Match {
	std, alt := r.compile()
	if std != nil {
		if at := std.FindStringSubmatchIndex(s); at != nil {
			return stdMatch(s, at)
		}
		return nil
	}
	if m := must(alt.FindStringMatch(s)); m != nil {
		return altMatch(m)
	}
	return nil
}

func (r *Re) all(s string) iter.Seq[*Match] {
	std, alt := r.compile()
	return func(yield func(*Match) bool) {
		if std != nil {
			for _, at := range std.FindAllStringSubmatchIndex(s, -1) {
				if !yield(stdMatch(s, at)) {
					return
				}
			}
			return
		}
		for m := must(alt.FindStringMatch(s)); m != nil; m = must(alt.FindNextMatch(m)) {
			if !yield(altMatch(m)) {
				return
			}
		}
	}
}

func (r *Re) replaceAll(s, with string) string {
	std, alt := r.compile()
	if std != nil {
		return std.ReplaceAllString(s, with)
	}
	return must(alt.Replace(s, with, -1, -1))
}

func stdMatch(s string, at []int) *Match {
	m := &Match{start: at[0], end: at[1], text: s[at[0]:at[1]], groups: make([]*string, len(at)/2)}
	for i := range m.groups {
		if at[2*i] >= 0 {
			text := s[at[2*i]:at[2*i+1]]
			m.groups[i] = &text
		}
	}
	return m
}

func altMatch(found *regexp2.Match) *Match {
	start, size := found.ByteRange()
	m := &Match{start: start, end: start + size, text: found.String()}
	for _, g := range found.Groups() {
		var text *string
		if len(g.Captures) > 0 {
			s := g.String()
			text = &s
		}
		m.groups = append(m.groups, text)
	}
	return m
}
