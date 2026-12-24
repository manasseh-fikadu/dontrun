package dontrun

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// The parts of Python's str whose behavior differs from Go's.

func isSpace(r rune) bool {
	return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f
}

func strip(s string) string  { return strings.TrimFunc(s, isSpace) }
func lstrip(s string) string { return strings.TrimLeftFunc(s, isSpace) }
func rstrip(s string) string { return strings.TrimRightFunc(s, isSpace) }

func stripQuotes(s string) string { return strings.Trim(s, `"'`) }

func startsWithSpace(s string) bool {
	r, size := utf8.DecodeRuneInString(s)
	return size > 0 && isSpace(r)
}

func splitlines(s string) []string {
	var out []string
	start := 0
	for i, r := range s {
		if i < start {
			continue // the \n of a \r\n
		}
		switch r {
		case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			out = append(out, s[start:i])
			start = i + utf8.RuneLen(r)
			if r == '\r' && strings.HasPrefix(s[start:], "\n") {
				start++
			}
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// head is the first n characters.
func head(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

func before(s, sep string) string {
	first, _, _ := strings.Cut(s, sep)
	return first
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func isPrintable(r rune) bool { return unicode.IsPrint(r) }

// repr is Python's repr(s).
func repr(s string) string {
	quote := '\''
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		quote = '"'
	}
	var out strings.Builder
	out.WriteRune(quote)
	for _, r := range s {
		switch {
		case r == '\\' || r == quote:
			out.WriteRune('\\')
			out.WriteRune(r)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case r == '\t':
			out.WriteString(`\t`)
		case isPrintable(r):
			out.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&out, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&out, `\u%04x`, r)
		default:
			fmt.Fprintf(&out, `\U%08x`, r)
		}
	}
	out.WriteRune(quote)
	return out.String()
}

// decode is data.decode("utf-8", errors="replace"): one U+FFFD for each
// longest run of bytes that starts a character but doesn't finish it.
func decode(data []byte) string {
	if utf8.Valid(data) {
		return string(data)
	}
	var out strings.Builder
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if r == utf8.RuneError && size == 1 {
			size = badSequence(data)
		}
		out.WriteRune(r)
		data = data[size:]
	}
	return out.String()
}

func badSequence(data []byte) int {
	low, high, want := byte(0x80), byte(0xbf), 0
	switch b := data[0]; {
	case b >= 0xc2 && b <= 0xdf:
		want = 1
	case b >= 0xe0 && b <= 0xef:
		want = 2
		if b == 0xe0 {
			low = 0xa0
		} else if b == 0xed {
			high = 0x9f
		}
	case b >= 0xf0 && b <= 0xf4:
		want = 3
		if b == 0xf0 {
			low = 0x90
		} else if b == 0xf4 {
			high = 0x8f
		}
	}
	n := 1
	for n <= want && n < len(data) && data[n] >= low && data[n] <= high {
		low, high = 0x80, 0xbf
		n++
	}
	return n
}

// osError is how Python prints an OSError.
func osError(err error, path string) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		text := errno.Error()
		return fmt.Sprintf("[Errno %d] %s: %s", int(errno), strings.ToUpper(text[:1])+text[1:], repr(path))
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err.Error()
	}
	return err.Error()
}

// fnmatch is fnmatch.fnmatchcase: *, ?, [seq] and [!seq], where * also matches /.
func fnmatch(name, pattern string) bool {
	n, p := []rune(name), []rune(pattern)
	i, j := 0, 0
	// Where to go on after the last * if what follows doesn't match.
	from, after := -1, 0
	for {
		if j < len(p) && p[j] == '*' {
			from, after = i, j+1
			j++
			continue
		}
		if i == len(n) && j == len(p) {
			return true
		}
		used := 0
		if i < len(n) && j < len(p) {
			used = matchOne(n[i], p[j:])
		}
		switch {
		case used > 0:
			i++
			j += used
		case from >= 0 && from < len(n):
			from++
			i, j = from, after
		default:
			return false
		}
	}
}

// matchOne is how much of the pattern matched one character, or 0.
func matchOne(c rune, pattern []rune) int {
	switch pattern[0] {
	case '?':
		return 1
	case '[':
		start := 1
		negated := len(pattern) > 1 && pattern[1] == '!'
		if negated {
			start = 2
		}
		// A ] right at the start is part of the set.
		end := start + 1
		for end < len(pattern) && pattern[end] != ']' {
			end++
		}
		if end >= len(pattern) {
			break
		}
		set := pattern[start:end]
		found := false
		for i := 0; i < len(set); i++ {
			if i+2 < len(set) && set[i+1] == '-' {
				found = found || set[i] <= c && c <= set[i+2]
				i += 2
			} else {
				found = found || set[i] == c
			}
		}
		if found != negated {
			return end + 1
		}
		return 0
	}
	if pattern[0] == c {
		return 1
	}
	return 0
}

// pathStr is str(pathlib.PurePosixPath(path)).
func pathStr(path string) string {
	parts := slices.DeleteFunc(strings.Split(path, "/"), func(p string) bool { return p == "" || p == "." })
	switch joined := strings.Join(parts, "/"); {
	case strings.HasPrefix(path, "/"):
		return "/" + joined
	case joined == "":
		return "."
	default:
		return joined
	}
}
