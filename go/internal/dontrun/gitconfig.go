package dontrun

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Git config parsing, following dulwich's ConfigFile, which the Python version
// uses. The error texts match, since a finding quotes them.

const maxIncludeDepth = 10

// ConfigSection is one [name] or [name "subsection"], with its settings in
// file order and repeated keys kept.
type ConfigSection struct {
	name  []string
	items []ConfigItem
}

type ConfigItem struct{ key, value []byte }

type ConfigFile struct{ sections []*ConfigSection }

type includes struct {
	dir   string
	seen  []string
	depth int
}

// parseConfig parses config text from a scanned project.
func parseConfig(text string) (*ConfigFile, error) { return readConfig([]byte(text), nil) }

// configFromPath reads one of the user's own config files, following include.path.
func configFromPath(path string) (*ConfigFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return readConfig(data, &includes{dir: filepath.Dir(path)})
}

// get is the last value of a key.
func (c *ConfigFile) get(section, key string) ([]byte, bool) {
	for _, item := range slices.Backward(c.section([]string{section}).items) {
		if strings.EqualFold(string(item.key), key) {
			return item.value, true
		}
	}
	return nil, false
}

func (c *ConfigFile) section(name []string) *ConfigSection {
	for _, s := range c.sections {
		if strings.EqualFold(s.name[0], name[0]) && slices.Equal(s.name[1:], name[1:]) {
			return s
		}
	}
	s := &ConfigSection{name: name}
	c.sections = append(c.sections, s)
	return s
}

const asciiSpace = " \t\n\r\v\f"

func readConfig(data []byte, inc *includes) (*ConfigFile, error) {
	out := &ConfigFile{}
	var section *ConfigSection
	var key, value []byte
	continuing := false
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	for line := range bytes.Lines(data) {
		line = bytes.TrimLeft(line, asciiSpace)
		if continuing {
			more, again := continued(line)
			value = append(value, more...)
			if again {
				continue
			}
			continuing = false
		} else {
			if bytes.HasPrefix(line, []byte("[")) {
				name, rest, err := parseHeader(line)
				if err != nil {
					return nil, err
				}
				section = out.section(name)
				line = rest
			}
			if len(bytes.Trim(stripComments(line), asciiSpace)) == 0 {
				continue
			}
			if section == nil {
				return nil, fmt.Errorf("setting %s without section", reprBytes(line))
			}
			var ok bool
			key, value, ok = bytes.Cut(line, []byte("="))
			if !ok {
				value = []byte("true")
			}
			key = bytes.Trim(key, asciiSpace)
			if !isName(key, "-") {
				return nil, fmt.Errorf("invalid variable name %s", reprBytes(key))
			}
			value, continuing = continued(value)
			value = slices.Clone(value)
			if continuing {
				continue
			}
		}
		parsed, err := parseConfigString(value)
		if err != nil {
			return nil, err
		}
		section.items = append(section.items, ConfigItem{key, parsed})
		// includeIf conditions depend on a repo, and there is none here.
		if inc != nil && strings.EqualFold(section.name[0], "include") && string(key) == "path" {
			if err := out.include(string(parsed), inc); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (c *ConfigFile) include(value string, inc *includes) error {
	path := expandUser(value)
	if !filepath.IsAbs(path) {
		path = filepath.Join(inc.dir, path)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || slices.Contains(inc.seen, real) {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	inc.seen = append(inc.seen, real)
	if inc.depth >= maxIncludeDepth {
		return fmt.Errorf("Maximum include depth (%d) exceeded", maxIncludeDepth) //nolint:staticcheck // dulwich's text
	}
	other, err := readConfig(data, &includes{filepath.Dir(path), slices.Clone(inc.seen), inc.depth + 1})
	if err != nil {
		return err
	}
	for _, s := range other.sections {
		target := c.section(s.name)
		target.items = append(target.items, s.items...)
	}
	return nil
}

func expandUser(path string) string {
	home := os.Getenv("HOME")
	if home != "" && (path == "~" || strings.HasPrefix(path, "~/")) {
		return filepath.Join(home, path[1:])
	}
	return path
}

// continued reports whether the setting goes on in the next line, and gives
// the value without its \ and newline if so.
func continued(value []byte) ([]byte, bool) {
	body, ok := bytes.CutSuffix(value, []byte("\n"))
	if !ok {
		return value, false
	}
	if cut, ok := bytes.CutSuffix(body, []byte("\r")); ok && bytes.HasSuffix(cut, []byte(`\`)) {
		body = cut
	}
	slashes := len(body) - len(bytes.TrimRight(body, `\`))
	if slashes%2 == 0 {
		return value, false
	}
	return body[:len(body)-1], true
}

func stripComments(line []byte) []byte {
	quoted := false
	for i, b := range line {
		if b == '"' {
			quoted = !quoted
		} else if !quoted && (b == '#' || b == ';') {
			return line[:i]
		}
	}
	return line
}

func parseHeader(line []byte) ([]string, []byte, error) {
	line = bytes.TrimRight(stripComments(line), asciiSpace)
	quoted, escaped, end := false, false, -1
	for i, b := range line {
		if escaped {
			escaped = false
			continue
		}
		if b == '"' {
			quoted = !quoted
		} else if b == '\\' {
			escaped = true
		} else if b == ']' && !quoted {
			end = i
			break
		}
	}
	if end < 0 {
		return nil, nil, errors.New("expected trailing ]")
	}
	rest := line[end+1:]
	name, sub, hasSub := bytes.Cut(line[1:end], []byte(" "))
	if !hasSub {
		if !isName(name, "-.") {
			return nil, nil, fmt.Errorf("invalid section name %s", reprBytes(name))
		}
		return strings.SplitN(string(name), ".", 2), rest, nil
	}
	if !isQuoted(sub) {
		if string(name) != "includeIf" {
			return nil, nil, fmt.Errorf("Invalid subsection %s", reprBytes(sub)) //nolint:staticcheck // dulwich's text
		}
		sub = bytes.Trim(sub, asciiSpace)
	}
	if isQuoted(sub) {
		sub = unescapeSubsection(sub[1:max(1, len(sub)-1)])
	}
	if !isName(name, "-.") {
		return nil, nil, fmt.Errorf("invalid section name %s", reprBytes(name))
	}
	return []string{string(name), string(sub)}, rest, nil
}

func isQuoted(s []byte) bool {
	return len(s) > 0 && s[0] == '"' && s[len(s)-1] == '"'
}

func isName(name []byte, extra string) bool {
	for _, b := range name {
		isAlnum := b >= '0' && b <= '9' || b|0x20 >= 'a' && b|0x20 <= 'z'
		if !isAlnum && strings.IndexByte(extra, b) < 0 {
			return false
		}
	}
	return true
}

func unescapeSubsection(name []byte) []byte {
	var out []byte
	for i := 0; i < len(name); i++ {
		if name[i] == '\\' && i+1 < len(name) {
			i++
		}
		out = append(out, name[i])
	}
	return out
}

func parseConfigString(value []byte) ([]byte, error) {
	value = bytes.Trim(value, asciiSpace)
	var out, spaces []byte
	quoted := false
	flush := func(b ...byte) {
		out = append(append(out, spaces...), b...)
		spaces = nil
	}
loop:
	for i := 0; i < len(value); i++ {
		b := value[i]
		switch {
		case b == '\\':
			next := byte(0)
			if i+1 < len(value) {
				next = value[i+1]
			}
			i++
			switch next {
			case '\\', '"':
				flush(next)
			case 'n':
				flush('\n')
			case 't':
				flush('\t')
			case 'b':
				flush('\b')
			default:
				// Not an escape: keep the backslash and read the next byte as usual.
				flush('\\')
				i--
			}
		case b == '"':
			quoted = !quoted
		case !quoted && (b == '#' || b == ';'):
			break loop
		case !quoted && (b == ' ' || b == '\t'):
			spaces = append(spaces, b)
		case quoted && (b == ' ' || b == '\t'):
			out = append(out, b)
		default:
			flush(b)
		}
	}
	if quoted {
		return nil, errors.New("missing end quote")
	}
	return out, nil
}

func reprBytes(data []byte) string {
	quote := byte('\'')
	if bytes.IndexByte(data, '\'') >= 0 && bytes.IndexByte(data, '"') < 0 {
		quote = '"'
	}
	var out strings.Builder
	out.WriteByte('b')
	out.WriteByte(quote)
	for _, b := range data {
		switch {
		case b == '\\' || b == quote:
			out.WriteByte('\\')
			out.WriteByte(b)
		case b == '\n':
			out.WriteString(`\n`)
		case b == '\r':
			out.WriteString(`\r`)
		case b == '\t':
			out.WriteString(`\t`)
		case b >= ' ' && b <= '~':
			out.WriteByte(b)
		default:
			fmt.Fprintf(&out, `\x%02x`, b)
		}
	}
	out.WriteByte(quote)
	return out.String()
}
