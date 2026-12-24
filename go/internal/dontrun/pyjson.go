package dontrun

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/BurntSushi/toml"
)

// Object is a JSON object or TOML table that keeps the order of its keys.
// Values are nil, bool, json.Number, string, []any or *Object.
type Object struct {
	keys   []string
	values map[string]any
}

var emptyObject = &Object{}

// object makes an Object from keys and values in turn.
func object(pairs ...any) *Object {
	o := &Object{}
	for i := 0; i < len(pairs); i += 2 {
		o.set(pairs[i].(string), pairs[i+1])
	}
	return o
}

func (o *Object) set(key string, value any) {
	if o.values == nil {
		o.values = map[string]any{}
	}
	if _, ok := o.values[key]; !ok {
		o.keys = append(o.keys, key)
	}
	o.values[key] = value
}

func (o *Object) get(key string) any { return o.values[key] }

func (o *Object) has(key string) bool {
	_, ok := o.values[key]
	return ok
}

func (o *Object) all(yield func(string, any) bool) {
	for _, key := range o.keys {
		if !yield(key, o.values[key]) {
			return
		}
	}
}

// maxDepth is close to where Python's parser gives up, at its recursion limit
// of 1000.
const maxDepth = 900

// parseJSON reports false if Python's parser would refuse the text.
func parseJSON(text string) (any, bool) {
	dec := json.NewDecoder(strings.NewReader(replaceNaN(text)))
	dec.UseNumber()
	value, ok := parseValue(dec, 0)
	if !ok {
		return nil, false
	}
	_, err := dec.Token()
	return value, err == io.EOF
}

func parseValue(dec *json.Decoder, depth int) (any, bool) {
	token, err := dec.Token()
	if err != nil || depth > maxDepth {
		return nil, false
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return token, true
	}
	if delim == '[' {
		list := []any{}
		for dec.More() {
			value, ok := parseValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			list = append(list, value)
		}
		_, err := dec.Token()
		return list, err == nil
	}
	out := &Object{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, false
		}
		value, ok := parseValue(dec, depth+1)
		if !ok {
			return nil, false
		}
		out.set(key.(string), value)
	}
	_, err = dec.Token()
	return out, err == nil
}

// replaceNaN swaps NaN and Infinity, which Python's parser reads as numbers
// and Go's refuses, for a number. A file could otherwise use one to hide.
func replaceNaN(text string) string {
	if !strings.Contains(text, "NaN") && !strings.Contains(text, "Infinity") {
		return text
	}
	return outsideStrings(text, func(part string) string {
		return strings.NewReplacer("NaN", "1", "Infinity", "1").Replace(part)
	})
}

// outsideStrings applies change to the parts of a JSON text between strings.
func outsideStrings(text string, change func(string) string) string {
	var out strings.Builder
	for {
		quote := strings.IndexByte(text, '"')
		if quote < 0 {
			out.WriteString(change(text))
			return out.String()
		}
		out.WriteString(change(text[:quote]))
		end := stringEnd(text, quote)
		out.WriteString(text[quote:end])
		text = text[end:]
	}
}

// parseJSONC parses JSON with comments and trailing commas as VS Code reads it.
func parseJSONC(text string) (any, bool) {
	return parseJSON(dropTrailingCommas(dropComments(text)))
}

// stringEnd is the index just past the JSON string that starts at text[i], a quote.
func stringEnd(text string, i int) int {
	j := i + 1
	for j < len(text) && text[j] != '"' {
		if text[j] == '\\' {
			j++
		}
		j++
	}
	return min(j+1, len(text))
}

func dropComments(text string) string {
	var out strings.Builder
	for i := 0; i < len(text); {
		switch {
		case text[i] == '"':
			j := stringEnd(text, i)
			out.WriteString(text[i:j])
			i = j
		case strings.HasPrefix(text[i:], "//"):
			end := strings.IndexByte(text[i:], '\n')
			if end < 0 {
				return out.String()
			}
			i += end
		case strings.HasPrefix(text[i:], "/*"):
			out.WriteByte(' ')
			end := strings.Index(text[i+2:], "*/")
			if end < 0 {
				return out.String()
			}
			i += end + 4
		default:
			out.WriteByte(text[i])
			i++
		}
	}
	return out.String()
}

func dropTrailingCommas(text string) string {
	var out strings.Builder
	for i := 0; i < len(text); {
		if text[i] == '"' {
			j := stringEnd(text, i)
			out.WriteString(text[i:j])
			i = j
			continue
		}
		if text[i] == ',' {
			next := strings.TrimLeft(text[i+1:], " \t\r\n")
			if hasAnyPrefix(next, "}", "]") {
				i++
				continue
			}
		}
		out.WriteByte(text[i])
		i++
	}
	return out.String()
}

// parseTOML parses a TOML file into the same types as JSON.
func parseTOML(text string) (*Object, bool) {
	var doc map[string]any
	meta, err := toml.Decode(text, &doc)
	if err != nil {
		return emptyObject, false
	}
	order := map[string]int{}
	for i, key := range meta.Keys() {
		path := strings.Join(key, "\x00")
		if _, ok := order[path]; !ok {
			order[path] = i
		}
	}
	return fromTOML(doc, "", order).(*Object), true
}

func fromTOML(value any, path string, order map[string]int) any {
	switch v := value.(type) {
	case map[string]any:
		out := &Object{}
		at := func(key string) int { return order[path+key] }
		keys := slices.SortedFunc(maps.Keys(v), func(a, b string) int { return at(a) - at(b) })
		for _, key := range keys {
			out.set(key, fromTOML(v[key], path+key+"\x00", order))
		}
		return out
	case []map[string]any:
		list := []any{}
		for _, item := range v {
			list = append(list, fromTOML(item, path, order))
		}
		return list
	case []any:
		list := []any{}
		for _, item := range v {
			list = append(list, fromTOML(item, path, order))
		}
		return list
	case bool, string:
		return v
	default:
		return json.Number(fmt.Sprint(v))
	}
}

// asDict is the value if it's an object, else an empty one.
func asDict(value any) *Object {
	if o, ok := value.(*Object); ok {
		return o
	}
	return emptyObject
}

func asList(value any) []any {
	list, _ := value.([]any)
	return list
}

func asStr(value any) string {
	s, _ := value.(string)
	return s
}

func truthy(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case json.Number:
		f, err := v.Float64()
		return err != nil || f != 0
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case *Object:
		return len(v.keys) > 0
	}
	return false
}

// commandText is a command given as a string, a list of args, or an object of
// named commands. It's "" when the command is missing or empty.
func commandText(value any) string {
	var parts []string
	switch v := value.(type) {
	case string:
		return v
	case []any:
		for _, item := range v {
			parts = append(parts, pyStr(item))
		}
		return strings.Join(parts, " ")
	case *Object:
		for _, item := range v.all {
			if text := commandText(item); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, " && ")
	}
	return ""
}

// pyStr is Python's str(value).
func pyStr(value any) string {
	if s, ok := value.(string); ok {
		return s
	}
	return pyRepr(value)
}

func pyRepr(value any) string {
	var parts []string
	switch v := value.(type) {
	case bool:
		if v {
			return "True"
		}
		return "False"
	case json.Number:
		return v.String()
	case string:
		return repr(v)
	case []any:
		for _, item := range v {
			parts = append(parts, pyRepr(item))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case *Object:
		for key, item := range v.all {
			parts = append(parts, repr(key)+": "+pyRepr(item))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return "None"
}

// dumps is json.dumps(value, indent=2).
func dumps(value any) string {
	var out strings.Builder
	writeJSON(&out, value, "\n")
	return out.String()
}

// dumpsLine is json.dumps(value).
func dumpsLine(value any) string {
	var out strings.Builder
	writeJSON(&out, value, "")
	return out.String()
}

// writeJSON puts items on their own lines when newline, which carries the
// current indent, isn't empty.
func writeJSON(out *strings.Builder, value any, newline string) {
	inner, comma := "", ", "
	if newline != "" {
		inner, comma = newline+"  ", ","
	}
	items := func(open, end string, count int, item func(i int)) {
		out.WriteString(open)
		for i := range count {
			if i > 0 {
				out.WriteString(comma)
			}
			out.WriteString(inner)
			item(i)
		}
		if count > 0 {
			out.WriteString(newline)
		}
		out.WriteString(end)
	}
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case string:
		out.WriteString(quoteJSON(v, true))
	case []string:
		items("[", "]", len(v), func(i int) { writeJSON(out, v[i], inner) })
	case []any:
		items("[", "]", len(v), func(i int) { writeJSON(out, v[i], inner) })
	case *Object:
		items("{", "}", len(v.keys), func(i int) {
			out.WriteString(quoteJSON(v.keys[i], true) + ": ")
			writeJSON(out, v.values[v.keys[i]], inner)
		})
	default:
		fmt.Fprint(out, v)
	}
}

func quoteJSON(s string, ascii bool) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, r := range s {
		short := strings.IndexRune("\"\\\n\r\t\b\f", r)
		switch {
		case short >= 0:
			out.WriteString(`\` + `"\nrtbf`[short:short+1])
		case r >= ' ' && (r < 0x7f || !ascii):
			out.WriteRune(r)
		case r >= 0x10000:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, high, low)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	out.WriteByte('"')
	return out.String()
}

func itoa(n int) string { return strconv.Itoa(n) }
