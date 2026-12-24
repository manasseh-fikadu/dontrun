package dontrun

import (
	"encoding/base64"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// The behavior tests are the Python ones in tests/, run against this binary by
// bench/parity.py. These cover the parts Python gets from its standard library.

func TestJSON(t *testing.T) {
	for text, want := range map[string]string{
		`["\ud800x"]`:       "\ufffdx",
		`["\ud83d\ude00"]`:  "😀",
		`["\\ud800"]`:       `\ud800`,
		`["NaN", NaN, 1e9]`: "NaN",
	} {
		value, ok := parseJSON(text)
		if list := asList(value); !ok || list[0] != want {
			t.Errorf("parseJSON(%s) = %v, %v", text, value, ok)
		}
	}
	for depth, want := range map[int]bool{500: true, 100_000: false} {
		if _, ok := parseJSON(strings.Repeat("[", depth) + strings.Repeat("]", depth)); ok != want {
			t.Errorf("%d levels parsed: %v", depth, ok)
		}
	}
	value, _ := parseJSONC("{ // note\n \"a\": \"//x,}\", /* b */ \"b\": [1, 2,], }")
	if got := dumpsLine(value); got != `{"a": "//x,}", "b": [1, 2]}` {
		t.Errorf("parseJSONC gave %s", got)
	}
}

func TestDeltas(t *testing.T) {
	// Copy bytes 0..4, then insert "!!".
	got, err := applyDelta([]byte("hello"), []byte{5, 6, 0x90, 4, 2, '!', '!'}, 100)
	if err != nil || string(got) != "hell!!" {
		t.Errorf("applyDelta = %q, %v", got, err)
	}
	for _, delta := range [][]byte{
		{}, {2, 1}, {1, 0xff, 0xff, 0xff, 0xff, 0x7f}, {1, 1, 0x91, 5, 1}, {1, 1, 2, 'a', 'b'}, {1, 1, 0},
	} {
		if _, err := applyDelta([]byte("x"), delta, mib); err == nil {
			t.Errorf("applyDelta accepted %v", delta)
		}
	}
}

func TestVersions(t *testing.T) {
	order := []string{
		"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.2.0",
		"10.0.0", "99999999999999999999999.0.0",
	}
	for i := range len(order) - 1 {
		a, _ := parseVersion(order[i])
		b, _ := parseVersion(order[i+1])
		if a.compare(b) >= 0 {
			t.Errorf("%s doesn't sort before %s", order[i], order[i+1])
		}
	}
	if _, ok := parseVersion("1.0"); ok {
		t.Error("1.0 parsed")
	}
	for _, c := range []struct {
		version, spec string
		want          bool
	}{
		{"1.0.4", ">= 1.0.0, < 1.0.5", true},
		{"1.0.5", ">= 1.0.0, < 1.0.5", false},
		{"1.2.3", "= 1.2.3", true},
		{"1.2.3", "~ 1.2.3", false},
		{"1.2.3", "", false},
	} {
		if v, _ := parseVersion(c.version); inRange(v, c.spec) != c.want {
			t.Errorf("inRange(%s, %q) = %v", c.version, c.spec, !c.want)
		}
	}
	if n := len(advisories()); n < 100_000 {
		t.Errorf("the bundled list has %d packages", n)
	}
}

func TestGlobalAddresses(t *testing.T) {
	for address, want := range map[string]bool{
		"8.8.8.8": true, "192.0.0.9": true, "192.0.0.8": false, "100.64.0.1": false, "100.128.0.1": true,
		"172.32.0.1": true, "224.0.0.1": true, "255.255.255.255": false,
	} {
		if isGlobal(netip.MustParseAddr(address)) != want {
			t.Errorf("isGlobal(%s) = %v", address, !want)
		}
	}
}

func TestBase64(t *testing.T) {
	for blob, want := range map[string]string{
		"aGk": "hi", "aGk=": "hi", "aGkhIA=": "hi! ",
		"aGl": "hi", // nonzero trailing bits
	} {
		if got, ok := b64decode(blob); !ok || string(got) != want {
			t.Errorf("b64decode(%s) = %q, %v", blob, got, ok)
		}
	}
	for _, blob := range []string{"aGkhI", "aGkh="} {
		if _, ok := b64decode(blob); ok {
			t.Errorf("b64decode accepted %s", blob)
		}
	}
	code := base64.StdEncoding.EncodeToString([]byte("require('child_process')   "))
	if got := encodedCode(code); got != "base64" {
		t.Errorf("encodedCode = %q", got)
	}
}

func TestMP4(t *testing.T) {
	for data, want := range map[string]bool{
		"\x00\x00\x00\x08ftyp": true, "\x00\x00\x00\x09ftyp": false, "const a = 1": false, "\x00\x00": false,
	} {
		if isMP4([]byte(data)) != want {
			t.Errorf("isMP4(%q) = %v", data, !want)
		}
	}
}

func TestPythonStrings(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{
		{"tests/*", "tests/a/b.py", true}, {"tests/*", "src/tests/a", false}, {"*.py", "a/b.py", true},
		{"a*b*c", "aXbXbc", true}, {"a?c", "abc", true}, {"a[!b]c", "abc", false}, {"a[0-9]c", "a5c", true},
		{"a[]]c", "a]c", true}, {"a[c", "a[c", true}, {"", "", true}, {"*", "", true},
	} {
		if fnmatch(c.name, c.pattern) != c.want {
			t.Errorf("fnmatch(%q, %q) = %v", c.name, c.pattern, !c.want)
		}
	}
	if got := splitlines("a\r\nb\x0cc\n"); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Errorf("splitlines = %q", got)
	}
	if got := repr("it's\u202e\n"); got != `"it's\u202e\n"` {
		t.Errorf("repr = %s", got)
	}
	for path, want := range map[string]string{"./a//b/": "a/b", "./": ".", "//x/.": "/x"} {
		if got := pathStr(path); got != want {
			t.Errorf("pathStr(%s) = %s", path, got)
		}
	}
}

func TestBuilderCmdclass(t *testing.T) {
	const head = "from setuptools import setup\nfrom torch.utils.cpp_extension import BuildExtension\n"
	for body, want := range map[string]string{
		"setup(cmdclass={'build_ext': BuildExtension})\n":                               "BuildExtension",
		"setup(cmdclass={'build_ext': BuildExtension.with_options(use_ninja=False)})\n": "BuildExtension",
		"c = {}\nc['build_ext'] = (BuildExtension)\nsetup(cmdclass=c)\n":                "BuildExtension",
		"class X: ...\nsetup(cmdclass={'build_ext': X})\n":                              "",
		"BuildExtension = object\nsetup(cmdclass={'build_ext': BuildExtension})\n":      "",
		"BuildExtension.run = f\nsetup(cmdclass={'build_ext': BuildExtension})\n":       "",
		"with open(f) as BuildExtension: pass\nsetup(cmdclass={'a': BuildExtension})\n": "",
		"c = {'a': BuildExtension}\nc.update(x)\nsetup(cmdclass=c)\n":                   "",
		"setup(cmdclass={'a': BuildExtension, **more})\n":                               "",
		"setup(cmdclass=commands())\n":                                                  "",
		"print 'python 2'\nsetup(cmdclass={'build_ext': BuildExtension})\n":             "",
		"setup(cmdclass={'build_ext': BuildExtension}\n":                                "",
	} {
		if got := builderCmdclass(head + body); got != want {
			t.Errorf("builderCmdclass(%q) = %q, want %q", body, got, want)
		}
	}
}
