// Package dontrun reports every place in a folder or zip where code could run
// on its own. It's a straight port of the Python version in src/dontrun, module
// by module.
package dontrun

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"
)

const mib = 1024 * 1024

// Entry is a file or symlink in a tree. Directories aren't listed.
type Entry struct {
	path string
	// size is -1 when it's unknown until read (git trees).
	size int64
	// link is where a symlink points; nil for files.
	link *string
}

func (e Entry) isFile() bool { return e.link == nil }

// Limits bound how much dontrun reads.
type Limits struct {
	maxFileSize, maxTotalSize int64
	maxEntries                int
	maxRatio                  float64
}

func defaultLimits() Limits {
	return Limits{50 * mib, 500 * mib, 100_000, 100}
}

// Entries is every readable file and symlink, in the order they were listed.
type Entries struct {
	list  []Entry
	index map[string]int
}

func (e *Entries) add(entry Entry) {
	if at, ok := e.index[entry.path]; ok {
		e.list[at] = entry
		return
	}
	if e.index == nil {
		e.index = map[string]int{}
	}
	e.index[entry.path] = len(e.list)
	e.list = append(e.list, entry)
}

func (e *Entries) get(path string) (Entry, bool) {
	at, ok := e.index[path]
	if !ok {
		return Entry{}, false
	}
	return e.list[at], true
}

func (e *Entries) has(path string) bool {
	_, ok := e.index[path]
	return ok
}

// Tree is a read-only view of a folder, a zip or a git commit, so every check
// sees the same interface. Nothing here extracts, executes or follows links.
// Problems found while listing become findings instead of errors, so one bad
// entry doesn't stop the scan.
type Tree interface {
	// entries are keyed by relative / path.
	entries() *Entries
	// issues are findings about the tree itself, collected while listing and reading.
	issues() []Finding
	// read is a file's bytes. It reports false, and records an issue, if the
	// file is unreadable.
	read(path string) ([]byte, bool)
}

func readText(tree Tree, path string) (string, bool) {
	data, ok := tree.read(path)
	return decode(data), ok
}

// listing is what every Tree collects.
type listing struct {
	files Entries
	found []Finding
}

func (l *listing) entries() *Entries { return &l.files }
func (l *listing) issues() []Finding { return l.found }

func (l *listing) issue(severity Severity, rule, path, message string) {
	l.found = append(l.found, newFinding(severity, rule, path, message))
}

func (l *listing) tooLarge(path string, size int64) {
	l.issue(Warning, "file-too-large", path,
		fmt.Sprintf("not scanned: %d bytes is over the per-file limit", size))
}

func (l *listing) unreadable(path, why string) {
	l.issue(Warning, "unreadable", path, "not scanned: "+why)
}

// escapesRoot reports whether a symlink at entryPath pointing at target leaves the tree.
func escapesRoot(entryPath, target string) bool {
	target = strings.ReplaceAll(target, `\`, "/")
	if strings.HasPrefix(target, "/") || hasDrive(target) {
		return true
	}
	depth := strings.Count(entryPath, "/")
	for part := range strings.SplitSeq(target, "/") {
		switch part {
		case "..":
			depth--
			if depth < 0 {
				return true
			}
		case "", ".":
		default:
			depth++
		}
	}
	return false
}

func hasDrive(path string) bool {
	r, size := utf8.DecodeRuneInString(path)
	return unicode.IsLetter(r) && strings.HasPrefix(path[size:], ":")
}

// dirTree is a folder on disk. Symlinks are listed, never followed.
type dirTree struct {
	listing
	root   string
	limits Limits
	// oddNames are the real locations of files whose names aren't valid UTF-8.
	oddNames map[string]string
}

func newDirTree(root string, limits Limits) *dirTree {
	t := &dirTree{root: root, limits: limits, oddNames: map[string]string{}}
	t.walk(root, "")
	return t
}

func (t *dirTree) walk(folder, prefix string) {
	children, err := os.ReadDir(folder)
	if err != nil {
		at := prefix
		if at == "" {
			at = "."
		}
		t.unreadable(at, osError(err, folder))
		return
	}
	for _, child := range children {
		path := prefix + decode([]byte(child.Name()))
		full := filepath.Join(folder, child.Name())
		// Doesn't follow symlinks.
		info, err := child.Info()
		if err != nil {
			continue
		}
		switch mode := info.Mode(); {
		case mode&fs.ModeSymlink != 0:
			target, err := os.Readlink(full)
			if err != nil {
				continue
			}
			target = decode([]byte(target))
			if runtime.GOOS == "windows" {
				target = strings.ReplaceAll(target, `\`, "/")
			}
			t.files.add(symlink(path, target))
		case mode.IsDir():
			t.walk(full, path+"/")
		case mode.IsRegular():
			if info.Size() > t.limits.maxFileSize {
				t.tooLarge(path, info.Size())
				continue
			}
			if !utf8.ValidString(child.Name()) || !utf8.ValidString(folder) {
				t.oddNames[path] = full
			}
			t.files.add(Entry{path: path, size: info.Size()})
		}
		// Sockets, fifos and devices are skipped: reading a fifo would hang.
	}
}

func symlink(path, target string) Entry {
	return Entry{path: path, size: int64(utf8.RuneCountInString(target)), link: &target}
}

func (t *dirTree) read(path string) ([]byte, bool) {
	entry, ok := t.files.get(path)
	if !ok || !entry.isFile() {
		return nil, false
	}
	full, ok := t.oddNames[path]
	if !ok {
		full = filepath.Join(t.root, path)
	}
	data, err := readNoFollow(full, t.limits.maxFileSize+1)
	if err != nil {
		t.unreadable(path, osError(err, full))
		return nil, false
	}
	if int64(len(data)) > t.limits.maxFileSize {
		t.issue(Warning, "file-too-large", path, "not scanned: grew past the limit")
		return nil, false
	}
	return data, true
}

func readNoFollow(path string, limit int64) ([]byte, error) {
	// If the file was swapped for a symlink after listing, fail instead of
	// reading wherever it now points.
	file, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close() //nolint:errcheck // only read from
	return io.ReadAll(io.LimitReader(file, limit))
}

// openTree opens a folder or zip, or says why it's neither.
func openTree(target string, limits Limits) (Tree, error) {
	if info, err := os.Lstat(target); err == nil && info.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a symlink; pass the real path", target)
	}
	info, err := os.Stat(target)
	if err == nil && info.IsDir() {
		return newDirTree(target, limits), nil
	}
	if err == nil && info.Mode().IsRegular() {
		// The process ends after the scan, so this is never closed.
		file, err := os.Open(target)
		if err != nil {
			return nil, err
		}
		tree, err := newZipTree(file, info.Size(), limits)
		if err != nil {
			return nil, fmt.Errorf("%s is not a folder or a zip file", target)
		}
		return tree, nil
	}
	return nil, fmt.Errorf("%s does not exist", target)
}
