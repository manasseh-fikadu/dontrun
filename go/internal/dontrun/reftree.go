package dontrun

import (
	"errors"
	"strings"

	"golang.org/x/text/unicode/norm"
)

const (
	maxTreeDepth = 100
	gitlink      = 0o160000
)

// refTree is the files of a git commit, read straight from .git, with paths
// under a prefix (the repo's folder in the scan).
type refTree struct {
	listing
	reader *objectReader
	limits Limits
	blobs  map[string]string
	treeID string
	// truncated is set when reads stopped at the total size limit; the scanner
	// reports it once.
	truncated bool
}

func newRefTree(reader *objectReader, commit, prefix string, limits Limits) (*refTree, error) {
	treeID, err := reader.commitTree(commit)
	if err != nil {
		return nil, err
	}
	t := &refTree{reader: reader, limits: limits, blobs: map[string]string{}, treeID: treeID}
	return t, t.walk(prefix)
}

func (t *refTree) walk(prefix string) error {
	type folder struct {
		sha, path string
		depth     int
	}
	stack := []folder{{t.treeID, prefix, 0}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f.depth > maxTreeDepth {
			t.issue(Warning, "git-tree-too-deep", f.path, "not scanned")
			continue
		}
		items, err := t.reader.treeItems(f.sha)
		if err != nil {
			if f.depth == 0 || errors.Is(err, errBudget) {
				return err
			}
			t.unreadable(f.path, err.Error())
			continue
		}
		for _, item := range items {
			name := decode(item.name)
			path := f.path + name
			if unsafeName(name) {
				t.issue(Critical, "git-tree-unsafe-path", path, "the commit holds a path that git "+
					"refuses to check out on current versions; older ones write it into .git or "+
					"outside the project")
				continue
			}
			switch kind := item.mode & 0o170000; {
			case kind == 0o040000:
				stack = append(stack, folder{item.sha, path + "/", f.depth + 1})
			case item.mode == gitlink:
				// A submodule commit; its files aren't in this repo.
			case len(t.files.list) >= t.limits.maxEntries:
				t.issue(Warning, "git-tree-too-many-entries", path,
					"stopped here: the commit has more files than the entry limit")
				return nil
			case kind == 0o120000:
				if target, ok := t.blob(path, item.sha, 4096); ok {
					t.files.add(symlink(path, decode(target)))
				}
			default:
				t.blobs[path] = item.sha
				t.files.add(Entry{path: path, size: -1})
			}
		}
	}
	return nil
}

func (t *refTree) blob(path, sha string, limit int64) ([]byte, bool) {
	if t.truncated {
		return nil, false
	}
	obj, err := t.reader.get(sha)
	switch {
	case errors.Is(err, errBudget):
		t.truncated = true
	case err != nil:
		t.unreadable(path, err.Error())
	case obj.kind != objBlob:
		t.unreadable(path, "not a blob")
	case int64(len(obj.data)) > limit:
		t.issue(Warning, "file-too-large", path, "not scanned: over the limit")
	default:
		return obj.data, true
	}
	return nil, false
}

func (t *refTree) read(path string) ([]byte, bool) {
	sha, ok := t.blobs[path]
	if !ok {
		return nil, false
	}
	return t.blob(path, sha, t.limits.maxFileSize)
}

// unsafeName reports names git refuses on checkout: ".", "..", and ".git" in
// its disguises.
//
// NTFS ignores trailing dots and spaces and knows the 8.3 name GIT~1. HFS+
// ignores some invisible characters. Each of these was a real git CVE.
func unsafeName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return true
	}
	folded := strings.Map(func(r rune) rune {
		if r >= 0x200b && r <= 0x200f || r == 0xfeff || r == 0x202a || r == 0x202e {
			return -1
		}
		return r
	}, norm.NFC.String(name))
	folded = strings.TrimRight(strings.ToLower(folded), ". ")
	return folded == ".git" || folded == "git~1" || strings.HasPrefix(folded, ".git:")
}
