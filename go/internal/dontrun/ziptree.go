package dontrun

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"golang.org/x/text/encoding/charmap"
)

// A small file can compress far past any sane ratio, so the ratio limit only
// applies to entries bigger than this.
const ratioCheckMinSize = mib

// zipTree is a zip file, read in place without extracting anything.
type zipTree struct {
	listing
	limits Limits
	infos  map[string]*zip.File
}

func newZipTree(r io.ReaderAt, size int64, limits Limits) (*zipTree, error) {
	archive, err := zip.NewReader(r, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, err
	}
	t := &zipTree{limits: limits, infos: map[string]*zip.File{}}
	files := archive.File
	if len(files) > limits.maxEntries {
		t.issue(Warning, "zip-too-many-entries", ".",
			fmt.Sprintf("zip has %d entries; only the first %d were scanned", len(files), limits.maxEntries))
		files = files[:limits.maxEntries]
	}
	total := uint64(0)
	for _, f := range files {
		name := zipName(f)
		if strings.HasSuffix(name, "/") || strings.HasSuffix(name, `\`) {
			continue
		}
		path, ok := normalizeZipPath(name)
		if !ok {
			t.issue(Critical, "zip-unsafe-path", name, "entry path leaves the extraction folder "+
				"(absolute or '..'). Some unzip tools would write it outside the project.")
			continue
		}
		if f.Flags&1 != 0 {
			t.issue(Warning, "zip-encrypted", path, "not scanned: entry is password-protected")
			continue
		}
		size := f.UncompressedSize64
		if size > uint64(limits.maxFileSize) {
			t.issue(Warning, "file-too-large", path,
				fmt.Sprintf("not scanned: %d bytes is over the per-file limit", size))
			continue
		}
		packed := max(f.CompressedSize64, 1)
		if size > ratioCheckMinSize && float64(size) > limits.maxRatio*float64(packed) {
			t.issue(Warning, "zip-bomb", path,
				fmt.Sprintf("not scanned: compresses %d:1, over the ratio limit", size/packed))
			continue
		}
		total += size
		if total > uint64(limits.maxTotalSize) {
			t.issue(Warning, "zip-too-large", path,
				"stopped here: the zip's total unpacked size is over the limit")
			break
		}
		if t.infos[path] != nil {
			t.issue(Warning, "zip-duplicate-entry", path,
				"zip has this path more than once; scanning the last copy")
		}
		t.infos[path] = f
		const unix = 3
		if f.CreatorVersion>>8 == unix && f.ExternalAttrs>>16&0o170000 == 0o120000 {
			target, ok := t.readInfo(path, f, 4096)
			if !ok {
				continue
			}
			link := decode(target)
			// In a folder this is normal (.venv/bin/python). In a zip,
			// extracting a later entry through the link writes outside.
			if escapesRoot(path, link) {
				t.issue(Critical, "symlink-escape", path, "symlink points outside the project, to "+
					repr(link)+". Some unzip tools write later entries through it.")
			}
			t.files.add(symlink(path, link))
			continue
		}
		t.files.add(Entry{path: path, size: int64(size)})
	}
	return t, nil
}

// zipName decodes an entry's name as Python's zipfile does.
func zipName(f *zip.File) string {
	name := f.Name
	if f.Flags&0x800 != 0 {
		name = decode([]byte(name))
	} else {
		name = must(charmap.CodePage437.NewDecoder().String(name))
	}
	return before(name, "\x00")
}

func (t *zipTree) readInfo(path string, f *zip.File, limit int64) ([]byte, bool) {
	r, err := f.Open()
	if err != nil {
		t.unreadable(path, err.Error())
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		t.unreadable(path, err.Error())
		return nil, false
	}
	if int64(len(data)) > limit {
		// The header lied about the size.
		t.issue(Warning, "zip-bomb", path, "not scanned: unpacks past its size")
		return nil, false
	}
	return data, true
}

func (t *zipTree) read(path string) ([]byte, bool) {
	entry, ok := t.files.get(path)
	if !ok || !entry.isFile() {
		return nil, false
	}
	f := t.infos[path]
	return t.readInfo(path, f, int64(f.UncompressedSize64))
}

// normalizeZipPath turns a zip entry name into a clean relative path, if it's safe.
func normalizeZipPath(name string) (string, bool) {
	name = strings.ReplaceAll(name, `\`, "/")
	if strings.HasPrefix(name, "/") || hasDrive(name) {
		return "", false
	}
	parts := slices.DeleteFunc(strings.Split(name, "/"), func(p string) bool {
		return p == "" || p == "."
	})
	if len(parts) == 0 || slices.Contains(parts, "..") {
		return "", false
	}
	return strings.Join(parts, "/"), true
}
