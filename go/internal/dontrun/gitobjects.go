package dontrun

import (
	"bytes"
	"cmp"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // git's object ids
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Reads refs and objects from a .git folder through a Tree.
//
// This never runs git. Everything that could blow up in size (zlib streams,
// delta chains) is decoded with hard limits, because a hostile pack can
// declare a 10 GB object in a few bytes. Every object's SHA-1 is checked, so
// a forged store can't build cycles.

const (
	objCommit   = 1
	objTree     = 2
	objBlob     = 3
	objTag      = 4
	objOfsDelta = 6
	objRefDelta = 7

	maxDeltaDepth = 64
	maxTagDepth   = 10
)

var typeNames = map[int]string{objCommit: "commit", objTree: "tree", objBlob: "blob", objTag: "tag"}

// errBudget means unpacking reached the total size limit; later reads will
// fail too. Any other error is about one object.
var errBudget = errors.New("git objects unpack past the total size limit")

// shortRef is a ref's name as people write it.
func shortRef(name string) string {
	for _, p := range [][2]string{{"refs/heads/", ""}, {"refs/remotes/", ""}, {"refs/tags/", "tag "}} {
		if rest, ok := strings.CutPrefix(name, p[0]); ok {
			return p[1] + rest
		}
	}
	return name
}

type packIndex struct {
	data    []byte
	version uint32
	count   int
}

func newPackIndex(data []byte) (*packIndex, error) {
	version := uint32(1)
	if bytes.HasPrefix(data, []byte("\xfftOc")) {
		version, _ = be32(data, 4)
	}
	var countAt, entrySize int
	switch version {
	case 1:
		countAt, entrySize = 255*4, 24
	case 2:
		countAt, entrySize = 8+255*4, 28
	default:
		return nil, fmt.Errorf("Unknown pack index format %d", version) //nolint:staticcheck // dulwich's text
	}
	count, ok := be32(data, countAt)
	if !ok {
		return nil, errors.New("too short")
	}
	needed := countAt + 4 + int(count)*entrySize
	if len(data) < needed {
		return nil, fmt.Errorf("pack index claims %d objects but file is only %d bytes (needs at least %d)",
			count, len(data), needed)
	}
	return &packIndex{data, version, int(count)}, nil
}

func (p *packIndex) offsetOf(sha []byte) (int, bool) {
	fanOut, names, step, skip := 8, 1032, 20, 0
	if p.version == 1 {
		fanOut, names, step, skip = 0, 1024, 24, 4
	}
	bound := func(b int) int {
		n, _ := be32(p.data, fanOut+b*4)
		return int(n)
	}
	first := int(sha[0])
	start, end := 0, min(bound(first), p.count)
	if first > 0 {
		start = bound(first - 1)
	}
	for start < end {
		i := (start + end) / 2
		at := names + i*step + skip
		switch c := bytes.Compare(p.data[at:at+20], sha); {
		case c < 0:
			start = i + 1
		case c > 0:
			end = i
		default:
			return p.offset(i)
		}
	}
	return 0, false
}

func (p *packIndex) offset(i int) (int, bool) {
	if p.version == 1 {
		n, ok := be32(p.data, 1024+i*24)
		return int(n), ok
	}
	small, ok := be32(p.data, 1032+p.count*24+i*4)
	if !ok || small&0x80000000 == 0 {
		return int(small), ok
	}
	at := 1032 + p.count*28 + int(small&0x7fffffff)*8
	if at+8 > len(p.data) {
		return 0, false
	}
	large := binary.BigEndian.Uint64(p.data[at:])
	return int(large), large < 1<<63
}

func be32(data []byte, at int) (uint32, bool) {
	if at+4 > len(data) {
		return 0, false
	}
	return binary.BigEndian.Uint32(data[at:]), true
}

type pack struct {
	index *packIndex
	data  []byte
}

type gitObject struct {
	kind int
	data []byte
}

type treeItem struct {
	name []byte
	mode uint64
	sha  string
}

// objectReader looks up git objects by SHA-1 in loose files and packs, with
// size limits.
type objectReader struct {
	tree      Tree
	gitDir    string
	maxObject int64
	budget    int64
	packs     []pack
	loaded    bool
	cache     map[[2]int]gitObject
	// contentMemo holds content-check results by blob id, shared by every ref
	// of this repo.
	contentMemo map[string][]Finding
}

func newObjectReader(tree Tree, gitDir string, limits Limits) *objectReader {
	return &objectReader{
		tree: tree, gitDir: gitDir, maxObject: limits.maxFileSize, budget: limits.maxTotalSize,
		cache: map[[2]int]gitObject{}, contentMemo: map[string][]Finding{},
	}
}

// get returns the type and content for a hex SHA-1.
func (r *objectReader) get(sha string) (gitObject, error) { return r.getAt(sha, 0) }

func (r *objectReader) getAt(sha string, depth int) (gitObject, error) {
	// depth counts delta hops across lookups by SHA too, so a cycle of
	// REF_DELTA entries ends instead of recursing forever.
	if depth > maxDeltaDepth {
		return gitObject{}, errors.New("delta chain too deep")
	}
	loose := fmt.Sprintf("%s/objects/%s/%s", r.gitDir, sha[:2], sha[2:])
	var obj gitObject
	var err error
	if r.tree.entries().has(loose) {
		obj, err = r.readLoose(loose)
	} else {
		obj, err = r.readPacked(sha, depth)
	}
	if err != nil {
		return gitObject{}, err
	}
	if objectSHA(obj.kind, obj.data) != sha {
		return gitObject{}, fmt.Errorf("object %s doesn't match its hash", sha)
	}
	return obj, nil
}

func (r *objectReader) getKind(sha string, expected int) ([]byte, error) {
	obj, err := r.get(sha)
	if err != nil {
		return nil, err
	}
	if obj.kind != expected {
		return nil, fmt.Errorf("object %s is a %s", sha, typeNames[obj.kind])
	}
	return obj.data, nil
}

// objectHeader is a header at the start of a commit or tag that holds an object id.
func (r *objectReader) objectHeader(sha string, kind int, name string) (string, error) {
	data, err := r.getKind(sha, kind)
	if err != nil {
		return "", err
	}
	value, ok := bytes.CutPrefix(data, []byte(name+" "))
	value, _, _ = bytes.Cut(value, []byte("\n"))
	if !ok || !isSHA(string(value)) {
		return "", fmt.Errorf("object %s is malformed: expected %s header", sha, name)
	}
	return string(value), nil
}

// commitTree is the id of a commit's tree.
func (r *objectReader) commitTree(sha string) (string, error) {
	return r.objectHeader(sha, objCommit, "tree")
}

// treeItems are a tree's entries in git order.
func (r *objectReader) treeItems(sha string) ([]treeItem, error) {
	data, err := r.getKind(sha, objTree)
	if err != nil {
		return nil, err
	}
	items, ok := parseTree(data)
	if !ok {
		return nil, fmt.Errorf("object %s is malformed: bad tree entry", sha)
	}
	return items, nil
}

func (r *objectReader) readLoose(path string) (gitObject, error) {
	raw, ok := r.tree.read(path)
	if !ok {
		return gitObject{}, fmt.Errorf("can't read %s", path)
	}
	data, err := r.inflate(raw, r.maxObject+64)
	if err != nil {
		return gitObject{}, err
	}
	header, body, ok := bytes.Cut(data, []byte{0})
	kind, size, _ := strings.Cut(string(header), " ")
	if n, err := strconv.Atoi(size); ok && err == nil && n == len(body) {
		for num, name := range typeNames {
			if name == kind {
				return gitObject{num, body}, nil
			}
		}
	}
	return gitObject{}, fmt.Errorf("%s isn't a valid loose object", path)
}

func (r *objectReader) loadPacks() error {
	if r.loaded {
		return nil
	}
	folder := r.gitDir + "/objects/pack/"
	var paths []string
	for _, e := range r.tree.entries().list {
		if strings.HasPrefix(e.path, folder) && strings.HasSuffix(e.path, ".idx") {
			paths = append(paths, e.path)
		}
	}
	slices.Sort(paths)
	var packs []pack
	for _, path := range paths {
		packPath := strings.TrimSuffix(path, ".idx") + ".pack"
		raw, ok := r.tree.read(path)
		data, ok2 := r.tree.read(packPath)
		if !ok || !ok2 {
			continue
		}
		index, err := newPackIndex(raw)
		if err != nil {
			return fmt.Errorf("%s isn't a valid pack index: %w", path, err)
		}
		if !bytes.HasPrefix(data, []byte("PACK")) {
			return fmt.Errorf("%s isn't a pack file", packPath)
		}
		packs = append(packs, pack{index, data})
	}
	r.packs, r.loaded = packs, true
	return nil
}

func (r *objectReader) readPacked(sha string, depth int) (gitObject, error) {
	if err := r.loadPacks(); err != nil {
		return gitObject{}, err
	}
	raw, err := hex.DecodeString(sha)
	if err != nil {
		return gitObject{}, fmt.Errorf("object %s not found", sha)
	}
	for n, p := range r.packs {
		if offset, ok := p.index.offsetOf(raw); ok {
			return r.unpackAt(n, offset, depth)
		}
	}
	return gitObject{}, fmt.Errorf("object %s not found", sha)
}

func (r *objectReader) unpackAt(n, offset, depth int) (gitObject, error) {
	fail := func(why string) (gitObject, error) { return gitObject{}, errors.New(why) }
	key := [2]int{n, offset}
	if cached, ok := r.cache[key]; ok {
		return cached, nil
	}
	if depth > maxDeltaDepth {
		return fail("delta chain too deep")
	}
	data := r.packs[n].data
	if offset >= len(data) {
		return fail("pack offset out of range")
	}
	in := bytes.NewReader(data[offset:])
	badHeader := "bad pack entry header"
	c, _ := in.ReadByte()
	kind := int(c>>4) & 7
	size := uint64(c & 15)
	for shift := 4; c&0x80 != 0; shift += 7 {
		var err error
		if c, err = in.ReadByte(); err != nil || shift > 56 {
			return fail(badHeader)
		}
		size |= uint64(c&0x7f) << shift
	}
	var base gitObject
	switch kind {
	case objOfsDelta:
		c, err := in.ReadByte()
		back := int(c & 0x7f)
		for err == nil && c&0x80 != 0 {
			if back > len(data) {
				return fail("bad delta base offset")
			}
			c, err = in.ReadByte()
			back = (back+1)<<7 | int(c&0x7f)
		}
		if err != nil {
			return fail(badHeader)
		}
		if back == 0 || back > offset {
			return fail("bad delta base offset")
		}
		if base, err = r.unpackAt(n, offset-back, depth+1); err != nil {
			return gitObject{}, err
		}
	case objRefDelta:
		raw := make([]byte, 20)
		_, err := io.ReadFull(in, raw)
		if err != nil {
			return fail(badHeader)
		}
		if base, err = r.getAt(hex.EncodeToString(raw), depth+1); err != nil {
			return gitObject{}, err
		}
	case objCommit, objTree, objBlob, objTag:
	default:
		return fail(fmt.Sprintf("unknown pack object type %d", kind))
	}
	compressed := data[len(data)-in.Len():]
	var out gitObject
	if base.kind == 0 {
		if size > uint64(r.maxObject) {
			return fail(fmt.Sprintf("object of %d bytes is over the size limit", size))
		}
		body, err := r.inflate(compressed, int64(size))
		if err != nil {
			return gitObject{}, err
		}
		if uint64(len(body)) != size {
			return fail("pack entry size mismatch")
		}
		out = gitObject{kind, body}
	} else {
		delta, err := r.inflate(compressed, r.maxObject)
		if err != nil {
			return gitObject{}, err
		}
		body, err := applyDelta(base.data, delta, r.maxObject)
		if err != nil {
			return gitObject{}, err
		}
		if err := r.spend(len(body)); err != nil {
			return gitObject{}, err
		}
		out = gitObject{base.kind, body}
	}
	r.cache[key] = out
	return out, nil
}

func (r *objectReader) inflate(compressed []byte, limit int64) ([]byte, error) {
	z, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("corrupt zlib data: %w", err)
	}
	out, err := io.ReadAll(io.LimitReader(z, limit+1))
	if err != nil {
		return nil, fmt.Errorf("corrupt zlib data: %w", err)
	}
	if int64(len(out)) > limit {
		return nil, errors.New("object unpacks past the size limit")
	}
	return out, r.spend(len(out))
}

func (r *objectReader) spend(size int) error {
	r.budget -= int64(size)
	if r.budget < 0 {
		return errBudget
	}
	return nil
}

// applyDelta applies a git delta, refusing any output bigger than limit.
func applyDelta(base, delta []byte, limit int64) ([]byte, error) {
	in := bytes.NewReader(delta)
	varint := func() (uint64, error) {
		value := uint64(0)
		for shift := 0; ; shift += 7 {
			c, err := in.ReadByte()
			if err != nil {
				return 0, errors.New("truncated delta")
			}
			if shift > 56 {
				return 0, errors.New("delta size is over the size limit")
			}
			value |= uint64(c&0x7f) << shift
			if c&0x80 == 0 {
				return value, nil
			}
		}
	}
	baseSize, err := varint()
	if err != nil {
		return nil, err
	}
	if baseSize != uint64(len(base)) {
		return nil, errors.New("delta base size mismatch")
	}
	target, err := varint()
	if err != nil {
		return nil, err
	}
	if target > uint64(limit) {
		return nil, fmt.Errorf("delta result of %d bytes is over the size limit", target)
	}
	var out []byte
	for in.Len() > 0 {
		op, _ := in.ReadByte()
		switch {
		case op&0x80 != 0:
			var at, length int
			for i := range 7 {
				if op>>i&1 == 0 {
					continue
				}
				c, err := in.ReadByte()
				if err != nil {
					return nil, errors.New("truncated delta")
				}
				if i < 4 {
					at |= int(c) << (8 * i)
				} else {
					length |= int(c) << (8 * (i - 4))
				}
			}
			if length == 0 {
				length = 0x10000
			}
			if at+length > len(base) {
				return nil, errors.New("delta copies past the end of its base")
			}
			out = append(out, base[at:at+length]...)
		case op != 0:
			pos := len(delta) - in.Len()
			end := min(pos+int(op), len(delta))
			out = append(out, delta[pos:end]...)
			_, _ = in.Seek(int64(end), io.SeekStart)
		default:
			return nil, errors.New("delta has a reserved opcode")
		}
		if uint64(len(out)) > target {
			return nil, errors.New("delta writes past its declared size")
		}
	}
	if uint64(len(out)) != target {
		return nil, errors.New("delta result size mismatch")
	}
	return out, nil
}

func parseTree(data []byte) ([]treeItem, bool) {
	var items []treeItem
	seen := map[string]int{}
	for len(data) > 0 {
		mode, rest, ok := bytes.Cut(data, []byte(" "))
		name, rest, ok2 := bytes.Cut(rest, []byte{0})
		bits, err := strconv.ParseUint(string(mode), 8, 32)
		if !ok || !ok2 || err != nil || len(rest) < 20 {
			return nil, false
		}
		item := treeItem{name, bits, hex.EncodeToString(rest[:20])}
		if at, ok := seen[string(name)]; ok {
			items[at] = item
		} else {
			seen[string(name)] = len(items)
			items = append(items, item)
		}
		data = rest[20:]
	}
	key := func(item treeItem) string {
		if item.mode&0o170000 == 0o040000 {
			return string(item.name) + "/"
		}
		return string(item.name)
	}
	slices.SortStableFunc(items, func(a, b treeItem) int { return cmp.Compare(key(a), key(b)) })
	return items, true
}

// objectPrefix is what git puts before an object's data.
func objectPrefix(kind, size int) []byte { return fmt.Appendf(nil, "%s %d\x00", typeNames[kind], size) }

func objectSHA(kind int, data []byte) string {
	hash := sha1.New() //nolint:gosec // git's object ids
	hash.Write(objectPrefix(kind, len(data)))
	hash.Write(data)
	return hex.EncodeToString(hash.Sum(nil))
}

type gitRef struct{ name, sha string }

// readRefs lists every ref name and the hex SHA-1 it names, from loose refs
// and packed-refs, sorted by name.
//
// Symbolic refs (ref: refs/heads/main) are left out; the ref they name is
// already listed. A detached HEAD shows up as "HEAD".
func readRefs(tree Tree, gitDir string) []gitRef {
	found := map[string]string{}
	if text, ok := readText(tree, gitDir+"/packed-refs"); ok {
		for _, line := range splitlines(text) {
			f := strings.FieldsFunc(line, isSpace)
			if len(f) == 2 && isSHA(f[0]) && strings.HasPrefix(f[1], "refs/") {
				found[f[1]] = f[0]
			}
		}
	}
	// Loose refs override packed ones, as in git.
	prefix := gitDir + "/refs/"
	for _, e := range tree.entries().list {
		if name, ok := strings.CutPrefix(e.path, prefix); ok {
			text, _ := readText(tree, e.path)
			if sha := strip(text); isSHA(sha) {
				found["refs/"+name] = sha
			}
		}
	}
	text, _ := readText(tree, gitDir+"/HEAD")
	if sha := strip(text); isSHA(sha) {
		found["HEAD"] = sha
	}
	var refs []gitRef
	for name, sha := range found {
		refs = append(refs, gitRef{name, sha})
	}
	slices.SortFunc(refs, func(a, b gitRef) int { return cmp.Compare(a.name, b.name) })
	return refs
}

// peelToCommit follows annotated tags to a commit. It's "" if the ref names a
// tree or blob.
func (r *objectReader) peelToCommit(sha string) (string, error) {
	for range maxTagDepth {
		obj, err := r.get(sha)
		if err != nil {
			return "", err
		}
		switch obj.kind {
		case objCommit:
			return sha, nil
		case objTag:
			if sha, err = r.objectHeader(sha, objTag, "object"); err != nil {
				return "", err
			}
		default:
			return "", nil
		}
	}
	return "", errors.New("tag chain too long")
}

func isSHA(value string) bool {
	return len(value) == 40 && strings.Trim(value, "0123456789abcdef") == ""
}
