package collect

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// OSFS is the real filesystem, optionally under a root directory (tests point
// a run at a temporary tree; the sensor uses NewOSFS("")). It only ever reads.
type OSFS struct {
	root     string // native, "" for the real root
	rootReal string // root with its own symlinks resolved
}

// NewOSFS returns the filesystem under root ("" for the real one).
func NewOSFS(root string) *OSFS {
	f := &OSFS{root: root}
	if root != "" {
		if r, err := filepath.EvalSymlinks(root); err == nil {
			f.rootReal = r
		} else {
			f.rootReal = root
		}
	}
	return f
}

func (f *OSFS) native(p string) string {
	n := filepath.FromSlash(p)
	if f.root == "" {
		return n
	}
	return filepath.Join(f.root, n)
}

// nativeReal is native for a real path: under the root's own real path, so
// the result has no symlinks in it.
func (f *OSFS) nativeReal(p string) string {
	n := filepath.FromSlash(p)
	if f.root == "" {
		return n
	}
	return filepath.Join(f.rootReal, n)
}

func typeOf(m fs.FileMode) EntryType {
	switch {
	case m&fs.ModeSymlink != 0:
		return TypeSymlink
	case m.IsDir():
		return TypeDir
	case m.IsRegular():
		return TypeFile
	default:
		return TypeOther
	}
}

// readDirBatch is how many entries ReadDir asks the OS for at a time.
const readDirBatch = 256

// ReadDir implements FS. It reads in batches and stops as soon as the listing
// passes limit, so a huge directory costs at most limit entries of memory.
func (f *OSFS) ReadDir(dir string, limit int) ([]DirEntry, error) {
	d, err := os.Open(f.native(dir))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	var out []DirEntry
	for {
		batch, err := d.ReadDir(readDirBatch)
		for _, e := range batch {
			if len(out) >= limit {
				return nil, ErrTooManyEntries
			}
			out = append(out, DirEntry{Name: e.Name(), Type: typeOf(e.Type())})
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Stat implements FS.
func (f *OSFS) Stat(p string) (EntryType, int64, error) {
	fi, err := os.Stat(f.native(p))
	if err != nil {
		return 0, 0, err
	}
	return typeOf(fi.Mode()), fi.Size(), nil
}

// errOutsideRoot: a link under a test root resolved outside it.
var errOutsideRoot = errors.New("resolves outside the collection root")

// EvalSymlinks implements FS.
func (f *OSFS) EvalSymlinks(p string) (string, error) {
	r, err := filepath.EvalSymlinks(f.native(p))
	if err != nil {
		return "", err
	}
	if f.root == "" {
		return filepath.ToSlash(r), nil
	}
	rel, err := filepath.Rel(f.rootReal, r)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errOutsideRoot
	}
	return "/" + filepath.ToSlash(rel), nil
}

// Locate implements Locator: native as given and with its symlinks resolved,
// each in this filesystem's namespace (under a test root, only what lies
// inside it).
func (f *OSFS) Locate(native string) []string {
	abs, err := filepath.Abs(native)
	if err != nil {
		return nil
	}
	forms := []string{abs}
	if r, err := filepath.EvalSymlinks(abs); err == nil && r != abs {
		forms = append(forms, r)
	}
	var out []string
	for _, p := range forms {
		if f.root == "" {
			out = append(out, filepath.ToSlash(p))
			continue
		}
		for _, base := range []string{f.root, f.rootReal} {
			rel, err := filepath.Rel(base, p)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				continue
			}
			out = append(out, "/"+filepath.ToSlash(rel))
		}
	}
	return out
}

// ErrNotText: the content carries a NUL byte.
var ErrNotText = errors.New("not a text file")

// ErrTooLarge: the file grew past the limit after it was planned.
var ErrTooLarge = errors.New("file is larger than the limit")

// ErrChanged: what was opened is not the file that was decided on.
var ErrChanged = errors.New("file changed while it was being opened")

// ReadFile reads the real path a plan decided on, read-only: from exactly
// that path (no symlink or junction at any component, see openResolved),
// without blocking on a FIFO, refusing anything but a regular file that is
// the same file the path names, and reading at most max+1 bytes. Content with
// a NUL byte is ErrNotText.
func (f *OSFS) ReadFile(realPath string, max int) ([]byte, error) {
	native := f.nativeReal(realPath)
	lst, err := os.Lstat(native)
	if err != nil {
		return nil, err
	}
	if !lst.Mode().IsRegular() {
		return nil, ErrChanged
	}
	file, err := openResolved(native)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	fi, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(fi, lst) {
		return nil, ErrChanged
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(max)+1))
	if err != nil {
		return nil, fmt.Errorf("reading: %w", err)
	}
	if len(data) > max {
		return nil, ErrTooLarge
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, ErrNotText
	}
	return data, nil
}
