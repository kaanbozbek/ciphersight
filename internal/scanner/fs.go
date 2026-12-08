package scanner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ErrTooLarge is returned when a file grew beyond the limit between listing and reading.
var ErrTooLarge = errors.New("file exceeds size limit")

// FSSource walks a directory without following symlinks and refuses to read outside its root.
type FSSource struct {
	Root string // canonical absolute path
}

// NewFSSource canonicalises root (resolving symlinks) and verifies it is a directory.
func NewFSSource(root string) (*FSSource, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(real)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	return &FSSource{Root: real}, nil
}

// Describe implements Source.
func (s *FSSource) Describe() string { return "directory " + s.Root }

// List implements Source.
func (s *FSSource) List(ctx context.Context) ([]Entry, error) {
	var out []Entry
	err := filepath.WalkDir(s.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entries are skipped
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, rerr := filepath.Rel(s.Root, p)
		if rerr != nil || rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			out = append(out, Entry{Path: rel, Kind: KindSymlink})
		case info.Mode().IsRegular():
			out = append(out, Entry{Path: rel, Size: info.Size(), Kind: KindFile})
		default:
			out = append(out, Entry{Path: rel, Kind: KindOther})
		}
		return nil
	})
	return out, err
}

// Read implements Source. It re-validates that the resolved path stays inside the root (defence against
// symlink swaps between listing and reading) and reads at most max bytes.
func (s *FSSource) Read(ctx context.Context, e Entry, max int64) ([]byte, error) {
	if err := SafeRelPath(e.Path); err != nil {
		return nil, err
	}
	full := filepath.Join(s.Root, filepath.FromSlash(e.Path))
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		return nil, err
	}
	if real != full || !strings.HasPrefix(real, s.Root+string(filepath.Separator)) {
		return nil, fmt.Errorf("%w: %s resolves outside the scan root or through a symlink", ErrUnsafePath, e.Path)
	}
	f, err := os.OpenFile(real, os.O_RDONLY|syscallNoFollow(), 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrUnsafePath, e.Path)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%w: %s", ErrTooLarge, e.Path)
	}
	return data, nil
}
