// Package tree reads a directory that an attacker may be changing at the same
// time. All access goes through os.Root, so a swapped symlink cannot lead
// outside the site.
package tree

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Path is a file name relative to the site. Linux names may hold any bytes, so
// it is stored in quoted form: JSON would silently damage invalid UTF-8.
type Path string

func (p Path) String() string { return strconv.Quote(string(p)) }

// MarshalText implements encoding.TextMarshaler.
func (p Path) MarshalText() ([]byte, error) { return []byte(strconv.Quote(string(p))), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (p *Path) UnmarshalText(b []byte) error {
	s, err := strconv.Unquote(string(b))
	*p = Path(s)
	return err
}

// Kind is the type of a directory entry.
type Kind string

// The kinds of entry. Other covers sockets, pipes and devices.
const (
	File  Kind = "file"
	Dir   Kind = "dir"
	Link  Kind = "link"
	Other Kind = "other"
)

// Entry describes one file, directory or link.
type Entry struct {
	Path     Path   `json:"path"`
	Kind     Kind   `json:"kind"`
	Mode     uint32 `json:"mode"` // permission bits including setuid, setgid and sticky
	UID      uint32 `json:"uid"`
	GID      uint32 `json:"gid"`
	Size     int64  `json:"size,omitempty"`
	MTime    int64  `json:"mtime"` // nanoseconds
	SHA256   string `json:"sha256,omitempty"`
	Target   Path   `json:"target,omitempty"`
	HasPHP   bool   `json:"has_php,omitempty"`
	Unstable bool   `json:"unstable,omitempty"` // still being written while it was read

	CTime int64  `json:"-"`
	Ino   uint64 `json:"-"`
}

// List is a set of entries sorted by path. The site itself is ".".
type List []Entry

// Map indexes the list by path.
func (l List) Map() map[Path]*Entry {
	m := make(map[Path]*Entry, len(l))
	for i := range l {
		m[l[i].Path] = &l[i]
	}
	return m
}

// Sort orders entries so that a directory always comes before its content. The
// top comes first explicitly: names such as "!x" sort before ".".
func (l List) Sort() {
	sort.Slice(l, func(i, j int) bool {
		a, b := l[i].Path, l[j].Path
		return a != b && (a == "." || b != "." && a < b)
	})
}

// Saver stores file content and returns nothing but success or failure.
type Saver interface {
	// Begin returns a writer for one file; Commit is called with its hash.
	Begin() (Blob, error)
}

// Blob is one file on its way into a Saver.
type Blob interface {
	io.Writer
	Commit(sha256 string) error
	Abort()
}

// Options changes how Scan works.
type Options struct {
	Previous   map[Path]*Entry // files whose change time still matches are not read again
	Save       Saver           // when set, all file content is stored
	FailXattrs bool            // fail when an entry has extended attributes
}

const maxEntries = 2_000_000

// ErrXattrs reports metadata that Defyntra cannot restore yet.
var ErrXattrs = errors.New("has extended attributes or ACLs, which defyntra cannot restore yet")

// Scan reads everything below r.
func Scan(r *os.Root, o Options) (List, error) {
	var out List
	var walk func(p string) error
	walk = func(p string) error {
		fi, err := r.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) && p != "." {
			return nil // removed while we were looking
		}
		if err != nil {
			return err
		}
		if len(out) >= maxEntries {
			return fmt.Errorf("more than %d files", maxEntries)
		}
		e := fromInfo(p, fi)
		switch e.Kind {
		case Link:
			t, err := r.Readlink(p)
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			e.Target = Path(t)
		case File:
			prev := o.Previous[e.Path]
			if prev != nil && !prev.Unstable && prev.Kind == File && prev.CTime == e.CTime && prev.Ino == e.Ino && prev.Size == e.Size && prev.MTime == e.MTime {
				e.SHA256, e.HasPHP = prev.SHA256, prev.HasPHP
				break
			}
			e, err = readFile(r, p, o)
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return fmt.Errorf("%s: %w", Path(p), err)
			}
		}
		out = append(out, e)
		if e.Kind != Dir {
			return nil
		}
		names, err := readDir(r, p, fi, o.FailXattrs)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && p != "." {
				return nil
			}
			return fmt.Errorf("%s: %w", Path(p), err)
		}
		for _, n := range names {
			if err := walk(filepath.Join(p, n)); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk("."); err != nil {
		return nil, err
	}
	out.Sort()
	return out, nil
}

// Read describes a single path.
func Read(r *os.Root, p string) (Entry, error) {
	fi, err := r.Lstat(p)
	if err != nil {
		return Entry{}, err
	}
	e := fromInfo(p, fi)
	switch e.Kind {
	case File:
		return readOnce(r, p, Options{})
	case Link:
		t, err := r.Readlink(p)
		e.Target = Path(t)
		return e, err
	}
	return e, nil
}

func fromInfo(p string, fi fs.FileInfo) Entry {
	st := fi.Sys().(*syscall.Stat_t)
	e := Entry{Path: Path(p), Kind: Other, Mode: st.Mode & 0o7777, UID: st.Uid, GID: st.Gid, MTime: fi.ModTime().UnixNano(),
		CTime: time.Unix(st.Ctim.Unix()).UnixNano(), Ino: st.Ino}
	switch {
	case fi.Mode().IsRegular():
		e.Kind, e.Size = File, fi.Size()
	case fi.IsDir():
		e.Kind = Dir
	case fi.Mode()&fs.ModeSymlink != 0:
		e.Kind = Link
	}
	return e
}

func readDir(r *os.Root, p string, want fs.FileInfo, failXattrs bool) ([]string, error) {
	d, err := r.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	if got, err := d.Stat(); err != nil {
		return nil, err
	} else if !os.SameFile(got, want) {
		return nil, errors.New("replaced while it was being read")
	}
	if failXattrs {
		if err := checkXattrs(d); err != nil {
			return nil, err
		}
	}
	return d.Readdirnames(-1)
}

// OpenFile opens a regular file and refuses anything put in its place.
func OpenFile(r *os.Root, p string) (*os.File, error) {
	want, err := r.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !want.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	// O_NONBLOCK: a pipe swapped in by an attacker must not hang us.
	f, err := r.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	got, err := f.Stat()
	if err == nil && (!got.Mode().IsRegular() || !os.SameFile(got, want)) {
		err = errors.New("replaced while it was being opened")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func readFile(r *os.Root, p string, o Options) (Entry, error) {
	var e Entry
	for try := 0; try < 3; try++ {
		if try > 0 {
			time.Sleep(50 * time.Millisecond)
		}
		var err error
		if e, err = readOnce(r, p, o); err != nil || !e.Unstable {
			return e, err
		}
	}
	return e, nil
}

func readOnce(r *os.Root, p string, o Options) (Entry, error) {
	f, err := OpenFile(r, p)
	if err != nil {
		return Entry{}, err
	}
	defer f.Close()
	if o.FailXattrs {
		if err := checkXattrs(f); err != nil {
			return Entry{}, err
		}
	}
	before, err := f.Stat()
	if err != nil {
		return Entry{}, err
	}
	e := fromInfo(p, before)
	h, php := sha256.New(), &PHPDetector{}
	w := []io.Writer{h, php}
	var blob Blob
	if o.Save != nil {
		if blob, err = o.Save.Begin(); err != nil {
			return Entry{}, err
		}
		defer blob.Abort()
		w = append(w, blob)
	}
	// Reading stops at the size seen first, so a growing file cannot keep us here.
	n, err := io.Copy(io.MultiWriter(w...), io.LimitReader(f, e.Size))
	if err != nil {
		return Entry{}, err
	}
	after, err := f.Stat()
	if err != nil {
		return Entry{}, err
	}
	a := fromInfo(p, after)
	e.Unstable = n != e.Size || a.Size != e.Size || a.CTime != e.CTime || a.MTime != e.MTime
	e.SHA256, e.HasPHP = hex.EncodeToString(h.Sum(nil)), php.Found()
	e.Size = n
	if blob != nil {
		if err := blob.Commit(e.SHA256); err != nil {
			return Entry{}, err
		}
	}
	return e, nil
}

func checkXattrs(f *os.File) error {
	n, err := syscall.Listxattr(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), nil)
	if err != nil && !errors.Is(err, syscall.ENOTSUP) {
		return err
	}
	if n > 0 {
		return ErrXattrs
	}
	return nil
}

// PHPDetector finds PHP opening tags in a stream, whatever the file is called.
type PHPDetector struct {
	tail        []byte
	full, short bool
	nul         bool
}

func (d *PHPDetector) Write(b []byte) (int, error) {
	if !d.full {
		s := bytes.ToLower(append(d.tail, b...))
		d.full = bytes.Contains(s, []byte("<?php"))
		d.short = d.short || bytes.Contains(s, []byte("<?="))
		d.nul = d.nul || bytes.IndexByte(b, 0) >= 0
		d.tail = append([]byte(nil), s[max(0, len(s)-4):]...)
	}
	return len(b), nil
}

// Found reports PHP code. The three-byte tag "<?=" turns up by chance in large
// images, so it only counts in files without NUL bytes.
func (d *PHPDetector) Found() bool { return d.full || d.short && !d.nul }

// Change is one difference between two lists.
type Change struct {
	Path Path   `json:"path"`
	What string `json:"what"` // added, modified, deleted, permissions
	Old  *Entry `json:"old,omitempty"`
	New  *Entry `json:"new,omitempty"`
}

// Diff compares two sorted lists. Pure timestamp changes are ignored.
func Diff(old, new List) []Change {
	o, n := old.Map(), new.Map()
	var out []Change
	for i := range old {
		a := &old[i]
		b := n[a.Path]
		switch {
		case b == nil:
			out = append(out, Change{a.Path, "deleted", a, nil})
		case a.Kind != b.Kind || a.SHA256 != b.SHA256 || a.Target != b.Target:
			out = append(out, Change{a.Path, "modified", a, b})
		case a.UID != b.UID || a.GID != b.GID || a.Kind != Link && a.Mode != b.Mode:
			out = append(out, Change{a.Path, "permissions", a, b})
		}
	}
	for i := range new {
		if o[new[i].Path] == nil {
			out = append(out, Change{new[i].Path, "added", nil, &new[i]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Within reports whether p is dir or lies below it.
func Within(p Path, dir string) bool {
	return string(p) == dir || dir == "." || strings.HasPrefix(string(p), dir+"/")
}
