// Package fsx holds the small set of Linux file system operations that every
// safety guarantee in Defyntra depends on.
package fsx

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// ErrLocked means another Defyntra command is working on the same site.
var ErrLocked = errors.New("another defyntra command is running")

// WriteFile replaces path so that a crash leaves either the old or the new
// content, never a mixture.
func WriteFile(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp-" + RandomID()
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return SyncDir(filepath.Dir(path))
}

// WriteJSON writes v with WriteFile, readable by root only.
func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return WriteFile(path, append(b, '\n'), 0o600)
}

// ReadJSON decodes the file at path into v.
func ReadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// SyncDir makes renames inside dir durable.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// RandomID returns 8 random hexadecimal characters.
func RandomID() string {
	b := make([]byte, 4)
	rand.Read(b)
	return hex.EncodeToString(b)
}

const (
	renameNoReplace = 1
	renameExchange  = 2
)

func renameat2(da *os.File, a string, db *os.File, b string, flags uintptr) error {
	pa, err := syscall.BytePtrFromString(a)
	if err != nil {
		return err
	}
	pb, err := syscall.BytePtrFromString(b)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(sysRenameat2, da.Fd(), uintptr(unsafe.Pointer(pa)), db.Fd(), uintptr(unsafe.Pointer(pb)), flags, 0)
	if errno != 0 {
		return &os.LinkError{Op: "rename", Old: filepath.Join(da.Name(), a), New: filepath.Join(db.Name(), b), Err: errno}
	}
	return nil
}

// Exchange atomically swaps two names in open directories. At every instant
// both names exist.
func Exchange(da *os.File, a string, db *os.File, b string) error {
	return renameat2(da, a, db, b, renameExchange)
}

// Move renames a to b and fails if b exists.
func Move(da *os.File, a string, db *os.File, b string) error {
	return renameat2(da, a, db, b, renameNoReplace)
}

// OpenDir opens a directory without following a link anywhere in its path. A
// user who controls a folder on the way cannot redirect it.
func OpenDir(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("%q must be a clean absolute path", path)
	}
	const flags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	fd, err := syscall.Open("/", flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	for _, part := range strings.Split(path[1:], "/") {
		if part == "" {
			continue
		}
		next, err := syscall.Openat(fd, part, flags, 0)
		syscall.Close(fd)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}

// OpenRoot is os.OpenRoot with the guarantees of OpenDir.
func OpenRoot(path string) (*os.Root, error) {
	d, err := OpenDir(path)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", d.Fd()))
}

// DirID returns the identity of a directory with the guarantees of OpenDir.
func DirID(path string) (ID, error) {
	d, err := OpenDir(path)
	if err != nil {
		return ID{}, err
	}
	defer d.Close()
	return FileID(d)
}

// FileID returns the identity of an open file.
func FileID(f *os.File) (ID, error) {
	fi, err := f.Stat()
	if err != nil {
		return ID{}, err
	}
	st := fi.Sys().(*syscall.Stat_t)
	return ID{uint64(st.Dev), st.Ino}, nil
}

// ID identifies a file independently of its name.
type ID struct{ Dev, Ino uint64 }

// Stat returns the identity of path without following a final symlink.
func Stat(path string) (ID, fs.FileInfo, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return ID{}, nil, err
	}
	st := fi.Sys().(*syscall.Stat_t)
	return ID{uint64(st.Dev), st.Ino}, fi, nil
}

func trusted(dir string) error {
	_, fi, err := Stat(dir)
	if err != nil {
		return err
	}
	if st := fi.Sys().(*syscall.Stat_t); !fi.IsDir() || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must be a real directory owned by root and writable only by root", dir)
	}
	return nil
}

// TrustedParents verifies that nobody but root can rename or replace path or
// any directory above it.
func TrustedParents(path string) error {
	a, err := Anchor(path)
	if err == nil && a != filepath.Dir(path) {
		err = trusted(filepath.Join(a, strings.SplitN(path[len(strings.TrimSuffix(a, "/"))+1:], "/", 2)[0]))
	}
	return err
}

// Anchor returns the deepest directory above path that only root can change,
// including everything above it. For /home/user/public_html that is /home.
func Anchor(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return "", fmt.Errorf("%q must be a clean absolute path", path)
	}
	if err := trusted("/"); err != nil {
		return "", err
	}
	anchor := "/"
	parts := strings.Split(path[1:], "/")
	for _, p := range parts[:len(parts)-1] {
		next := filepath.Join(anchor, p)
		if trusted(next) != nil {
			break
		}
		anchor = next
	}
	return anchor, nil
}

// MountsUnder lists mount points at or below path.
func MountsUnder(path string) ([]string, error) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		if m := unescape.Replace(f[4]); m == path || strings.HasPrefix(m, path+"/") {
			out = append(out, m)
		}
	}
	return out, nil
}

// Free returns the bytes available on the file system that holds path.
func Free(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// Lock takes an exclusive lock that the kernel releases when the process ends.
func Lock(path string) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}
