package tree

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"strings"
	"syscall"
)

// Xattrs holds ACLs and user attributes of a file.
type Xattrs map[string][]byte

// Equal compares two sets.
func (x Xattrs) Equal(y Xattrs) bool { return maps.EqualFunc(x, y, bytes.Equal) }

func supported(name string) bool {
	return name == "system.posix_acl_access" || name == "system.posix_acl_default" || strings.HasPrefix(name, "user.")
}

func fdPath(f *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", f.Fd()) }

func listXattrs(path string) ([]string, error) {
	for range 5 { // the list can grow between the two calls
		n, err := syscall.Listxattr(path, nil)
		if errors.Is(err, syscall.ENOTSUP) || err == nil && n == 0 {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		b := make([]byte, n)
		if n, err = syscall.Listxattr(path, b); errors.Is(err, syscall.ERANGE) {
			continue
		} else if err != nil {
			return nil, err
		}
		return strings.Split(strings.TrimSuffix(string(b[:n]), "\x00"), "\x00"), nil
	}
	return nil, errors.New("extended attributes keep changing")
}

// ReadXattrs returns the attributes of an open file, and the name of one that
// cannot be restored, such as an SELinux label.
func ReadXattrs(f *os.File) (x Xattrs, unsupported string, err error) {
	path := fdPath(f)
	names, err := listXattrs(path)
	if err != nil {
		return nil, "", err
	}
	buf := make([]byte, 64<<10) // the largest value Linux allows
	for _, n := range names {
		if !supported(n) {
			if n != "" && !strings.HasPrefix(n, "trusted.") { // used by file systems internally
				unsupported = n
			}
			continue
		}
		size, err := syscall.Getxattr(path, n, buf)
		if errors.Is(err, syscall.ENODATA) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		if x == nil {
			x = Xattrs{}
		}
		x[n] = bytes.Clone(buf[:size])
	}
	return x, unsupported, nil
}

// WriteXattrs gives a file or folder exactly these attributes. It also removes
// ACLs that a new file inherits from the folder it was created in.
func WriteXattrs(r *os.Root, p string, x Xattrs) error {
	f, err := r.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	path := fdPath(f)
	names, err := listXattrs(path)
	if err != nil {
		return err
	}
	for _, n := range names {
		if _, keep := x[n]; !keep && supported(n) {
			if err := syscall.Removexattr(path, n); err != nil && !errors.Is(err, syscall.ENODATA) {
				return &fs.PathError{Op: "remove " + n, Path: p, Err: err}
			}
		}
	}
	for n, v := range x {
		if !supported(n) {
			return fmt.Errorf("attribute %q is not supported", n)
		}
		if err := syscall.Setxattr(path, n, v, 0); err != nil {
			return &fs.PathError{Op: "set " + n, Path: p, Err: err}
		}
	}
	return nil
}
