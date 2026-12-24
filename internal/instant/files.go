// Package instant reports events the moment the kernel sees them. Events can be
// lost or arrive too late, so they only add to the regular full check and never
// replace it.
package instant

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/store"
	"github.com/fzihak/defyntra/internal/tree"
)

// Caught is a file that could run code, copied as soon as it was written.
type Caught struct {
	Time     time.Time
	Entry    tree.Entry
	Evidence string
}

const (
	maxCaught     = 1000
	maxCopy       = 20 << 20
	maxCopyHourly = 200 << 20
	minFree       = 1 << 30

	mask = syscall.IN_CREATE | syscall.IN_CLOSE_WRITE | syscall.IN_MOVED_TO | syscall.IN_MOVED_FROM | syscall.IN_DELETE | syscall.IN_ATTRIB | syscall.IN_ONLYDIR
)

// Files watches every folder of a site.
type Files struct {
	Changed chan struct{} // something happened that deserves a full check

	content []string
	st      *store.Store
	root    *os.Root
	id      fsx.ID
	site    string
	fd      int
	in      *os.File
	dirs    map[int32]string // used only by the reading goroutine after start

	done chan struct{}

	mu       sync.Mutex
	caught   []Caught
	lost     bool
	copied   int64
	copyHour time.Time
	err      error
}

// WatchFiles starts watching. Close it and start again when Stale reports true.
func WatchFiles(site string, content []string, st *store.Store) (*Files, error) {
	id, _, err := fsx.Stat(site)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(site)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		root.Close()
		return nil, os.NewSyscallError("inotify_init1", err)
	}
	f := &Files{Changed: make(chan struct{}, 1), content: content, st: st, root: root, id: id, site: site, fd: fd,
		in: os.NewFile(uintptr(fd), "inotify"), dirs: map[int32]string{}, done: make(chan struct{})}
	if err := f.add(".", false); err != nil {
		f.in.Close()
		root.Close()
		return nil, err
	}
	go f.read()
	return f, nil
}

// Close stops watching. It waits, because the kernel may reuse the descriptor.
func (f *Files) Close() {
	f.in.Close()
	<-f.done
}

// Stale reports whether the site folder was replaced, or watching ended.
func (f *Files) Stale() bool {
	id, _, err := fsx.Stat(f.site)
	f.mu.Lock()
	defer f.mu.Unlock()
	return err != nil || id != f.id || f.lost || f.err != nil
}

// Take returns the files caught since the last call.
func (f *Files) Take() []Caught {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.caught
	f.caught = nil
	return c
}

// add watches a folder and everything below it. When the folder is new, files
// may have been written before the watch existed, so they are looked at now.
func (f *Files) add(p string, isNew bool) error {
	d, err := f.root.OpenFile(p, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if p != "." && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)) {
			return nil
		}
		return err
	}
	defer d.Close()
	// Through the open folder, so that a swapped link cannot redirect the watch.
	wd, err := syscall.InotifyAddWatch(f.fd, "/proc/self/fd/"+strconv.Itoa(int(d.Fd())), mask)
	if err != nil {
		if errors.Is(err, syscall.ENOSPC) {
			return errors.New("too many folders; raise fs.inotify.max_user_watches")
		}
		return os.NewSyscallError("inotify_add_watch", err)
	}
	f.dirs[int32(wd)] = p
	list, err := d.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, e := range list {
		q := filepath.Join(p, e.Name())
		if e.IsDir() {
			if err := f.add(q, isNew); err != nil {
				return err
			}
		} else if isNew {
			f.look(q)
		}
	}
	return nil
}

func (f *Files) read() {
	defer close(f.done)
	defer f.root.Close()
	buf := make([]byte, 64<<10)
	for {
		n, err := f.in.Read(buf)
		if err != nil {
			f.mu.Lock()
			f.err = err
			f.mu.Unlock()
			f.kick()
			return
		}
		for b := buf[:n]; len(b) >= syscall.SizeofInotifyEvent; {
			wd := int32(binary.NativeEndian.Uint32(b))
			what := binary.NativeEndian.Uint32(b[4:])
			size := syscall.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(b[12:]))
			if size > len(b) {
				break
			}
			name, _, _ := bytes.Cut(b[syscall.SizeofInotifyEvent:size], []byte{0})
			f.handle(wd, what, string(name))
			b = b[size:]
		}
	}
}

func (f *Files) handle(wd int32, what uint32, name string) {
	if what&syscall.IN_Q_OVERFLOW != 0 {
		f.setLost()
		return
	}
	if what&syscall.IN_IGNORED != 0 {
		delete(f.dirs, wd)
		return
	}
	dir, ok := f.dirs[wd]
	if !ok {
		return
	}
	p := filepath.Join(dir, name)
	if what&syscall.IN_ISDIR != 0 && name != "" {
		switch {
		case what&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0:
			if err := f.add(p, true); err != nil {
				f.setLost()
			}
		case what&syscall.IN_MOVED_FROM != 0:
			for w, d := range f.dirs {
				if tree.Within(tree.Path(d), p) {
					syscall.InotifyRmWatch(f.fd, uint32(w))
					delete(f.dirs, w)
				}
			}
		}
	} else if name != "" && what&(syscall.IN_CREATE|syscall.IN_CLOSE_WRITE|syscall.IN_MOVED_TO|syscall.IN_ATTRIB) != 0 {
		f.look(p)
	}
	if !tree.InContent(tree.Path(p), f.content) {
		f.kick()
	}
}

// look keeps a copy of a file that could run code.
func (f *Files) look(p string) {
	fi, err := f.root.Lstat(p)
	if err != nil || fi.IsDir() {
		return
	}
	e, err := tree.Read(f.root, p)
	if err != nil {
		return
	}
	if tree.Active(&e) == "" || e.Kind == tree.File && e.Size == 0 {
		return // an empty file is only the start of a write that follows
	}
	c := Caught{Time: time.Now(), Entry: e}
	if e.Kind == tree.File && f.allow(e.Size) {
		if sha, err := f.st.SaveFile(f.root, e.Path); err == nil && sha == e.SHA256 {
			c.Evidence = sha
		}
	}
	f.mu.Lock()
	if n := len(f.caught); n < maxCaught && (n == 0 || f.caught[n-1].Entry.Path != e.Path || f.caught[n-1].Entry.SHA256 != e.SHA256) {
		f.caught = append(f.caught, c)
	}
	f.mu.Unlock()
	f.kick()
}

// allow limits the disk space an attacker can use up through evidence.
func (f *Files) allow(size int64) bool {
	if size > maxCopy {
		return false
	}
	if free, err := f.st.Free(); err != nil || free < minFree+size {
		return false
	}
	if time.Since(f.copyHour) > time.Hour {
		f.copyHour, f.copied = time.Now(), 0
	}
	f.copied += size
	return f.copied <= maxCopyHourly
}

func (f *Files) setLost() {
	f.mu.Lock()
	f.lost = true
	f.mu.Unlock()
	f.kick()
}

func (f *Files) kick() {
	select {
	case f.Changed <- struct{}{}:
	default:
	}
}
