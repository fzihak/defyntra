//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/rewind"
	"github.com/fzihak/defyntra/internal/store"
	"github.com/fzihak/defyntra/internal/tree"
	"github.com/fzihak/defyntra/internal/watch"
)

const (
	fsBytes = 1400 << 20 // the file system; marks are written behind it. Evidence needs 1 GB of free space
	block   = 4096
	web     = 33
)

// phase is one thing the machine does. Power can fail during any of them.
type phase struct {
	name string
	do   func(*machine) error
	swap bool // ends with one more completed swap
	// loose: the site is changed without waiting for the disk, so a power cut
	// may leave any mixture of these changes, as on every server.
	loose bool
}

var phases = []phase{
	{name: "make a site", do: (*machine).build, loose: true},
	{name: "snapshot", do: func(m *machine) error { _, err := m.st.Create(m.c.Site, "clean", nil); return err }},
	{name: "hack", do: func(m *machine) error { defer syscall.Sync(); return m.hack("a") }, loose: true},
	{name: "incident", do: (*machine).incident},
	{name: "rewind", do: (*machine).rewind, swap: true},
	{name: "undo", do: (*machine).undo, swap: true},
	{name: "undo again", do: (*machine).undo, swap: true},
	{name: "hack without sync", do: func(m *machine) error { return m.hack("b") }, loose: true},
	{name: "rewind after unsynced uploads", do: (*machine).rewind, swap: true},
	{name: "site removed", do: func(m *machine) error { defer syscall.Sync(); return os.RemoveAll(m.c.Site) }, loose: true},
	{name: "rewind of a missing site", do: (*machine).rewind, swap: true},
}

type machine struct {
	c  *config.Config
	st *store.Store
}

func open() *machine {
	c := &config.Config{Site: "/power/home/alice/public_html", StateDir: "/power/state", ContentDirs: []string{"uploads"}, IntervalSeconds: 30}
	return &machine{c, store.Open(c.StateDir)}
}

func (m *machine) build() error {
	r := rand.New(rand.NewSource(1))
	if err := os.MkdirAll(m.c.Site+"/uploads", 0o755); err != nil {
		return err
	}
	for i := range 60 {
		size := r.Intn(9000)
		if i%20 == 0 {
			size = 700_000
		}
		if err := m.write(fmt.Sprintf("lib%d/f%d.php", i%5, i), r, size); err != nil {
			return err
		}
	}
	err := errors.Join(m.write("index.php", r, 500), m.write("uploads/old.jpg", r, 90_000),
		os.Symlink("index.php", m.c.Site+"/link"),
		os.Lchown(m.c.Site+"/uploads", web, web), os.Lchown(m.c.Site, web, web), os.Lchown("/power/home/alice", web, web),
		m.c.Validate(), m.c.CheckSite(), m.c.Prepare())
	syscall.Sync()
	return err
}

func (m *machine) write(p string, r *rand.Rand, size int) error {
	b := make([]byte, size)
	r.Read(b)
	for i := range b {
		b[i] = 'a' + b[i]%26
	}
	p = filepath.Join(m.c.Site, p)
	return errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, b, 0o644))
}

func (m *machine) hack(name string) error {
	r := rand.New(rand.NewSource(int64(name[0])))
	return errors.Join(
		os.WriteFile(m.c.Site+"/index.php", []byte("<?php echo 'HACKED "+name+"';"), 0o644),
		os.RemoveAll(m.c.Site+"/lib1"),
		os.WriteFile(m.c.Site+"/uploads/shell-"+name+".php", []byte("<?php evil();"), 0o644),
		m.write("uploads/customer-"+name+".jpg", r, 300_000),
		m.write("uploads/customer-"+name+"-2.jpg", r, 5_000),
	)
}

func (m *machine) incident() error {
	w, err := watch.New(m.c)
	if err != nil {
		return err
	}
	inc, err := w.Check()
	if err != nil {
		return err
	}
	if inc == nil || inc.Note != "" || inc.Findings[0].Evidence == "" {
		return errors.New("the incident has no evidence")
	}
	return nil
}

func (m *machine) rewind() error {
	snap, err := m.st.Load("")
	if err != nil {
		return err
	}
	p, err := rewind.Make(m.c, snap)
	if err != nil {
		return err
	}
	s, err := rewind.Apply(m.c, m.st, p)
	if err == nil && s.Warning != "" {
		err = errors.New(s.Warning)
	}
	return err
}

func (m *machine) undo() error {
	s, err := rewind.Undo(m.c)
	if err == nil && s.Warning != "" {
		err = errors.New(s.Warning)
	}
	return err
}

// scan returns nil if there is no site.
func scan(dir string) (tree.List, error) {
	r, err := fsx.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return tree.Scan(r, tree.Options{})
}

// guest is the first and only process of the virtual machine.
func guest() {
	if err := work(); err != nil {
		fmt.Println("GUEST FAILED:", err)
	} else {
		fmt.Println("GUEST DONE")
	}
	time.Sleep(100 * time.Millisecond) // lets the console drain
	syscall.Reboot(syscall.LINUX_REBOOT_CMD_RESTART)
	select {}
}

func work() error {
	if err := os.Chmod("/", 0o755); err != nil { // everyone may write to the first root directory
		return err
	}
	for _, m := range [][3]string{{"proc", "/proc", "proc"}, {"sys", "/sys", "sysfs"}, {"dev", "/dev", "devtmpfs"}} {
		os.MkdirAll(m[1], 0o755)
		if err := syscall.Mount(m[0], m[1], m[2], 0, ""); err != nil {
			return fmt.Errorf("mount %s: %w", m[1], err)
		}
	}
	order, _ := os.ReadFile("/modules/order")
	for _, name := range strings.Fields(string(order)) {
		b, err := os.ReadFile("/modules/" + name)
		if err != nil {
			return err
		}
		opt, _ := syscall.BytePtrFromString("")
		if _, _, e := syscall.Syscall(syscall.SYS_INIT_MODULE, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(opt))); e != 0 && e != syscall.EEXIST {
			return fmt.Errorf("module %s: %w", name, e)
		}
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return err
	}
	kind := "ext4"
	if strings.Contains(string(cmdline), "powercut=xfs") {
		kind = "xfs"
	}
	os.Mkdir("/power", 0o755)
	for range 100 {
		if err = syscall.Mount("/dev/vda", "/power", kind, 0, ""); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("mount the disk: %w", err)
	}
	// Marks bypass the file system and are never flushed, so they show when a
	// command returned without making anything else durable.
	raw, err := os.OpenFile("/dev/vda", os.O_WRONLY|syscall.O_DIRECT, 0)
	if err != nil {
		return err
	}
	page, err := syscall.Mmap(-1, 0, block, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		return err
	}
	m := open()
	var states []tree.List
	for i, p := range phases {
		if err := p.do(m); err != nil {
			return fmt.Errorf("%s: %w", p.name, err)
		}
		copy(page, fmt.Sprintf("MARK %d", i))
		if _, err := raw.WriteAt(page, fsBytes+int64(i)*block); err != nil {
			return err
		}
		fmt.Printf("MARK %d\n", i)
		s, err := scan(m.c.Site)
		if err != nil {
			return err
		}
		states = append(states, s)
	}
	b, err := json.Marshal(states)
	if err != nil {
		return err
	}
	out, err := os.OpenFile("/dev/vdb", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := out.Write(append(b, '\n')); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	return syscall.Unmount("/power", 0)
}
