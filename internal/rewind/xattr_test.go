package rewind

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/fzihak/defyntra/internal/tree"
)

// acl builds a POSIX ACL that gives one extra user read and execute rights.
func acl(uid uint32) []byte {
	b := []byte{2, 0, 0, 0}
	for _, e := range [][3]uint32{{1, 7, 0xffffffff}, {2, 5, uid}, {4, 5, 0xffffffff}, {16, 5, 0xffffffff}, {32, 0, 0xffffffff}} {
		b = append(b, byte(e[0]), 0, byte(e[1]), 0, byte(e[2]), byte(e[2]>>8), byte(e[2]>>16), byte(e[2]>>24))
	}
	return b
}

func TestACLs(t *testing.T) {
	const access, inherit = "system.posix_acl_access", "system.posix_acl_default"
	c, st := newSite(t)
	inHome(t, c)
	set := func(p, name string, v []byte) {
		t.Helper()
		if err := syscall.Setxattr(p, name, v, 0); err != nil {
			t.Fatalf("%s %s: %v", p, name, err)
		}
	}
	set(c.Site, access, acl(1234))
	set(c.Site+"/uploads", inherit, acl(1234))
	set(c.Site+"/index.php", "user.note", []byte("mine"))
	_, err := st.Create(c.Site, "with ACLs", nil)
	must(t, err)
	// New files next to the site inherit an ACL that must not leak into it.
	set(anchorOf(t, c), inherit, acl(4321))

	hack(t, c)
	set(c.Site+"/lib/b.php", access, acl(6666))
	set(c.Site+"/uploads/shell.php", "user.block", []byte("rewind")) // must not prevent the rewind
	must(t, syscall.Removexattr(c.Site+"/index.php", "user.note"))
	hacked := scan(t, c.Site)
	s, err := Apply(c, st, plan(t, c, st))
	must(t, err)
	if s.Warning != "" {
		t.Fatal(s.Warning)
	}
	checkHealed(t, c, st, map[string]string{"uploads/2026/new.jpg": "customer photo"})
	if n, _ := syscall.Getxattr(c.Site+"/lib/b.php", access, nil); n > 0 {
		t.Fatal("the attacker's ACL survived")
	}
	if n, _ := syscall.Getxattr(c.Site+"/uploads/2026/new.jpg", access, nil); n <= 0 {
		t.Fatal("a kept upload lost the ACL that lets the web server read it")
	}
	if n, _ := syscall.Getxattr(s.Other, access, nil); n > 0 {
		t.Fatal("an ACL still opens the hacked copy")
	}
	_, err = Undo(c)
	must(t, err)
	if d := tree.Diff(hacked, scan(t, c.Site)); len(d) != 0 {
		t.Fatalf("undo differs: %v", d)
	}
}

func TestUnsupportedAttribute(t *testing.T) {
	c, st := newSite(t)
	// A file capability, which must never be dropped silently.
	v := []byte{1, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	must(t, syscall.Setxattr(c.Site+"/index.php", "security.capability", v, 0))
	if _, err := st.Create(c.Site, "x", nil); err == nil {
		t.Fatal("took a snapshot that could not be restored completely")
	}
	// Set by an attacker later, it must not prevent a rewind.
	_, err := Apply(c, st, plan(t, c, st))
	must(t, err)
	if _, err := os.Stat(filepath.Join(c.Site, "index.php")); err != nil {
		t.Fatal(err)
	}
	if n, _ := syscall.Getxattr(c.Site+"/index.php", "security.capability", nil); n > 0 {
		t.Fatal("the capability survived")
	}
}
