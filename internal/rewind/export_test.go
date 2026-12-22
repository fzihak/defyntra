package rewind

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fzihak/defyntra/internal/tree"
)

func TestExport(t *testing.T) {
	c, st := newSite(t)
	hack(t, c)
	hacked := scan(t, c.Site)
	snap, err := st.Load("")
	must(t, err)
	dest := filepath.Dir(c.StateDir) + "/new"
	_, err = Export(st, snap, c.Site, c.ContentDirs, dest)
	must(t, err)
	if len(tree.Diff(hacked, scan(t, c.Site))) != 0 {
		t.Fatal("the source changed")
	}
	for _, d := range tree.Diff(snap.Files, scan(t, dest)) {
		switch {
		case d.Path == "lib/b.php" && d.What == "permissions" && d.New.Mode == 0o750: // setuid removed
		case d.What == "added" && tree.Within(d.Path, "uploads/2026"):
		default:
			t.Fatalf("unexpected: %s %s", d.Path, d.What)
		}
	}
	if b, err := os.ReadFile(dest + "/uploads/2026/new.jpg"); err != nil || string(b) != "customer photo" {
		t.Fatalf("customer file lost: %v", err)
	}
	if _, err := Export(st, snap, c.Site, c.ContentDirs, dest); err == nil {
		t.Fatal("wrote into an existing directory")
	}

	// A forged snapshot must not write outside the new directory.
	for _, evil := range []tree.Entry{
		{Path: "../escaped", Kind: tree.File, SHA256: snap.Files.Map()["index.php"].SHA256, Mode: 0o644},
		{Path: "/etc/defyntra-escaped", Kind: tree.File, SHA256: snap.Files.Map()["index.php"].SHA256, Mode: 0o644},
	} {
		forged := *snap
		forged.Files = append(append(tree.List{}, snap.Files...), evil)
		d := dest + "-" + tree.Path(filepath.Base(string(evil.Path))).String()[1:5]
		os.RemoveAll(d)
		if _, err := Export(st, &forged, c.Site, c.ContentDirs, d); err == nil {
			t.Fatalf("accepted %s", evil.Path)
		}
	}
	for _, p := range []string{filepath.Dir(dest) + "/escaped", "/etc/defyntra-escaped"} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("escaped to %s", p)
		}
	}
}
