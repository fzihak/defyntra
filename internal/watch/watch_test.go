package watch

import (
	"os"
	"strings"
	"testing"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/store"
)

func TestCheck(t *testing.T) {
	c := &config.Config{Site: t.TempDir(), StateDir: t.TempDir(), ContentDirs: []string{"uploads"}}
	put := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(c.Site+"/"+p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.Mkdir(c.Site+"/uploads", 0o755)
	put("index.php", "<?php ok")
	if err := c.Prepare(); err != nil {
		t.Fatal(err)
	}
	st := store.Open(c.StateDir)
	if _, err := st.Create(c.Site, "test", nil); err != nil {
		t.Fatal(err)
	}
	w, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want int) *Incident {
		t.Helper()
		i, err := w.Check()
		if err != nil {
			t.Fatal(err)
		}
		if n := 0; i != nil {
			if n = len(i.Findings); n != want {
				t.Fatalf("want %d findings, got:\n%s", want, i.Text(99))
			}
		} else if want != 0 {
			t.Fatalf("want %d findings, got none", want)
		}
		return i
	}
	check(0)
	put("uploads/photo.jpg", "a normal photo")
	check(0)

	put("uploads/shell.jpg", "GIF89a<?php evil")
	put("uploads/new\nline\xff.php.png", "x")
	i := check(2)
	if i.Findings[0].Level != "high" || i.Findings[0].Evidence == "" {
		t.Fatalf("bad finding %+v", i.Findings[0])
	}
	if strings.Count(i.Text(9), "\n") != 3 {
		t.Fatalf("a file name broke the alert text: %q", i.Text(9))
	}
	os.Remove(c.Site + "/uploads/shell.jpg")
	var saved strings.Builder
	for _, f := range i.Findings {
		if err := st.Copy(&saved, f.Evidence); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(saved.String(), "<?php evil") {
		t.Fatal("evidence is lost after the attacker removed the file")
	}
	check(0) // already reported

	if w, err = New(c); err != nil { // a restart must not repeat alerts
		t.Fatal(err)
	}
	check(0)
	put("uploads/shell.jpg", "GIF89a<?php evil")
	check(1) // came back

	// Same size and restored modification time must not hide a change.
	fi, _ := os.Stat(c.Site + "/index.php")
	put("index.php", "<?php no")
	os.Chtimes(c.Site+"/index.php", fi.ModTime(), fi.ModTime())
	if i = check(1); i.Findings[0].Level != "medium" || i.Number != 3 {
		t.Fatalf("bad incident %+v", i)
	}
	os.Chmod(c.Site+"/uploads/photo.jpg", 0o755)
	check(1)

	// The owner of the parent folder can remove the site or put a link in its place.
	if err := os.Rename(c.Site, c.Site+"-hidden"); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(c.Site + "-hidden")
	if i = check(1); i.Findings[0].Level != "high" || !strings.Contains(i.Text(9), "missing or was replaced") {
		t.Fatalf("bad incident %+v", i)
	}
	os.Symlink("/etc", c.Site)
	check(0) // the same problem, already reported
	os.Remove(c.Site)
	os.Rename(c.Site+"-hidden", c.Site)
	check(4) // everything that is still wrong is reported again
}
