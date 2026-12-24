package watch

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/store"
)

func TestRunAtOnce(t *testing.T) {
	// The interval is long, so whatever is found was found by an event.
	c := &config.Config{Site: t.TempDir(), StateDir: t.TempDir(), ContentDirs: []string{"uploads"}, IntervalSeconds: 3600}
	if err := c.Prepare(); err != nil {
		t.Fatal(err)
	}
	put := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(c.Site+"/"+p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(c.Site+"/uploads", 0o755)
	os.MkdirAll(c.Site+"/plugins", 0o755)
	put("index.php", "<?php ok")
	st := store.Open(c.StateDir)
	if _, err := st.Create(c.Site, "test", nil); err != nil {
		t.Fatal(err)
	}
	w, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	time.Sleep(500 * time.Millisecond)

	texts := func() string {
		all, err := Incidents(c)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, i := range all {
			b.WriteString(i.Text(99))
		}
		return b.String()
	}
	// A deploy with temporary files, under the lock like the real command.
	unlock, err := c.Lock()
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	put("plugins/tmp.php", "<?php temporary")
	time.Sleep(20 * time.Millisecond)
	os.Remove(c.Site + "/plugins/tmp.php")
	put("index.php", "<?php v2")
	if _, err := st.CreateSince(c.Site, "deploy", began, nil); err != nil {
		t.Fatal(err)
	}
	unlock()
	put("uploads/photo.jpg", "photo")
	time.Sleep(7 * time.Second) // the check retries 5 seconds after a busy lock
	if s := texts(); s != "" {
		t.Fatalf("false alarm: %s", s)
	}

	put("uploads/quick.php", "<?php quick evil")
	time.Sleep(20 * time.Millisecond)
	os.Remove(c.Site + "/uploads/quick.php")
	// A plugin that is unpacked, moved and cleaned up is reported once, where it ended.
	os.Mkdir(c.Site+"/upgrade", 0o755)
	put("upgrade/p.php", "<?php plugin")
	time.Sleep(20 * time.Millisecond)
	os.Rename(c.Site+"/upgrade/p.php", c.Site+"/plugins/p.php")
	os.Remove(c.Site + "/upgrade")
	time.Sleep(3 * time.Second)
	s := texts()
	if !strings.Contains(s, `[high] "uploads/quick.php": active file type .php, gone again`) && !strings.Contains(s, `[high] "uploads/quick.php": contains PHP code, gone again`) {
		t.Fatalf("missed a file that lived 20 ms: %s", s)
	}
	if !strings.Contains(s, `"plugins/p.php"`) || strings.Contains(s, "upgrade") {
		t.Fatalf("moved file reported wrongly: %s", s)
	}
	all, _ := Incidents(c)
	saved := &strings.Builder{}
	for _, f := range all[0].Findings {
		if strings.Contains(string(f.Change.Path), "quick") {
			if err := st.Copy(saved, f.Evidence); err != nil || saved.String() != "<?php quick evil" {
				t.Fatalf("no evidence: %v", err)
			}
		}
	}
	if h := Health(c, time.Now()); !strings.Contains(h, "file changes at once") || !strings.Contains(h, "WARNING: programs") {
		t.Fatalf("health: %s", h)
	}
	if h := Health(c, time.Now().Add(24*time.Hour)); !strings.Contains(h, "NOT RUNNING") {
		t.Fatalf("health: %s", h)
	}
}
