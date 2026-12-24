package rewind

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/tree"
)

func TestHomeRewindAndUndo(t *testing.T) {
	c, st := newSite(t)
	inHome(t, c)
	hack(t, c)
	hacked := scan(t, c.Site)
	s, err := Apply(c, st, plan(t, c, st))
	must(t, err)
	if s.Warning != "" || filepath.Dir(s.Other) != filepath.Dir(c.StateDir) {
		t.Fatalf("stored in %s, warning %q", s.Other, s.Warning)
	}
	checkHealed(t, c, st, map[string]string{"uploads/2026/new.jpg": "customer photo"})
	_, err = Undo(c)
	must(t, err)
	if len(tree.Diff(hacked, scan(t, c.Site))) != 0 {
		t.Fatal("undo differs")
	}
}

// The owner of a home directory can remove the site, or put anything in its place.
func TestSiteFolderGoneOrReplaced(t *testing.T) {
	for name, attack := range map[string]func(site, victim string) error{
		"removed": func(site, _ string) error { return os.RemoveAll(site) },
		"moved":   func(site, _ string) error { return os.Rename(site, site+"-hidden") },
		"link": func(site, victim string) error {
			os.RemoveAll(site)
			return os.Symlink(victim, site)
		},
		"file": func(site, _ string) error {
			os.RemoveAll(site)
			return os.WriteFile(site, []byte("evil"), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, st := newSite(t)
			inHome(t, c)
			victim := filepath.Dir(c.StateDir) + "/victim"
			must(t, os.Mkdir(victim, 0o755))
			must(t, os.WriteFile(victim+"/system", []byte("important"), 0o644))
			before := scan(t, victim)
			must(t, attack(c.Site, victim))
			must(t, c.Validate()) // freeze must still work
			p := plan(t, c, st)
			if !p.Gone {
				t.Fatal("the plan does not say that the site is gone")
			}
			s, err := Apply(c, st, p)
			must(t, err)
			if s.Warning != "" {
				t.Fatal(s.Warning)
			}
			checkHealed(t, c, st, map[string]string{})
			if len(tree.Diff(before, scan(t, victim))) != 0 {
				t.Fatal("changed something outside the site")
			}
			if _, err := Undo(c); err == nil {
				t.Fatal("undo has nothing to return to")
			}
		})
	}
}

// A crash right after the swap, and then the owner moves the site away. The
// stored state must survive, although the site no longer looks swapped.
func TestCrashThenMoved(t *testing.T) {
	c, st := newSite(t)
	inHome(t, c)
	hack(t, c)
	hacked := scan(t, c.Site)
	_ = st
	killAt(t, c, "exchanged", false, 0)
	must(t, os.Rename(c.Site, c.Site+"-moved"))
	_, err := Recover(c)
	must(t, err)
	all, err := List(c)
	must(t, err)
	if d := tree.Diff(hacked, scan(t, all[0].Other)); len(d) > 1 || len(d) == 1 && d[0].Path != "." {
		t.Fatalf("the previous state is damaged: %v", d)
	}
	if all[0].Warning == "" {
		t.Fatal("no warning about the moved site")
	}
}

// TestSwapRace: the owner keeps replacing the site with a link to a system
// folder while root rewinds. Nothing outside the site may ever change.
func TestSwapRace(t *testing.T) {
	c, st := newSite(t)
	inHome(t, c)
	base := filepath.Dir(c.StateDir)
	victim := base + "/victim"
	must(t, os.MkdirAll(victim+"/uploads/2026", 0o755))
	must(t, os.WriteFile(victim+"/index.php", []byte("system file"), 0o600))
	before := scan(t, victim)

	stop, done := make(chan struct{}), make(chan int)
	go func() {
		n := 0
		for {
			select {
			case <-stop:
				done <- n
				return
			default:
			}
			if os.Rename(c.Site, c.Site+"-real") == nil {
				os.Symlink(victim, c.Site)
				time.Sleep(50 * time.Microsecond)
				if fi, err := os.Lstat(c.Site); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
					os.Remove(c.Site)
				}
				if _, err := os.Lstat(c.Site); err != nil {
					os.Rename(c.Site+"-real", c.Site)
				} else {
					os.RemoveAll(c.Site + "-real")
				}
				n++
			}
			time.Sleep(200 * time.Microsecond)
		}
	}()
	results := map[string]int{}
	for end := time.Now().Add(12 * time.Second); time.Now().Before(end); {
		snap, err := st.Load("")
		must(t, err)
		p, err := Make(c, snap)
		if err != nil {
			results["no plan"]++
			continue
		}
		s, err := Apply(c, st, p)
		switch {
		case err != nil:
			results["refused"]++
		case s.Warning != "":
			results["swapped with a warning"]++
		default:
			results["swapped"]++
		}
	}
	close(stop)
	t.Logf("site replaced %d times; rewinds: %v", <-done, results)
	if results["swapped"]+results["swapped with a warning"] == 0 {
		t.Fatal("the race never reached the swap, so this proved nothing")
	}
	if d := tree.Diff(before, scan(t, victim)); len(d) != 0 {
		t.Fatalf("changed a folder outside the site: %v", d)
	}
	_, err := Recover(c)
	must(t, err)
	_, err = Apply(c, st, plan(t, c, st))
	must(t, err)
	checkHealed(t, c, st, map[string]string{})
}

func TestOpenDir(t *testing.T) {
	d := t.TempDir()
	must(t, os.MkdirAll(d+"/real/sub", 0o755))
	must(t, os.Symlink(d+"/real", d+"/link"))
	for p, ok := range map[string]bool{d + "/real/sub": true, "/": true, d + "/link": false, d + "/link/sub": false, d + "/real/../real": false, "real": false, d + "/none": false} {
		f, err := fsx.OpenDir(p)
		if (err == nil) != ok {
			t.Errorf("%s: %v", p, err)
		}
		if err == nil {
			f.Close()
		}
	}
}

// After a reboot the same disk can have another device number.
func TestRecoverAfterDeviceNumberChanged(t *testing.T) {
	for _, at := range []string{"stage", "half", "ready", "exchanged"} {
		t.Run(at, func(t *testing.T) {
			c, st := newSite(t)
			inHome(t, c)
			hack(t, c)
			hacked := scan(t, c.Site)
			renumber := func() {
				all, err := List(c)
				must(t, err)
				for _, s := range all {
					s.Incoming.Dev += 7
					if s.Outgoing != (fsx.ID{}) {
						s.Outgoing.Dev += 7
					}
					must(t, fsx.WriteJSON(journal(c, s.ID), s))
				}
			}
			killAt(t, c, at, false, 0)
			renumber()
			did, err := Recover(c)
			must(t, err)
			if at != "exchanged" {
				if d := tree.Diff(hacked, scan(t, c.Site)); len(d) != 0 || !strings.Contains(strings.Join(did, " "), "cancelled") {
					t.Fatalf("%v, but nothing was swapped: %v", did, d)
				}
				return
			}
			checkHealed(t, c, st, map[string]string{"uploads/2026/new.jpg": "customer photo"})
			renumber()
			s, err := Undo(c)
			must(t, err)
			if d := tree.Diff(hacked, scan(t, c.Site)); len(d) != 0 || s.Warning != "" {
				t.Fatalf("undo differs: %v %s", d, s.Warning)
			}
		})
	}
}
