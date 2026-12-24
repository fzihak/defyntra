package rewind

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/store"
	"github.com/fzihak/defyntra/internal/tree"
)

const web = 33 // www-data on Debian and Ubuntu

// newSite makes a small WordPress-like site. It needs root, and a place where
// only root controls the parent directories, so /tmp will not do.
func newSite(t testing.TB) (*config.Config, *store.Store) {
	t.Helper()
	if os.Getuid() != 0 {
		if os.Getenv("DEFYNTRA_REQUIRE_ROOT") != "" {
			t.Fatal("these tests must run as root here")
		}
		t.Skip("needs root")
	}
	base, err := os.MkdirTemp("/var/lib", "defyntra-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	os.Chmod(base, 0o755)
	c := &config.Config{Site: base + "/www/site", StateDir: base + "/state", ContentDirs: []string{"uploads"}, IntervalSeconds: 30}
	for p, s := range map[string]string{"index.php": "<?php echo 'shop';", "lib/a.php": "<?php // a", "lib/b.php": "<?php // b", "uploads/old.jpg": "old photo", "empty": "", "!first.txt": "sorts before the top", "নাম.txt": "bangla", "bad\xff\n.txt": "bytes"} {
		write(t, c, p, s)
	}
	must(t, os.Symlink("lib/a.php", c.Site+"/link"))
	must(t, os.Chmod(c.Site+"/lib/b.php", os.ModeSetuid|0o750))
	must(t, os.Lchown(c.Site+"/uploads", web, web))
	must(t, os.Chmod(c.Site+"/uploads", os.ModeSetgid|0o775))
	must(t, c.Validate())
	must(t, c.CheckSite())
	must(t, c.Prepare())
	st := store.Open(c.StateDir)
	_, err = st.Create(c.Site, "test", nil)
	must(t, err)
	return c, st
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t testing.TB, c *config.Config, p, s string) {
	t.Helper()
	p = filepath.Join(c.Site, p)
	must(t, os.MkdirAll(filepath.Dir(p), 0o755))
	must(t, os.WriteFile(p, []byte(s), 0o644))
}

func scan(t testing.TB, dir string) tree.List {
	t.Helper()
	r, err := os.OpenRoot(dir)
	must(t, err)
	defer r.Close()
	l, err := tree.Scan(r, tree.Options{})
	must(t, err)
	return l
}

func plan(t testing.TB, c *config.Config, st *store.Store) *Plan {
	t.Helper()
	snap, err := st.Load("")
	must(t, err)
	p, err := Make(c, snap)
	must(t, err)
	return p
}

func hack(t testing.TB, c *config.Config) {
	write(t, c, "index.php", "<?php echo 'HACKED';")
	must(t, os.Remove(c.Site+"/lib/a.php"))
	write(t, c, "uploads/shell.php", "<?php evil();")
	write(t, c, "uploads/fake.jpg", "GIF89a <?PHP evil();")
	write(t, c, "uploads/2026/new.jpg", "customer photo")
	write(t, c, "wp-evil.php", "<?php evil();")
	must(t, os.Symlink("/etc/passwd", c.Site+"/uploads/steal"))
	must(t, syscall.Mkfifo(c.Site+"/uploads/pipe", 0o666))
}

// checkHealed asserts the promise a rewind makes.
func checkHealed(t testing.TB, c *config.Config, st *store.Store, want map[string]string) {
	t.Helper()
	snap, err := st.Load("")
	must(t, err)
	for _, d := range tree.Diff(snap.Files, scan(t, c.Site)) {
		if d.What != "added" {
			t.Fatalf("%s is %s after the rewind", d.Path, d.What)
		}
		if d.New.Kind == tree.File {
			b, err := os.ReadFile(filepath.Join(c.Site, string(d.Path)))
			must(t, err)
			if want[string(d.Path)] != string(b) {
				t.Fatalf("unexpected file survived: %s", d.Path)
			}
			delete(want, string(d.Path))
		}
	}
	if len(want) > 0 {
		t.Fatalf("lost customer files: %v", want)
	}
}

func TestRewindAndUndo(t *testing.T) {
	c, st := newSite(t)
	hack(t, c)
	hacked := scan(t, c.Site)
	p := plan(t, c, st)
	if len(tree.Diff(hacked, scan(t, c.Site))) != 0 {
		t.Fatal("making a plan changed the site")
	}
	s, err := Apply(c, st, p)
	must(t, err)
	if s.Warning != "" || len(s.Late) != 0 {
		t.Fatalf("warning %q, late %v", s.Warning, s.Late)
	}
	checkHealed(t, c, st, map[string]string{"uploads/2026/new.jpg": "customer photo"})
	if fi, _ := os.Stat(c.Site + "/lib/b.php"); fi.Mode() != 0o750|os.ModeSetuid {
		t.Fatalf("mode not restored: %v", fi.Mode())
	}
	if fi, _ := os.Stat(s.Other); fi.Mode().Perm() != 0o700 {
		t.Fatalf("hacked copy is readable: %v", fi.Mode())
	}
	if plan(t, c, st).Count("restore") != 0 {
		t.Fatal("a second plan still wants changes")
	}
	healed := scan(t, c.Site)
	_, err = Undo(c)
	must(t, err)
	if d := tree.Diff(hacked, scan(t, c.Site)); len(d) != 0 {
		t.Fatalf("undo did not return the exact state: %v", d)
	}
	_, err = Undo(c)
	must(t, err)
	if d := tree.Diff(healed, scan(t, c.Site)); len(d) != 0 {
		t.Fatalf("second undo differs: %v", d)
	}
}

func TestPlanIDTracksWhatMatters(t *testing.T) {
	c, st := newSite(t)
	hack(t, c)
	id := plan(t, c, st).ID
	write(t, c, "uploads/another.jpg", "photo")
	if plan(t, c, st).ID != id {
		t.Fatal("a new upload invalidated the plan")
	}
	write(t, c, "index.php", "<?php // changed again")
	if plan(t, c, st).ID == id {
		t.Fatal("a new change did not invalidate the plan")
	}
}

func TestRefusals(t *testing.T) {
	c, st := newSite(t)
	hack(t, c)
	before := scan(t, c.Site)
	unchanged := func(name string) {
		t.Helper()
		if d := tree.Diff(before, scan(t, c.Site)); len(d) != 0 {
			t.Fatalf("%s: a refused rewind changed the site: %v", name, d)
		}
		left, _ := filepath.Glob(filepath.Dir(c.Site) + "/" + prefix + "*")
		if len(left) != 0 {
			t.Fatalf("%s: left %v", name, left)
		}
	}

	parent := filepath.Dir(c.Site)
	must(t, os.Chmod(parent, 0o777))
	if _, err := Apply(c, st, plan(t, c, st)); err == nil {
		t.Fatal("accepted a parent directory that everyone can change")
	}
	unchanged("parent")
	must(t, os.Chmod(parent, 0o755))

	snap, err := st.Load("")
	must(t, err)
	sha := snap.Files.Map()["index.php"].SHA256
	obj := filepath.Join(c.StateDir, "objects", sha[:2], sha)
	good, err := os.ReadFile(obj)
	must(t, err)
	must(t, os.WriteFile(obj, []byte("damaged"), 0o600))
	if _, err := Apply(c, st, plan(t, c, st)); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("used a damaged object: %v", err)
	}
	unchanged("damaged object")
	must(t, os.WriteFile(obj, good, 0o600))

	if err := syscall.Setxattr(c.Site+"/index.php", "user.test", []byte("1"), 0); err == nil {
		if _, err := Make(c, snap); !errors.Is(err, tree.ErrXattrs) {
			t.Fatalf("ignored extended attributes: %v", err)
		}
	}
}

// TestLateWrites: a file that arrives after the plan must never disappear.
func TestLateWrites(t *testing.T) {
	c, st := newSite(t)
	defer func() { step = func(string) {} }()
	step = func(s string) {
		if s == "ready" {
			write(t, c, "uploads/late.jpg", "late photo")
		}
	}
	s, err := Apply(c, st, plan(t, c, st))
	must(t, err)
	b, err := os.ReadFile(s.Other + "/uploads/late.jpg")
	if err != nil || string(b) != "late photo" || fmt.Sprint(s.Late) != `["uploads" "uploads/late.jpg"]` && fmt.Sprint(s.Late) != `["uploads/late.jpg"]` {
		t.Fatalf("late file not kept and reported: %v %v", s.Late, err)
	}
}

// TestDiskFull uses a real, tiny file system.
func TestDiskFull(t *testing.T) {
	c, st := newSite(t)
	small := filepath.Dir(filepath.Dir(c.Site)) + "/small"
	must(t, os.Mkdir(small, 0o755))
	if err := syscall.Mount("tmpfs", small, "tmpfs", 0, "size=70m,mode=755"); err != nil {
		t.Fatal(err)
	}
	defer syscall.Unmount(small, syscall.MNT_DETACH)
	c.Site = small + "/www/site"
	write(t, c, "big.bin", strings.Repeat("x", 3<<20))
	_, err := st.Create(c.Site, "small", nil)
	must(t, err)
	write(t, c, "big.bin", "hacked")
	before := scan(t, c.Site)
	defer func() { step = func(string) {} }()
	step = func(s string) { // passes the space check, then someone fills the disk
		if s == "stage" {
			f, _ := os.Create(small + "/filler")
			for err := error(nil); err == nil; {
				_, err = f.Write(make([]byte, 1<<16))
			}
			f.Close()
		}
	}
	if _, err := Apply(c, st, plan(t, c, st)); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("want disk full, got %v", err)
	}
	if d := tree.Diff(before, scan(t, c.Site)); len(d) != 0 {
		t.Fatalf("site changed: %v", d)
	}
	step = func(string) {}
	if _, err := Apply(c, st, plan(t, c, st)); err == nil || !strings.Contains(err.Error(), "disk space") {
		t.Fatalf("want refusal, got %v", err)
	}
	must(t, os.Remove(small+"/filler"))
	_, err = Apply(c, st, plan(t, c, st))
	must(t, err)
	checkHealed(t, c, st, map[string]string{})
}

// TestHelper is the child process that gets killed. It is not a test by itself.
func TestHelper(t *testing.T) {
	at := os.Getenv("DEFYNTRA_KILL_AT")
	if at == "" {
		t.Skip("helper")
	}
	base := os.Getenv("DEFYNTRA_BASE")
	c := &config.Config{Site: base + "/www/site", StateDir: base + "/state", ContentDirs: []string{"uploads"}, IntervalSeconds: 30}
	step = func(s string) {
		if s == at {
			syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		}
	}
	unlock, err := c.Lock()
	must(t, err)
	defer unlock()
	if os.Getenv("DEFYNTRA_UNDO") != "" {
		_, err = Undo(c)
	} else {
		_, err = Apply(c, store.Open(c.StateDir), plan(t, c, store.Open(c.StateDir)))
	}
	must(t, err)
}

func killAt(t *testing.T, c *config.Config, point string, undo bool, after time.Duration) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelper$")
	cmd.Env = append(os.Environ(), "DEFYNTRA_KILL_AT="+point, "DEFYNTRA_BASE="+filepath.Dir(c.StateDir))
	if undo {
		cmd.Env = append(cmd.Env, "DEFYNTRA_UNDO=1")
	}
	must(t, cmd.Start())
	if after > 0 {
		time.Sleep(after)
		cmd.Process.Kill()
	}
	err := cmd.Wait()
	if after == 0 && (err == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL) {
		t.Fatalf("child was not killed at %q: %v", point, err)
	}
}

// settle recovers, then checks that the site is exactly one of two states.
func settle(t *testing.T, c *config.Config, a, b tree.List) string {
	t.Helper()
	live := scan(t, c.Site)
	unlock, err := c.Lock()
	must(t, err)
	defer unlock()
	_, err = Recover(c)
	must(t, err)
	if len(tree.Diff(live, scan(t, c.Site))) != 0 {
		t.Fatal("recovery changed the live site")
	}
	if again, err := Recover(c); err != nil || len(again) != 0 {
		t.Fatalf("recovery is not finished: %v %v", again, err)
	}
	switch {
	case len(tree.Diff(a, live)) == 0:
		return "before"
	case len(tree.Diff(b, live)) == 0:
		return "after"
	}
	t.Fatal("the site is in neither state")
	return ""
}

func anchorOf(t testing.TB, c *config.Config) string {
	t.Helper()
	a, err := fsx.Anchor(c.Site)
	must(t, err)
	return a
}

// inHome gives the folder above the site to the web user, as in /home/user/public_html.
func inHome(t testing.TB, c *config.Config) {
	t.Helper()
	must(t, os.Chown(filepath.Dir(c.Site), web, web))
	must(t, c.CheckSite())
	if a, err := fsx.Anchor(c.Site); err != nil || a != filepath.Dir(c.StateDir) {
		t.Fatalf("anchor %q %v", a, err)
	}
}

func TestCrashAtEveryStep(t *testing.T) {
	t.Run("plain", func(t *testing.T) { crashAtEveryStep(t, func(testing.TB, *config.Config) {}) })
	t.Run("home", func(t *testing.T) { crashAtEveryStep(t, inHome) })
}

func crashAtEveryStep(t *testing.T, place func(testing.TB, *config.Config)) {
	want := map[string]string{"journal": "before", "stage": "before", "half": "before", "built": "before", "verified": "before", "ready": "before", "exchanged": "after"}
	for point, state := range want {
		t.Run(point, func(t *testing.T) {
			c, st := newSite(t)
			place(t, c)
			hack(t, c)
			hacked := scan(t, c.Site)
			healed := plan(t, c, st).target
			killAt(t, c, point, false, 0)
			if got := settle(t, c, hacked, healed); got != state {
				t.Fatalf("site is in state %q", got)
			}
			left, _ := filepath.Glob(anchorOf(t, c) + "/" + prefix + "*")
			if n := map[string]int{"before": 0, "after": 1}[state]; len(left) != n {
				t.Fatalf("stored states: %v", left)
			}
			if state == "before" {
				_, err := Apply(c, st, plan(t, c, st))
				must(t, err)
			}
			checkHealed(t, c, st, map[string]string{"uploads/2026/new.jpg": "customer photo"})
			_, err := Undo(c)
			must(t, err)
			if len(tree.Diff(hacked, scan(t, c.Site))) != 0 {
				t.Fatal("undo after a crash lost something")
			}
		})
	}
	for _, point := range []string{"journal", "ready", "exchanged"} {
		t.Run("undo-"+point, func(t *testing.T) {
			c, st := newSite(t)
			place(t, c)
			hack(t, c)
			hacked := scan(t, c.Site)
			s, err := Apply(c, st, plan(t, c, st))
			must(t, err)
			healed := scan(t, c.Site)
			killAt(t, c, point, true, 0)
			if settle(t, c, healed, hacked) == "before" {
				if fi, err := os.Stat(s.Other); err != nil || fi.Mode().Perm() != 0o700 {
					t.Fatalf("stored state lost or open: %v", err)
				}
				_, err := Undo(c)
				must(t, err)
			}
			if len(tree.Diff(hacked, scan(t, c.Site))) != 0 {
				t.Fatal("undo lost something")
			}
		})
	}
}

// TestManyAttacks repeats random damage, random kills and rewinds.
// DEFYNTRA_ROUNDS=1000 runs the release gate from the plan.
func TestManyAttacks(t *testing.T) {
	rounds, _ := strconv.Atoi(os.Getenv("DEFYNTRA_ROUNDS"))
	if rounds == 0 {
		rounds = 25
	}
	seed, _ := strconv.ParseInt(os.Getenv("DEFYNTRA_SEED"), 10, 64)
	if seed == 0 {
		seed = time.Now().UnixNano()
	}
	t.Logf("seed %d, %d rounds", seed, rounds)
	R := rand.New(rand.NewSource(seed))
	c, st := newSite(t)
	if seed%2 == 0 {
		inHome(t, c)
	}
	original := []string{"index.php", "lib/a.php", "lib/b.php", "uploads/old.jpg", "empty", "নাম.txt", "bad\xff\n.txt", "link", "lib", "uploads"}
	uploads := map[string]string{}
	kills := map[string]int{}
	for i := 0; i < rounds; i++ {
		for n := R.Intn(6) + 1; n > 0; n-- {
			p := filepath.Join(c.Site, original[R.Intn(len(original))])
			switch R.Intn(6) {
			case 0:
				if !strings.HasSuffix(p, "/uploads") { // keep customer photos findable
					must(t, os.RemoveAll(p))
				}
			case 1:
				if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
					must(t, os.WriteFile(p, []byte(fmt.Sprint("evil ", i)), 0o644))
				}
			case 2:
				write(t, c, fmt.Sprintf("uploads/s%d.php.jpg", R.Int()), "<?php evil")
			case 3:
				write(t, c, fmt.Sprintf("evil%d/x/y.php", R.Int()), "evil")
			case 4:
				if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink == 0 {
					must(t, os.Chmod(p, 0o777))
				}
			case 5:
				os.Symlink("/etc", filepath.Join(c.Site, "uploads", fmt.Sprint("l", R.Int())))
			}
		}
		if len(uploads) < 200 {
			name := fmt.Sprintf("uploads/p%d.jpg", i)
			uploads[name] = fmt.Sprint("photo ", i)
			write(t, c, name, uploads[name])
		}
		hacked := scan(t, c.Site)
		if R.Intn(4) == 0 {
			healed := plan(t, c, st).target
			killAt(t, c, "never", false, time.Duration(R.Intn(250)+1)*time.Millisecond)
			kills[settle(t, c, hacked, healed)]++
		}
		p := plan(t, c, st)
		s, err := Apply(c, st, p)
		must(t, err)
		copyOf := map[string]string{}
		for k, v := range uploads {
			copyOf[k] = v
		}
		checkHealed(t, c, st, copyOf)
		if p.Count("restore")+p.Count("set-aside") > 0 { // the hacked state must be intact as evidence
			d := tree.Diff(p.live, scan(t, s.Other))
			for _, x := range d {
				if x.Path != "." {
					t.Fatalf("round %d: stored state differs: %s %s", i, x.Path, x.What)
				}
			}
		}
		all, err := List(c)
		must(t, err)
		for _, old := range all { // keep the test disk small
			if old.Status == applied {
				os.RemoveAll(old.Other)
			}
			os.Remove(journal(c, old.ID))
		}
	}
	t.Logf("random kills: %v", kills)
}

func TestPlaceChecks(t *testing.T) {
	c, _ := newSite(t)
	if err := fsx.TrustedParents("relative"); err == nil {
		t.Fatal("accepted a relative path")
	}
	if err := fsx.TrustedParents("/tmp/x"); err == nil {
		t.Fatal("/tmp is not trusted")
	}
	m := filepath.Join(c.Site, "uploads")
	must(t, syscall.Mount("tmpfs", m, "tmpfs", 0, "size=1m"))
	defer syscall.Unmount(m, syscall.MNT_DETACH)
	if err := checkPlace(c); err == nil {
		t.Fatal("accepted a mount inside the site")
	}
}
