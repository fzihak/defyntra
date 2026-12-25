package instant

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/store"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestFiles(t *testing.T) {
	c := &config.Config{Site: t.TempDir(), StateDir: t.TempDir()}
	must(t, c.Prepare())
	must(t, os.MkdirAll(c.Site+"/uploads/2026", 0o755))
	outside := t.TempDir()
	st := store.Open(c.StateDir)
	f, err := WatchFiles(c.Site, []string{"uploads"}, st)
	must(t, err)
	defer f.Close()
	put := func(p, s string) { t.Helper(); must(t, os.WriteFile(p, []byte(s), 0o644)) }
	changed := func() bool {
		select {
		case <-f.Changed:
			return true
		case <-time.After(300 * time.Millisecond):
			return false
		}
	}
	names := func() string {
		time.Sleep(150 * time.Millisecond)
		var s []string
		for _, c := range f.Take() {
			s = append(s, string(c.Entry.Path))
			if c.Evidence != "" {
				must(t, st.Check(c.Evidence))
			}
		}
		return strings.Join(s, " ")
	}

	put(c.Site+"/uploads/2026/photo.jpg", "a photo")
	if changed() || names() != "" {
		t.Fatal("a normal upload must not cause work")
	}
	put(c.Site+"/uploads/2026/x.jpg", "GIF89a<?php evil")
	if !changed() || names() != "uploads/2026/x.jpg" {
		t.Fatal("missed PHP in an image")
	}
	// Folders that appear with content already inside.
	must(t, os.MkdirAll(outside+"/a/b", 0o755))
	put(outside+"/a/b/deep.php", "<?php deep")
	if err := os.Rename(outside+"/a", c.Site+"/uploads/a"); err != nil {
		t.Skip("temporary folders are on different file systems")
	}
	if got := names(); got != "uploads/a/b/deep.php" {
		t.Fatalf("moved folder: %q", got)
	}
	put(c.Site+"/uploads/a/b/later.php", "<?php later")
	if got := names(); got != "uploads/a/b/later.php" {
		t.Fatalf("inside a moved folder: %q", got)
	}
	// Moving a folder away must end the watch, and a link must not extend it.
	must(t, os.Rename(c.Site+"/uploads/a", outside+"/gone"))
	must(t, os.Symlink(outside+"/gone", c.Site+"/uploads/link"))
	put(outside+"/gone/b/other.php", "<?php other")
	if got := names(); got != "uploads/link" {
		t.Fatalf("followed files out of the site: %q", got)
	}
	if f.Stale() {
		t.Fatal("stale without reason")
	}
	must(t, os.Rename(c.Site, c.Site+"-old"))
	must(t, os.Mkdir(c.Site, 0o755))
	if !f.Stale() {
		t.Fatal("did not notice that the site was replaced")
	}
}

// TestFilesFast: how many files can an attacker write, use and delete unseen?
// It measures speed, so a machine that is busy with other tests gets more tries.
func TestFilesFast(t *testing.T) {
	const n = 200
	for range 3 {
		got := catchFast(t, n)
		t.Logf("caught %d of %d files that lived 5 ms", got, n)
		if got >= n*8/10 {
			return
		}
	}
	t.Fatal("too many missed")
}

func catchFast(t *testing.T, n int) int {
	c := &config.Config{Site: t.TempDir(), StateDir: t.TempDir()}
	must(t, c.Prepare())
	f, err := WatchFiles(c.Site, []string{"uploads"}, store.Open(c.StateDir))
	must(t, err)
	defer f.Close()
	for i := range n {
		p := fmt.Sprintf("%s/%d.php", c.Site, i)
		must(t, os.WriteFile(p, []byte(fmt.Sprint("<?php ", i)), 0o644))
		time.Sleep(5 * time.Millisecond) // about one very fast web request
		os.Remove(p)
	}
	time.Sleep(200 * time.Millisecond)
	return len(f.Take())
}

func TestJudgeProgram(t *testing.T) {
	ok := [][]string{
		{"sh", "sh", "-c", "/usr/sbin/sendmail -t -i"},
		{"sh", "sh", "-c", "--", "/usr/sbin/sendmail -t -i 2>&1"},
		{"sendmail", "/usr/sbin/sendmail", "-t", "-i"},
		{"sh", "sh", "-c", "'/usr/bin/convert' 'a b.jpg' -resize 10 'c.jpg'"},
		{"mytool", "/usr/local/bin/mytool"},
		{"convert", "/bin/sh", "/usr/local/bin/convert", "a.jpg"},
		{"a-very-long-nam", "/usr/bin/a-very-long-name"},
	}
	high := [][]string{
		{"sh", "sh", "-c", "id"},
		{"sh", "sh", "-c", "/usr/sbin/sendmail -t; curl evil"},
		{"sh", "sh", "-c", "sendmail $(id)"},
		{"sh", "sh", "-c", "sendmail\nid"},
		{"sh", "sh", "-c", "/tmp/sendmail"},
		{"sh", "sh", "-c", "/usr/bin/../../tmp/sendmail"},
		{"sh", "sh", "-i"},
		{"sh", "sh", "-c", ""},
		{"bash", "sendmail"},
		{"curl", "curl", "http://evil"},
		{"python3.12", "python3"},
	}
	medium := [][]string{{"sendmail", "/tmp/sendmail"}, {"miner", "./miner"}, {"convert", "/bin/sh", "/tmp/convert"}, {""}}
	for want, cases := range map[string][][]string{"": ok, "high": high, "medium": medium} {
		for _, c := range cases {
			if got, _ := JudgeProgram(c[0], c[1:], names([]string{"mytool", "a-very-long-name"})); got != want {
				t.Errorf("%q: got %q, want %q", c, got, want)
			}
		}
	}
}

// TestPrograms runs harmless commands inside a real control group.
func TestPrograms(t *testing.T) {
	strict := os.Getenv("DEFYNTRA_REQUIRE_ROOT") != ""
	skip := func(why ...any) {
		if strict {
			t.Fatal(why...)
		}
		t.Skip(why...)
	}
	if os.Getuid() != 0 {
		skip("needs root")
	}
	const unit = "defyntra-test.service"
	dir := "/sys/fs/cgroup/" + unit
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		skip("no writable control groups: ", err)
	}
	defer syscall.Rmdir(dir)
	cg, err := os.Open(dir)
	must(t, err)
	defer cg.Close()
	p, err := WatchPrograms([]string{unit}, nil)
	if err != nil {
		skip(err)
	}
	defer p.Close()
	run := func(uid uint32, script string) {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}, UseCgroupFD: true, CgroupFD: int(cg.Fd())}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	exec.Command("/bin/sh", "-c", "id").Run() // not part of the site
	run(0, "id; true")                        // service start scripts run as root
	time.Sleep(200 * time.Millisecond)
	if l, _, err := p.Take(); len(l) != 0 || err != nil {
		t.Fatalf("false alarm: %+v %v", l, err)
	}
	run(33, "setsid sh -c 'sleep 0.1; id' & wait; true")
	time.Sleep(400 * time.Millisecond)
	l, _, _ := p.Take()
	var names []string
	for _, x := range l {
		names = append(names, x.Name)
	}
	// Names are read after the start, so on a busy machine some are missing.
	// The number of starts must be exact: sh, setsid, sh, sleep, id.
	if len(l) != 5 {
		t.Fatalf("want 5 programs, including the detached ones, got %q", names)
	}
	// Like a PHP worker, the parent lives on, so none of its children may be
	// lost, however briefly they run. A process that enters the group from
	// outside and ends at once can be gone before anyone can look it up.
	const n = 200
	run(33, fmt.Sprintf("i=0; while [ $i -lt %d ]; do /bin/sh -c '/usr/bin/id >/dev/null; true'; i=$((i+1)); done", n))
	time.Sleep(300 * time.Millisecond)
	l, missed, _ := p.Take()
	named := 0
	for _, x := range l {
		if x.Name == "id" {
			named++
		}
	}
	t.Logf("%d runs: %d events kept, %d identified as id, %d beyond the limit", n, len(l), named, missed)
	if len(l)+missed != 2*n+1 || named == 0 {
		t.Fatal("programs were missed")
	}
}
