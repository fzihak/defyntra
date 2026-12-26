package watch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/server"
)

func TestCheckServer(t *testing.T) {
	c := &config.Config{Site: t.TempDir(), StateDir: t.TempDir(), IntervalSeconds: 30, WebUser: "www-data"}
	if err := c.Prepare(); err != nil {
		t.Fatal(err)
	}
	r := t.TempDir()
	put := func(p, s string) {
		t.Helper()
		os.MkdirAll(filepath.Dir(r+p), 0o755)
		if err := os.WriteFile(r+p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("/etc/passwd", "root:x:0:0::/root:/bin/bash\n")
	put("/etc/shadow", "root:*:1::::::\n")
	put("/etc/group", "root:x:0:\n")
	fresh := func() *Watcher {
		t.Helper()
		w, err := New(c)
		if err != nil {
			t.Fatal(err)
		}
		w.serverRoot = r
		return w
	}
	w := fresh()
	check := func(want string) {
		t.Helper()
		inc, err := w.CheckServer(false)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if inc != nil {
			got = inc.Text(9)
		}
		if want == "" && got != "" || !strings.Contains(got, want) {
			t.Fatalf("want %q, got %q", want, got)
		}
	}
	put("/etc/cron.d/old", "old")
	check("") // nothing was approved yet
	if err := server.Save(c.StateDir, w.st, server.Read(r, c.WebUser)); err != nil {
		t.Fatal(err)
	}
	check("")
	put("/etc/cron.d/evil", "* * * * * root sh\n")
	check(`[medium] cron job "/etc/cron.d/evil": added`)
	check("")
	w = fresh() // a restart does not repeat it
	check("")
	all, err := Incidents(c)
	if err != nil || len(all) != 1 {
		t.Fatal(len(all), err)
	}
	os.Remove(r + "/etc/cron.d/evil")
	var b strings.Builder
	if err := w.st.Copy(&b, all[0].Findings[0].Server.New.Object); err != nil || b.String() != "* * * * * root sh\n" {
		t.Fatalf("no evidence: %q %v", b.String(), err)
	}
	check("")
	put("/etc/cron.d/evil", "* * * * * root sh\n")
	check("evil") // it came back

	put("/etc/nginx/nginx.conf", "for a moment")
	check("")
	os.Remove(r + "/etc/nginx/nginx.conf")
	check("")
	put("/etc/nginx/nginx.conf", "to stay")
	check("")
	check(`web server settings "/etc/nginx/nginx.conf": added`)
	check("")
	port := func(hex string) {
		put("/proc/net/tcp", "h\n 0: 00000000:"+hex+" 0:0 0A 0:0 00:0 0 33 0 1\n")
	}
	port("1001")
	check("")
	port("1002")
	check("")
	port("1003")
	check("TCP 4099") // another port each time does not hide it
}
