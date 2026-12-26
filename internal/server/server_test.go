package server

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fzihak/defyntra/internal/store"
)

var key1 = "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("an ed25519 key for tests, number 1"))
var key2 = "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("an ed25519 key for tests, number 2"))

func put(t *testing.T, root, p, s string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(root+p), 0o755)
	if err := os.WriteFile(root+p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func machine(t *testing.T) string {
	r := t.TempDir()
	put(t, r, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nsam:x:1000:1000::/home/sam:/bin/bash\n")
	put(t, r, "/etc/shadow", "root:*:1::::::\nwww-data:*:1::::::\nsam:$y$abc:1::::::\n")
	put(t, r, "/etc/group", "root:x:0:\nsudo:x:27:sam\nwww-data:x:33:\nstaff:x:50:sam\n")
	put(t, r, "/etc/sudoers", "root ALL=(ALL) ALL\n")
	put(t, r, "/etc/ssh/sshd_config", "PermitRootLogin no\n")
	put(t, r, "/etc/systemd/system/shop.service", "[Service]\nExecStart=/bin/true\n")
	put(t, r, "/etc/nginx/nginx.conf", "user www-data;\n")
	put(t, r, "/home/sam/.ssh/authorized_keys", "# mine\n"+key1+" sam@laptop\n")
	put(t, r, "/proc/net/tcp", "  sl  local_address rem_address   st\n   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 2\n")
	return r
}

func texts(c []Change) string {
	var b strings.Builder
	for _, x := range c {
		fmt.Fprintf(&b, "[%s] %s: %s\n", x.Level(), x.Item(), x.What)
	}
	return b.String()
}

func TestChanges(t *testing.T) {
	r := machine(t)
	old := Read(r, "www-data")
	for _, i := range old {
		if strings.HasPrefix(i.Value, "unreadable") {
			t.Errorf("a normal machine: %s", i)
		}
	}
	if d := Diff(old, Read(r, "www-data")); len(d) != 0 {
		t.Fatalf("changes without a change: %s", texts(d))
	}
	for _, c := range []struct {
		do   func()
		want string
	}{
		{func() { put(t, r, "/root/.ssh/authorized_keys", key2+" evil\n") }, `[high] SSH key "SHA256:`},
		{func() { put(t, r, "/var/www/.ssh/authorized_keys2", key2+"\n") }, `/var/www/.ssh/authorized_keys2": added`},
		{func() {
			put(t, r, "/home/sam/.ssh/authorized_keys", `command="echo \"a b\"",no-pty `+key1+"\n")
		}, `/home/sam/.ssh/authorized_keys": changed`},
		{func() { put(t, r, "/home/sam/.ssh/authorized_keys", "future-type AAAA\n") }, `[high] SSH key "unusual line `},
		{func() {
			put(t, r, "/etc/ssh/sshd_config.d/x.conf", "authorizedkeysfile=/etc/keys/%u .ssh/other\n")
			put(t, r, "/etc/keys/root", key2+"\n")
		}, `in /etc/keys/root": added`},
		{func() {
			put(t, r, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nsam:x:1000:1000::/home/sam:/bin/bash\nhelp:x:0:0::/:/bin/sh\n")
		}, `[high] user "help" (uid 0, home /, shell /bin/sh): added`},
		{func() { put(t, r, "/etc/shadow", "root:$y$new:1::::::\nwww-data::1::::::\nsam:$y$abc:1::::::\n") }, `[high] password of "www-data" (NONE, so anyone can log in): changed`},
		{func() { put(t, r, "/etc/group", "root:x:0:\nsudo:x:27:sam,www-data\nwww-data:x:33:\n") }, `[high] member of a powerful group: "www-data in sudo": added`},
		{func() { put(t, r, "/etc/sudoers.d/x", "www-data ALL=(ALL) NOPASSWD: ALL\n") }, `[high] sudo rules "/etc/sudoers.d/x": added`},
		{func() { put(t, r, "/var/spool/cron/crontabs/www-data", "* * * * * sh\n") }, `[high] cron job "/var/spool/cron/crontabs/www-data": added`},
		{func() { put(t, r, "/etc/cron.d/x", "* * * * * root sh\n") }, `[medium] cron job "/etc/cron.d/x": added`},
		{func() { os.Symlink("/lib/x.service", r+"/etc/systemd/system/x.service") }, `[medium] service "/etc/systemd/system/x.service (link)" (leads to /lib/x.service): added`},
		{func() { put(t, r, "/var/www/.config/systemd/user/a.service", "") }, `[high] service "/var/www/.config`},
		{func() { put(t, r, "/etc/ld.so.preload", "/tmp/x.so\n") }, `[high] startup file "/etc/ld.so.preload": added`},
		{func() { put(t, r, "/home/sam/.bashrc", "evil\n") }, `startup file "/home/sam/.bashrc": added`},
		{func() { put(t, r, "/etc/nginx/nginx.conf", "user root;\n") }, `web server settings "/etc/nginx/nginx.conf": changed`},
		{func() { os.Chmod(r+"/etc/sudoers", 0o666) }, `sudo rules "/etc/sudoers": changed`},
		{func() { os.Remove(r + "/etc/systemd/system/shop.service") }, `[medium] service "/etc/systemd/system/shop.service": removed`},
		{func() {
			put(t, r, "/proc/net/tcp6", "h\n   0: 00000000000000000000000000000000:115C 0:0 0A 0:0 00:0 0    33        0 1\n")
		}, `[high] open port "TCP 4444 by www-data": added`},
	} {
		before := Read(r, "www-data")
		c.do()
		if got := texts(Diff(before, Read(r, "www-data"))); !strings.Contains(got, c.want) {
			t.Errorf("want %s\n got %s", c.want, got)
		}
	}
	if strings.Contains(texts(Diff(nil, Read(r, "www-data"))), "8080") {
		t.Error("a port for this machine only is listed")
	}
}

// Everything here is made by the owner of a home directory. Nothing may block,
// crash, use a lot of memory or stay silent.
func TestHostileHome(t *testing.T) {
	r := machine(t)
	h := r + "/home/sam"
	old := Read(r, "www-data")
	check := func(name, want string) {
		t.Helper()
		done := make(chan []Item)
		go func() { done <- Read(r, "www-data") }()
		select {
		case now := <-done:
			if got := texts(Diff(old, now)); !strings.Contains(got, want) || strings.Contains(got, "\x1b") || strings.Contains(got, "\xff") {
				t.Errorf("%s: want %s\n got %q", name, want, got)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: blocked", name)
		}
	}
	os.Remove(h + "/.ssh/authorized_keys")
	syscall.Mkfifo(h+"/.ssh/authorized_keys", 0o600)
	check("pipe", "cannot be read: not a regular file")
	os.Remove(h + "/.ssh/authorized_keys")
	os.Symlink("/dev/zero", h+"/.ssh/authorized_keys")
	check("device", "cannot be read: not a regular file")
	os.Remove(h + "/.ssh/authorized_keys")
	os.Symlink("authorized_keys", h+"/.ssh/authorized_keys")
	check("loop", "too many levels")
	os.Remove(h + "/.ssh/authorized_keys")
	os.WriteFile(h+"/.ssh/authorized_keys", nil, 0o600)
	os.Truncate(h+"/.ssh/authorized_keys", 1<<40)
	check("huge", "cannot be read: too large to check")
	put(t, r, "/home/sam/real", key2+"\n")
	os.Remove(h + "/.ssh/authorized_keys")
	os.Symlink(h+"/real", h+"/.ssh/authorized_keys")
	check("link to keys", "[high] SSH key \"SHA256:")

	units := h + "/.config/systemd/user"
	os.MkdirAll(filepath.Dir(units), 0o755)
	syscall.Mkfifo(units, 0o600)
	check("pipe as folder", "/.config/systemd/user\" (cannot be read")
	os.Remove(units)
	os.Mkdir(units, 0o755)
	os.WriteFile(units+"/\x1b[2J\n\xff.service", nil, 0o644)
	check("strange name", `\x1b[2J\n\xff.service`)
	for i := range maxDir + 1 {
		os.WriteFile(fmt.Sprintf("%s/%d", units, i), nil, 0o644)
	}
	check("many files", "too many files")
	os.RemoveAll(units)
	os.MkdirAll(units+strings.Repeat("/d", 200), 0o755)
	check("deep", "too many files or folders")
	os.RemoveAll(units)
	os.Mkdir(units, 0o755)
	for i := range 90 {
		p := fmt.Sprintf("%s/%d", units, i)
		os.WriteFile(p, nil, 0o644)
		os.Truncate(p, maxFile)
	}
	check("much data", "too large to check")
	for _, i := range Read(r, "www-data") { // the system itself is read first
		if strings.HasPrefix(i.Name, "/etc/") && strings.HasPrefix(i.Value, "unreadable") {
			t.Errorf("a home hides %s", i)
		}
	}
}

func TestSnapUpdate(t *testing.T) {
	r := machine(t)
	const d = "/etc/systemd/system/"
	put(t, r, d+"snap-core22-1.mount", "[Mount]\n")
	put(t, r, d+"snap.lxd.daemon.service", "Requires=snap-lxd-10.mount\n")
	os.MkdirAll(r+d+"multi-user.target.wants", 0o755)
	os.Symlink(d+"snap-core22-1.mount", r+d+"multi-user.target.wants/snap-core22-1.mount")
	old := Read(r, "www-data")
	os.Remove(r + d + "snap-core22-1.mount")
	put(t, r, d+"snap-core22-2.mount", "[Mount]\n")
	put(t, r, d+"snap.lxd.daemon.service", "Requires=snap-lxd-11.mount\n")
	if got := texts(Diff(old, Read(r, "www-data"))); got != "" {
		t.Errorf("an automatic update of a snap is reported: %s", got)
	}
	os.Symlink("/tmp/evil.service", r+d+"multi-user.target.wants/snap-core22-3.mount")
	put(t, r, d+"snap.lxd.daemon.service", "Requires=snap-lxd-11.mount\nExecStart=/tmp/evil\n")
	if got := Diff(old, Read(r, "www-data")); len(got) != 2 {
		t.Errorf("hidden behind the name of a snap: %s", texts(got))
	}
}

func TestSave(t *testing.T) {
	r, dir := machine(t), t.TempDir()
	for _, d := range []string{"tmp", "objects"} {
		os.Mkdir(dir+"/"+d, 0o700)
	}
	if _, err := Load(dir); !errors.Is(err, ErrNone) {
		t.Fatal(err)
	}
	st := store.Open(dir)
	os.WriteFile(r+"/etc/cron.d", nil, 0o644) // not a folder: must also survive saving
	items := Read(r, "www-data")
	id := ID(items)
	if err := Save(dir, st, items); err != nil {
		t.Fatal(err)
	}
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := Read(r, "www-data")
	if d := Diff(s.Items, now); len(d) != 0 || ID(now) != id || ID(s.Items) != id {
		t.Fatalf("saved state differs: %s", texts(d))
	}
	var b strings.Builder
	for _, i := range s.Items {
		if i.Name == "/etc/sudoers" {
			if err := st.Copy(&b, i.Object); err != nil {
				t.Fatal(err)
			}
		}
	}
	if b.String() != "root ALL=(ALL) ALL\n" {
		t.Fatalf("no copy: %q", b.String())
	}
	if b, _ := os.ReadFile(dir + "/server.json"); strings.Contains(string(b), "$y$") {
		t.Fatal("a password hash was saved")
	}
	put(t, r, "/etc/cron.daily/x", "")
	if ID(Read(r, "www-data")) == id {
		t.Fatal("another state has the same ID")
	}
}
