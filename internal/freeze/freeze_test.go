package freeze

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/fzihak/defyntra/internal/config"
)

func TestFreezeAndRelease(t *testing.T) {
	c := &config.Config{StateDir: t.TempDir(), WebUser: "nobody", FreezeUnits: []string{"php.service", "idle.service"}}
	if err := c.Prepare(); err != nil {
		t.Fatal(err)
	}
	var calls []string
	fail, running := "", true
	old := run
	defer func() { run = old }()
	run = func(in, name string, args ...string) (string, error) {
		s := name + " " + strings.Join(args, " ")
		calls = append(calls, s+in)
		if fail != "" && strings.Contains(s, fail) || strings.Contains(s, "is-active") && (!running || strings.Contains(s, "idle")) {
			return "", errors.New("failed")
		}
		if strings.HasPrefix(s, "systemctl stop") {
			running = false
		}
		return "", nil
	}

	fail = "nft"
	_, err := Freeze(c)
	if err == nil || running {
		t.Fatalf("a firewall failure must be reported and must not keep PHP running: %v", err)
	}
	fail = ""
	r, err := Freeze(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Stopped) != 1 || r.Stopped[0] != "php.service" {
		t.Fatalf("release would start the wrong units: %v", r.Stopped)
	}
	me := false
	for _, p := range r.Processes {
		me = me || p.PID == os.Getpid() && p.Parent == os.Getppid()
	}
	if !me || r.Network["tcp"] == "" {
		t.Fatal("evidence is incomplete")
	}
	fail = "start"
	if _, err := Release(c); err == nil {
		t.Fatal("release hid a failure")
	}
	fail, calls = "", nil
	if _, err := Release(c); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(calls, "\n"); !strings.Contains(all, "start -- php.service") || strings.Contains(all, "idle") {
		t.Fatalf("wrong commands: %s", all)
	}
	if cur, err := Current(c); cur != nil || err != nil {
		t.Fatalf("still frozen: %v %v", cur, err)
	}
	c.WebUser = "root"
	if _, err := Freeze(c); err == nil {
		t.Fatal("would have blocked root")
	}
}
