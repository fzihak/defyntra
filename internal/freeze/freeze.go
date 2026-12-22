// Package freeze stops an attack in progress: it records what is running,
// blocks new outgoing connections of the web user, and stops the services that
// execute site code. The web server and SSH keep running.
package freeze

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/fsx"
)

// Process is one running program at the moment of the freeze.
type Process struct {
	PID     int      `json:"pid"`
	Parent  int      `json:"parent"`
	UID     uint32   `json:"uid"`
	Name    string   `json:"name"`
	Exe     string   `json:"exe,omitempty"`
	Args    []string `json:"args,omitempty"`
	Started string   `json:"started,omitempty"` // clock ticks after boot
}

// Record is the evidence and the state of one freeze.
type Record struct {
	ID        string            `json:"id"`
	Time      time.Time         `json:"time"`
	Active    bool              `json:"active"`
	Stopped   []string          `json:"stopped"` // units that were running and must be started again
	Processes []Process         `json:"processes"`
	Network   map[string]string `json:"network"` // raw /proc/net tables
	Problems  []string          `json:"problems,omitempty"`
}

const table = "defyntra_freeze"

// run executes a fixed system command. Tests replace it.
var run = func(stdin string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func path(c *config.Config) string { return filepath.Join(c.StateDir, "freezes", "current.json") }

// Current returns the active freeze, or nil.
func Current(c *config.Config) (*Record, error) {
	var r Record
	err := fsx.ReadJSON(path(c), &r)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return &r, err
}

func webUID(c *config.Config) (int, error) {
	u, err := user.Lookup(c.WebUser)
	if err != nil {
		return 0, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err == nil && uid == 0 {
		err = errors.New("web_user must not be root")
	}
	return uid, err
}

// Freeze does as much as it can and reports every step that failed. Calling
// it again retries the failed steps.
func Freeze(c *config.Config) (*Record, error) {
	uid, err := webUID(c)
	if err != nil {
		return nil, err
	}
	r, err := Current(c)
	if err != nil {
		return nil, err
	}
	if r == nil {
		now := time.Now().UTC()
		r = &Record{ID: now.Format("20060102T150405.000000Z"), Time: now, Active: true}
		// Evidence first: stopping a process destroys it.
		r.Processes = processes()
		r.Network = network()
	}
	r.Problems = nil
	// Save the units before stopping them, so that release knows about them after a crash.
	var stop []string
	for _, u := range c.FreezeUnits {
		if _, err := run("", "systemctl", "is-active", "--quiet", "--", u); err == nil {
			stop = append(stop, u)
			if !contains(r.Stopped, u) {
				r.Stopped = append(r.Stopped, u)
			}
		}
	}
	saveErr := fsx.WriteJSON(path(c), r) // a full disk must not prevent the freeze itself
	if saveErr != nil {
		r.Problems = append(r.Problems, saveErr.Error())
	}
	// "ct state new": answers to visitors still go out, new connections do not.
	rules := fmt.Sprintf("add table inet %[1]s\ndelete table inet %[1]s\ntable inet %[1]s {\n chain output {\n  type filter hook output priority -10; policy accept;\n  meta skuid %[2]d ct state new oifname != \"lo\" counter drop\n }\n}\n", table, uid)
	if _, err := run(rules, "nft", "-f", "-"); err != nil {
		r.Problems = append(r.Problems, err.Error())
	}
	for _, u := range stop {
		if _, err := run("", "systemctl", "stop", "--", u); err != nil {
			r.Problems = append(r.Problems, err.Error())
		}
	}
	if err := fsx.WriteJSON(path(c), r); err != nil && saveErr == nil {
		r.Problems = append(r.Problems, err.Error())
	}
	if len(r.Problems) > 0 {
		return r, errors.New("the freeze is incomplete: " + strings.Join(r.Problems, "; "))
	}
	return r, nil
}

// Release starts the stopped units, opens the network and files the record away.
func Release(c *config.Config) (*Record, error) {
	r, err := Current(c)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, errors.New("the site is not frozen")
	}
	rules := fmt.Sprintf("add table inet %[1]s\ndelete table inet %[1]s\n", table)
	if _, err := run(rules, "nft", "-f", "-"); err != nil {
		return r, err
	}
	for _, u := range r.Stopped {
		if _, err := run("", "systemctl", "start", "--", u); err != nil {
			return r, err // the record stays, so release can be repeated
		}
	}
	r.Active = false
	if err := fsx.WriteJSON(filepath.Join(c.StateDir, "freezes", r.ID+".json"), r); err != nil {
		return r, err
	}
	return r, os.Remove(path(c))
}

// Holding reports whether the network block is really in place. It disappears
// when the server restarts.
func Holding() bool {
	_, err := run("", "nft", "list", "table", "inet", table)
	return err == nil
}

// Leftover lists processes of the web user that survived the freeze.
func Leftover(c *config.Config) []Process {
	uid, err := webUID(c)
	if err != nil {
		return nil
	}
	var out []Process
	for _, p := range processes() {
		if int(p.UID) == uid {
			out = append(out, p)
		}
	}
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func processes() []Process {
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	var out []Process
	for _, d := range dirs {
		pid, err := strconv.Atoi(filepath.Base(d))
		if err != nil {
			continue
		}
		fi, err := os.Stat(d)
		if err != nil {
			continue
		}
		p := Process{PID: pid, UID: fi.Sys().(*syscall.Stat_t).Uid}
		if b, err := os.ReadFile(d + "/stat"); err == nil {
			// The name may contain spaces and brackets, so cut at the last one.
			s := string(b)
			i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
			if i >= 0 && j > i {
				p.Name = s[i+1 : j]
				if f := strings.Fields(s[j+1:]); len(f) > 19 {
					p.Parent, _ = strconv.Atoi(f[1])
					p.Started = f[19]
				}
			}
		}
		p.Exe, _ = os.Readlink(d + "/exe")
		if b, err := os.ReadFile(d + "/cmdline"); err == nil && len(b) > 0 {
			p.Args = strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
		}
		out = append(out, p)
	}
	return out
}

func network() map[string]string {
	out := map[string]string{}
	for _, n := range []string{"tcp", "tcp6", "udp", "udp6"} {
		if b, err := os.ReadFile("/proc/net/" + n); err == nil {
			out[n] = string(b)
		}
	}
	return out
}
