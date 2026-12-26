package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/store"
)

// version changes when Read lists new kinds of things, which would otherwise
// all look like an attack after an update of Defyntra.
const version = 1

// State is what a person approved as clean.
type State struct {
	Version int       `json:"version"`
	Saved   time.Time `json:"saved"`
	Items   []Item    `json:"items"`
}

// ErrNone means that nothing was approved yet.
var ErrNone = errors.New("the server is not watched yet; run: defyntra server")

func path(stateDir string) string { return filepath.Join(stateDir, "server.json") }

// Load returns the approved state.
func Load(stateDir string) (*State, error) {
	var s State
	if err := fsx.ReadJSON(path(stateDir), &s); errors.Is(err, os.ErrNotExist) {
		return nil, ErrNone
	} else if err != nil {
		return nil, err
	}
	if s.Version != version {
		return nil, fmt.Errorf("%w (it was saved by another version of Defyntra)", ErrNone)
	}
	return &s, nil
}

// ID names a state, so that what was shown is what gets approved.
func ID(items []Item) string {
	plain := slices.Clone(items)
	for i := range plain {
		plain[i].Object, plain[i].Detail = "", ""
	}
	b, err := json.Marshal(plain)
	if err != nil {
		panic(err)
	}
	return digest(b)[:12]
}

// Save approves items. Copies of the files are kept, to compare with later.
func Save(stateDir string, st *store.Store, items []Item) error {
	for i := range items {
		if err := Keep(st, &items[i]); err != nil {
			return err
		}
	}
	return fsx.WriteJSON(path(stateDir), State{version, time.Now().UTC(), items})
}

// Size is how much Keep would store.
func (i *Item) Size() int { return len(i.raw) }

// Keep stores the content of a file that was just read.
func Keep(st *store.Store, i *Item) error {
	if i.raw == nil || i.Object != "" {
		return nil
	}
	sha := digest(i.raw)
	if st.Check(sha) != nil {
		b, err := st.Begin()
		if err != nil {
			return err
		}
		defer b.Abort()
		if _, err := b.Write(i.raw); err != nil {
			return err
		}
		if err := b.Commit(sha); err != nil {
			return err
		}
	}
	i.Object = sha
	return nil
}

// Change is one difference from the approved state.
type Change struct {
	What string `json:"what"` // added, changed, removed
	Old  *Item  `json:"old,omitempty"`
	New  *Item  `json:"new,omitempty"`
}

// Item returns the newest side.
func (c Change) Item() *Item {
	if c.New != nil {
		return c.New
	}
	return c.Old
}

// Key is the same for the same change.
func (c Change) Key() string {
	k := c.What + " " + c.Item().Area + " " + c.Item().Name
	if c.New != nil {
		k += " " + c.New.Value
	}
	return k
}

// Diff compares two sorted lists.
func Diff(old, now []Item) []Change {
	var out []Change
	for i, j := 0, 0; i < len(old) || j < len(now); {
		order := 0
		switch {
		case i == len(old):
			order = 1
		case j == len(now):
			order = -1
		default:
			order = strings.Compare(old[i].key(), now[j].key())
		}
		switch {
		case order < 0:
			out = append(out, Change{"removed", &old[i], nil})
			i++
		case order > 0:
			out = append(out, Change{"added", nil, &now[j]})
			j++
		default:
			if old[i].Value != now[j].Value {
				out = append(out, Change{"changed", &old[i], &now[j]})
			}
			i, j = i+1, j+1
		}
	}
	return out
}

var titles = map[string]string{
	"user": "user", "password": "password of", "group": "member of a powerful group:", "ssh-key": "SSH key",
	"ssh-settings": "SSH settings", "sudo": "sudo rules", "cron": "cron job", "service": "service",
	"startup": "startup file", "web-settings": "web server settings", "port": "open port",
}

// Areas is the order in which they are shown.
var Areas = []string{"user", "password", "group", "ssh-key", "ssh-settings", "sudo", "cron", "service", "startup", "web-settings", "port"}

// String names the thing that changed.
func (i Item) String() string {
	s := titles[i.Area] + " \"" + i.Name + "\""
	if i.Detail != "" {
		s += " (" + i.Detail + ")"
	}
	return s
}

// Waits reports whether a change should be seen twice before it is reported,
// because harmless programs cause it for a moment: certbot edits the settings
// of nginx while it renews, and some programs open a port only briefly.
func (c Change) Waits() bool {
	a := c.Item().Area
	return a == "port" || a == "web-settings"
}

// Level says how much attention a change deserves.
func (c Change) Level() string {
	i := c.Item()
	if c.What == "removed" {
		return "medium"
	}
	switch i.Area {
	case "ssh-key", "ssh-settings", "sudo", "group":
		return "high"
	case "user":
		if strings.HasPrefix(i.Value, "0:") {
			return "high" // another root
		}
	case "password":
		if i.Value == "none" {
			return "high"
		}
	case "startup":
		if i.Name == "/etc/ld.so.preload" {
			return "high" // loaded into every program
		}
	case "cron", "service", "port":
		if i.Web {
			return "high" // the site has no reason to make these
		}
	}
	return "medium"
}

// CanLogIn reports whether a user has a real shell.
func CanLogIn(i Item) bool {
	return i.Area == "user" && !strings.HasSuffix(i.Value, "/nologin") && !strings.HasSuffix(i.Value, "/false") && !strings.HasSuffix(i.Value, "/sync")
}

// Plural names many things of an area.
func Plural(area string) string {
	return map[string]string{"user": "users", "ssh-settings": "SSH settings files", "startup": "startup files", "web-settings": "web server settings files"}[area]
}

// Ordinary reports whether an item only switches a service of an installed
// package on or off. These are watched, but would hide the rest of the list.
func (i Item) Ordinary() bool {
	if i.Area == "cron" && strings.HasSuffix(i.Name, "/.placeholder") {
		return true
	}
	to, link := strings.CutPrefix(i.Value, "link ")
	return i.Area == "service" && link && filepath.Clean(to) == to &&
		(to == "/dev/null" || strings.HasPrefix(to, "/usr/lib/systemd/") || strings.HasPrefix(to, "/lib/systemd/"))
}
