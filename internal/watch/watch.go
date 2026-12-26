// Package watch compares the site with its newest snapshot and records
// incidents. It never changes the site.
package watch

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/instant"
	"github.com/fzihak/defyntra/internal/server"
	"github.com/fzihak/defyntra/internal/store"
	"github.com/fzihak/defyntra/internal/tree"
)

// Finding is one change with its assessment.
type Finding struct {
	Level    string           `json:"level"` // high, medium
	Why      string           `json:"why"`
	Change   tree.Change      `json:"change,omitzero"`
	Evidence string           `json:"evidence,omitempty"` // object that holds a copy of the file
	Program  *instant.Program `json:"program,omitempty"`
	Server   *server.Change   `json:"server,omitempty"` // outside the site
}

// Incident is a group of findings from one check.
type Incident struct {
	Number   int       `json:"number"`
	Time     time.Time `json:"time"`
	Snapshot string    `json:"snapshot"`
	Findings []Finding `json:"findings"`
	Alerted  bool      `json:"alerted"`
	Note     string    `json:"note,omitempty"`
}

const (
	maxEvidenceFile = 20 << 20
	maxEvidence     = 200 << 20
	minFree         = 1 << 30
)

// Judge decides which changes deserve attention. Passive files that appear in
// content folders are normal and are left out.
func Judge(changes []tree.Change, content []string) []Finding {
	var out []Finding
	for _, c := range changes {
		in := tree.InContent(c.Path, content)
		var active string
		if c.New != nil && c.What != "permissions" {
			active = tree.Active(c.New)
		}
		switch {
		case in && active != "":
			out = append(out, Finding{Level: "high", Why: active + " in a folder for uploads", Change: c})
		case in && c.What == "permissions" && tree.Active(c.New) == "executable permission":
			out = append(out, Finding{Level: "high", Why: "became executable in a folder for uploads", Change: c})
		case in:
		case c.Path == "." && c.What == "permissions":
			out = append(out, Finding{Level: "medium", Why: "permissions of the site folder changed", Change: c})
		case active == "special file" || active == "symbolic link":
			out = append(out, Finding{Level: "high", Why: "new " + active, Change: c})
		default:
			out = append(out, Finding{Level: "medium", Why: "site code " + c.What, Change: c})
		}
	}
	return out
}

// Watcher remembers what it has already reported.
type Watcher struct {
	c     *config.Config
	st    *store.Store
	cache map[tree.Path]*tree.Entry
	seen  map[string]bool
	fails string
	late  time.Time // when the last warning about old backups was sent

	files    *instant.Files
	programs *instant.Programs
	caught   []instant.Caught
	started  map[string]time.Time // programs already reported
	fullTime time.Duration        // how long the last check took
	health   health
	lastInc  time.Time

	serverAt    time.Time       // when the server was last checked
	serverOnce  map[string]bool // seen once, reported if still there next time
	serverWaits map[string]int  // checks in a row in which something of this area waited
	serverRoot  string          // only for tests
}

// New returns a watcher that continues where the last one stopped.
func New(c *config.Config) (*Watcher, error) {
	w := &Watcher{c: c, st: store.Open(c.StateDir), seen: map[string]bool{}, started: map[string]time.Time{}}
	var seen []tree.Path
	if err := fsx.ReadJSON(w.seenPath(), &seen); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, s := range seen {
		w.seen[string(s)] = true
	}
	return w, nil
}

func (w *Watcher) seenPath() string { return filepath.Join(w.c.StateDir, "seen.json") }

func key(c tree.Change) string {
	if c.New == nil {
		return fmt.Sprintf("%s %s", c.Path, c.What)
	}
	return fmt.Sprintf("%s %s %s %s %o %d %d %q", c.Path, c.What, c.New.SHA256, c.New.Target, c.New.Mode, c.New.UID, c.New.GID, c.New.Xattrs)
}

// Check looks at the site once. It returns nil when there is nothing new.
// The caller holds the lock.
func (w *Watcher) Check() (*Incident, error) {
	snap, err := w.st.Load("")
	if err != nil {
		return nil, err
	}
	if snap.Site != w.c.Site {
		return nil, errors.New("the newest snapshot is for another site; run: defyntra snapshot")
	}
	r, err := fsx.OpenRoot(w.c.Site)
	var live tree.List
	var findings []Finding
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		// One finding says more than every file listed as deleted.
		findings = []Finding{{Level: "high", Why: "the site folder is missing or was replaced", Change: tree.Change{Path: ".", What: "deleted"}}}
	} else if err != nil {
		return nil, err
	} else {
		defer r.Close()
		if live, err = tree.Scan(r, tree.Options{Previous: w.cache}); err != nil {
			return nil, err
		}
		findings = Judge(tree.Diff(snap.Files, live), w.c.ContentDirs)
	}
	w.cache = live.Map()
	now := map[string]bool{}
	var fresh []Finding
	for _, f := range findings {
		k := key(f.Change)
		now[k] = true
		if !w.seen[k] {
			fresh = append(fresh, f)
		}
	}
	fresh = append(fresh, vanished(w.caught, snap, live, w.c.ContentDirs)...)
	changed := len(fresh) > 0 || len(now) != len(w.seen)
	var inc *Incident
	if len(fresh) > 0 {
		highFirst(fresh)
		inc = &Incident{Time: time.Now().UTC(), Snapshot: snap.ID, Findings: fresh}
		if r != nil {
			w.collect(r, inc)
		}
		if slices.ContainsFunc(inc.Findings, func(f Finding) bool { return f.Evidence != "" }) {
			syscall.Sync() // the copies must reach the disk before the incident that names them
		}
		if err := add(w.c, inc); err != nil {
			return nil, err
		}
	}
	w.caught = nil
	// Remember only after the incident is safely stored. A change that goes
	// away and comes back is reported again.
	w.seen = now
	if changed {
		keys := make([]string, 0, len(now))
		for k := range now {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b := make([]tree.Path, len(keys))
		for i, k := range keys {
			b[i] = tree.Path(k)
		}
		if err := fsx.WriteJSON(w.seenPath(), b); err != nil {
			return inc, err
		}
	}
	return inc, nil
}

// collect copies changed files before an attacker can remove them.
func (w *Watcher) collect(r *os.Root, inc *Incident) {
	var total int64
	for i := range inc.Findings {
		f := &inc.Findings[i]
		if f.Evidence != "" || f.Change.New == nil || f.Change.New.Kind != tree.File {
			continue
		}
		size := f.Change.New.Size
		free, err := fsx.Free(w.c.StateDir)
		if err != nil || free < minFree+size || size > maxEvidenceFile || total+size > maxEvidence {
			inc.Note = "some files were not copied as evidence: too large, or too little disk space"
			continue
		}
		total += size
		if sha, err := w.st.SaveFile(r, f.Change.Path); err == nil {
			f.Evidence = sha
		} else {
			inc.Note = "some files disappeared before they could be copied"
		}
	}
}

// vanished turns caught files into findings when the full check can no longer
// see them. Everything else is already covered by the comparison.
func vanished(caught []instant.Caught, snap *store.Snapshot, live tree.List, content []string) []Finding {
	if len(caught) == 0 {
		return nil
	}
	known := map[string]bool{}
	for _, l := range []tree.List{snap.Files, live} {
		for _, e := range l {
			if e.SHA256 != "" {
				known[e.SHA256] = true // includes files that were only moved
			}
		}
	}
	now := live.Map()
	done := map[string]bool{}
	var out []Finding
	for _, c := range caught {
		e := c.Entry
		during := !snap.Since.IsZero() && c.Time.After(snap.Since) && c.Time.Before(snap.Created.Add(2*time.Second))
		if cur := now[e.Path]; during || known[e.SHA256] || cur != nil && tree.Active(cur) != "" || done[string(e.Path)+e.SHA256] {
			continue
		}
		done[string(e.Path)+e.SHA256] = true
		f := Finding{Level: "medium", Why: tree.Active(&e) + ", gone again within moments", Change: tree.Change{Path: e.Path, What: "vanished", New: &e}, Evidence: c.Evidence}
		if tree.InContent(e.Path, content) {
			f.Level = "high"
		}
		out = append(out, f)
	}
	return out
}

// add gives an incident the next number and stores it.
func add(c *config.Config, i *Incident) error {
	unlock, err := fsx.Lock(filepath.Join(c.StateDir, "incidents.lock"))
	for end := time.Now().Add(10 * time.Second); errors.Is(err, fsx.ErrLocked) && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
		unlock, err = fsx.Lock(filepath.Join(c.StateDir, "incidents.lock"))
	}
	if err != nil {
		return err
	}
	defer unlock()
	all, err := Incidents(c)
	if err != nil {
		return err
	}
	i.Number = 1
	if len(all) > 0 {
		i.Number = all[len(all)-1].Number + 1
	}
	return save(c, i)
}

func save(c *config.Config, i *Incident) error {
	return fsx.WriteJSON(filepath.Join(c.StateDir, "incidents", fmt.Sprintf("%06d.json", i.Number)), i)
}

// Incidents returns all incidents, oldest first.
func Incidents(c *config.Config) ([]*Incident, error) {
	names, err := filepath.Glob(filepath.Join(c.StateDir, "incidents", "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []*Incident
	for _, n := range names {
		var i Incident
		if err := fsx.ReadJSON(n, &i); err != nil {
			return nil, err
		}
		out = append(out, &i)
	}
	return out, nil
}

// Text describes an incident. File names are quoted, because an attacker chooses them.
func (i *Incident) Text(limit int) string {
	var b strings.Builder
	high := 0
	for _, f := range i.Findings {
		if f.Level == "high" {
			high++
		}
	}
	fmt.Fprintf(&b, "Defyntra incident %d: %d suspicious change(s), %d high\n", i.Number, len(i.Findings), high)
	for n, f := range i.Findings {
		if n == limit {
			fmt.Fprintf(&b, "... and %d more\n", len(i.Findings)-limit)
			break
		}
		if f.Program != nil { // arguments may hold passwords, so they stay on the server
			fmt.Fprintf(&b, "[%s] program %q: %s\n", f.Level, f.Program.Name, f.Why)
			continue
		}
		if f.Server != nil {
			fmt.Fprintf(&b, "[%s] %s: %s\n", f.Level, f.Server.Item(), f.Why)
			continue
		}
		fmt.Fprintf(&b, "[%s] %s: %s\n", f.Level, f.Change.Path, f.Why)
	}
	if i.Note != "" {
		fmt.Fprintln(&b, "Note:", i.Note)
	}
	return b.String()
}

func highFirst(l []Finding) {
	sort.SliceStable(l, func(i, j int) bool { return l[i].Level == "high" && l[j].Level != "high" })
}
