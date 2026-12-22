// Package watch compares the site with its newest snapshot and records
// incidents. It never changes the site.
package watch

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/notify"
	"github.com/fzihak/defyntra/internal/offsite"
	"github.com/fzihak/defyntra/internal/store"
	"github.com/fzihak/defyntra/internal/tree"
)

// Finding is one change with its assessment.
type Finding struct {
	Level    string      `json:"level"` // high, medium
	Why      string      `json:"why"`
	Change   tree.Change `json:"change"`
	Evidence string      `json:"evidence,omitempty"` // object that holds a copy of the file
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
}

// New returns a watcher that continues where the last one stopped.
func New(c *config.Config) (*Watcher, error) {
	w := &Watcher{c: c, st: store.Open(c.StateDir), seen: map[string]bool{}}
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
	return fmt.Sprintf("%s %s %s %s %o %d %d", c.Path, c.What, c.New.SHA256, c.New.Target, c.New.Mode, c.New.UID, c.New.GID)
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
	r, err := os.OpenRoot(w.c.Site)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	live, err := tree.Scan(r, tree.Options{Previous: w.cache})
	if err != nil {
		return nil, err
	}
	w.cache = live.Map()
	now := map[string]bool{}
	var fresh []Finding
	for _, f := range Judge(tree.Diff(snap.Files, live), w.c.ContentDirs) {
		k := key(f.Change)
		now[k] = true
		if !w.seen[k] {
			fresh = append(fresh, f)
		}
	}
	changed := len(fresh) > 0 || len(now) != len(w.seen)
	var inc *Incident
	if len(fresh) > 0 {
		sort.SliceStable(fresh, func(i, j int) bool { return fresh[i].Level == "high" && fresh[j].Level != "high" })
		inc = &Incident{Time: time.Now().UTC(), Snapshot: snap.ID, Findings: fresh}
		w.collect(r, inc)
		all, err := Incidents(w.c)
		if err != nil {
			return nil, err
		}
		inc.Number = 1
		if len(all) > 0 {
			inc.Number = all[len(all)-1].Number + 1
		}
		if err := save(w.c, inc); err != nil {
			return nil, err
		}
	}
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
		if f.Change.New == nil || f.Change.New.Kind != tree.File {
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
		fmt.Fprintf(&b, "[%s] %s: %s\n", f.Level, f.Change.Path, f.Why)
	}
	if i.Note != "" {
		fmt.Fprintln(&b, "Note:", i.Note)
	}
	return b.String()
}

// Run checks the site until ctx ends. Problems are reported, never fatal.
func (w *Watcher) Run(ctx context.Context) error {
	t := time.NewTicker(w.c.Interval())
	defer t.Stop()
	for {
		w.tick(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func (w *Watcher) tick(ctx context.Context) {
	unlock, err := w.c.Lock()
	if errors.Is(err, fsx.ErrLocked) {
		return // a deploy or rewind is running; the next check sees its result
	}
	var inc *Incident
	if err == nil {
		inc, err = w.Check()
		unlock()
	}
	if err != nil {
		log.Printf("check failed: %v", err)
		// An attacker may try to blind the watcher, so failing is itself an alert.
		if w.fails != err.Error() && notify.Enabled(w.c.Telegram) {
			if serr := notify.Send(ctx, w.c.Telegram, "Defyntra could not check the site: "+err.Error()); serr != nil {
				log.Printf("alert not sent: %v", serr)
				return
			}
		}
		w.fails = err.Error()
	} else {
		w.fails = ""
	}
	if inc != nil {
		log.Print(inc.Text(20))
	}
	if s := offsite.Overdue(w.c, time.Now()); s == "" {
		w.late = time.Time{}
	} else if time.Since(w.late) > 24*time.Hour {
		log.Print("BACKUP: ", s)
		var err error
		if notify.Enabled(w.c.Telegram) {
			err = notify.Send(ctx, w.c.Telegram, "Defyntra backup problem: "+s)
		}
		if err != nil {
			log.Printf("alert not sent, will retry: %v", err)
		} else {
			w.late = time.Now()
		}
	}
	if !notify.Enabled(w.c.Telegram) {
		return
	}
	all, err := Incidents(w.c)
	if err != nil {
		log.Print(err)
		return
	}
	for _, i := range all { // includes alerts that failed earlier
		if i.Alerted {
			continue
		}
		if err := notify.Send(ctx, w.c.Telegram, i.Text(10)); err != nil {
			log.Printf("alert not sent, will retry: %v", err)
			return
		}
		i.Alerted = true
		if err := save(w.c, i); err != nil {
			log.Print(err)
			return
		}
	}
}
