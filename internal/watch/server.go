package watch

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/server"
)

func (w *Watcher) serverSeenPath() string { return filepath.Join(w.c.StateDir, "server-seen.json") }

// CheckServer compares the rest of the server with its approved state. It
// returns nil when nothing is new or nothing was approved yet. Changes that
// harmless programs cause for a moment must be seen twice, unless now is set.
// The caller holds the lock.
func (w *Watcher) CheckServer(now bool) (*Incident, error) {
	state, err := server.Load(w.c.StateDir)
	if errors.Is(err, server.ErrNone) {
		return nil, nil // status says so
	}
	if err != nil {
		return nil, err
	}
	var last []string
	if err := fsx.ReadJSON(w.serverSeenPath(), &last); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	seen, once := map[string]bool{}, map[string]bool{}
	for _, k := range last {
		seen[k] = true
	}
	// Somebody could use another port for every check, and never be seen twice.
	waits := map[string]int{}
	present := map[string]bool{}
	var fresh []Finding
	changes := server.Diff(state.Items, server.Read(w.serverRoot, w.c.WebUser))
	for i := range changes {
		c := &changes[i]
		k := c.Key()
		if !seen[k] && c.Waits() && !now && !w.serverOnce[k] && w.serverWaits[c.Item().Area] < 2 {
			once[k] = true
			waits[c.Item().Area] = w.serverWaits[c.Item().Area] + 1
			continue
		}
		present[k] = true
		if !seen[k] {
			fresh = append(fresh, Finding{Level: c.Level(), Why: c.What, Server: c})
		}
	}
	w.serverOnce, w.serverWaits = once, waits
	var inc *Incident
	if len(fresh) > 0 {
		highFirst(fresh)
		inc = &Incident{Time: time.Now().UTC(), Findings: fresh}
		w.keep(inc)
		if err := add(w.c, inc); err != nil {
			return nil, err
		}
	}
	// Remember only after the incident is safely stored.
	if !maps.Equal(present, seen) {
		if err := fsx.WriteJSON(w.serverSeenPath(), slices.Sorted(maps.Keys(present))); err != nil {
			return inc, err
		}
	}
	return inc, nil
}

// keep stores the new version of each file, before an attacker removes it.
func (w *Watcher) keep(inc *Incident) {
	const most = 10 << 20 // the owner of a home could fill the disk
	total := 0
	for _, f := range inc.Findings {
		if f.Server.New == nil {
			continue
		}
		if total += f.Server.New.Size(); total > most {
			inc.Note = "some files were not copied as evidence: too large"
			break
		}
		if free, err := fsx.Free(w.c.StateDir); err != nil || free < minFree {
			inc.Note = "some files were not copied as evidence: too little disk space"
			break
		}
		if err := server.Keep(w.st, f.Server.New); err != nil {
			inc.Note = "some files could not be copied as evidence"
		}
	}
	syscall.Sync() // the copies must reach the disk before the incident that names them
}

// ServerApproved forgets earlier reports after a new state was approved.
func ServerApproved(stateDir string) error {
	err := os.Remove(filepath.Join(stateDir, "server-seen.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
