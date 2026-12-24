// Package rewind returns a site to a snapshot without ever writing into the
// live directory. It builds a complete new copy next to the site, verifies it,
// and swaps the two in one atomic step. The previous state is always kept.
package rewind

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"syscall"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/store"
	"github.com/fzihak/defyntra/internal/tree"
)

// Action is what a rewind does with one changed path.
type Action struct {
	Do     string      `json:"do"` // restore, set-aside, keep
	Path   tree.Path   `json:"path"`
	Reason string      `json:"reason"`
	Change tree.Change `json:"change"`
}

// Plan is a complete, reviewable description of a rewind.
type Plan struct {
	ID       string // changes whenever the plan would do something different
	Snapshot *store.Snapshot
	Actions  []Action
	Gone     bool // the site folder is missing or is no longer a folder

	live   tree.List
	target tree.List
	kept   map[tree.Path]bool
}

// Count returns the number of actions of one kind.
func (p *Plan) Count(do string) (n int) {
	for _, a := range p.Actions {
		if a.Do == do {
			n++
		}
	}
	return n
}

// Make compares the live site with a snapshot. It changes nothing.
func Make(c *config.Config, snap *store.Snapshot) (*Plan, error) {
	if snap.Site != c.Site {
		return nil, fmt.Errorf("snapshot %s belongs to %s, not %s", snap.ID, snap.Site, c.Site)
	}
	return compare(c.Site, c.ContentDirs, snap, true)
}

func compare(site string, contentDirs []string, snap *store.Snapshot, failXattrs bool) (*Plan, error) {
	var live tree.List
	r, err := fsx.OpenRoot(site)
	gone := errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
	if gone {
		// The attacker removed the site or put something else in its place.
		// Only then is there nothing to compare; a missing parent is an error.
		d, perr := fsx.OpenDir(path.Dir(site))
		if perr != nil {
			return nil, perr
		}
		d.Close()
	} else if err != nil {
		return nil, err
	} else {
		defer r.Close()
		if live, err = tree.Scan(r, tree.Options{FailXattrs: failXattrs}); err != nil {
			return nil, err
		}
	}
	p := &Plan{Snapshot: snap, Gone: gone, live: live, kept: map[tree.Path]bool{}}
	dirs := map[tree.Path]bool{}
	for _, e := range snap.Files {
		if e.Kind == tree.Other {
			return nil, fmt.Errorf("%s is a socket, pipe or device, which defyntra cannot restore; move it out of the site and take a new snapshot", e.Path)
		}
		dirs[e.Path] = e.Kind == tree.Dir
		p.target = append(p.target, e)
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s %v\n", snap.ID, gone)
	for _, ch := range tree.Diff(snap.Files, live) {
		a := Action{Do: "restore", Path: ch.Path, Reason: ch.What + " since the snapshot", Change: ch}
		if ch.What == "added" {
			a.Do, a.Reason = "set-aside", "not in the snapshot"
			if tree.InContent(ch.Path, contentDirs) {
				why := tree.Active(ch.New)
				switch {
				case why != "":
					a.Reason = why
				case ch.New.Unstable:
					a.Reason = "still being written"
				case !dirs[tree.Path(path.Dir(string(ch.Path)))]:
					a.Reason = "its folder is not being kept"
				default:
					a.Do, a.Reason = "keep", "new passive file in a content folder"
					e := *ch.New
					e.Mode &^= 0o7000
					p.target = append(p.target, e)
					p.kept[ch.Path] = true
					dirs[ch.Path] = e.Kind == tree.Dir
				}
			}
		}
		p.Actions = append(p.Actions, a)
		if a.Do != "keep" { // new uploads must not invalidate a plan the user is reading
			sum := ""
			if ch.New != nil {
				sum = fmt.Sprintf("%s %o %d %d %s %s", ch.New.Kind, ch.New.Mode, ch.New.UID, ch.New.GID, ch.New.SHA256, ch.New.Target)
			}
			fmt.Fprintf(h, "%s %s %s %s\n", a.Do, a.Path, ch.What, sum)
		}
	}
	p.target.Sort()
	p.ID = hex.EncodeToString(h.Sum(nil))[:12]
	return p, nil
}
