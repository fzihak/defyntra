package rewind

import (
	"errors"
	"fmt"
	"io"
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
	"github.com/fzihak/defyntra/internal/store"
	"github.com/fzihak/defyntra/internal/tree"
)

// Swap is the journal of one rewind or undo. It is written before anything
// happens, so that Recover can finish or cancel the work after a crash.
type Swap struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"` // rewind, undo
	Status   string    `json:"status"`
	Started  time.Time `json:"started"`
	Snapshot string    `json:"snapshot,omitempty"`
	Site     string    `json:"site"`
	Other    string    `json:"other"` // before the swap: the new state; after it: the previous state
	Incoming fsx.ID    `json:"incoming"`
	// SiteTop is how the top directory of the outgoing state looked. Other is
	// closed to everyone but root while it is stored.
	SiteTop  tree.Entry  `json:"site_top"`
	OtherTop tree.Entry  `json:"other_top"`
	Actions  []Action    `json:"actions,omitempty"`
	Late     []tree.Path `json:"late,omitempty"`
	Warning  string      `json:"warning,omitempty"`
}

const (
	pending   = "pending"
	applied   = "applied"
	cancelled = "cancelled"

	prefix = ".defyntra-"
)

// step is replaced by tests to stop the process at a chosen moment.
var step = func(string) {}

func journal(c *config.Config, id string) string {
	return filepath.Join(c.StateDir, "swaps", id+".json")
}

// List returns all swaps, oldest first.
func List(c *config.Config) ([]*Swap, error) {
	names, err := filepath.Glob(filepath.Join(c.StateDir, "swaps", "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []*Swap
	for _, n := range names {
		var s Swap
		if err := fsx.ReadJSON(n, &s); err != nil {
			return nil, err
		}
		out = append(out, &s)
	}
	return out, nil
}

func checkPlace(c *config.Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	mounts, err := fsx.MountsUnder(c.Site)
	if err != nil {
		return err
	}
	if len(mounts) > 0 {
		return fmt.Errorf("the site contains a mount point (%s), which a rewind would lose", strings.Join(mounts, ", "))
	}
	return nil
}

// Apply carries out a plan. The caller holds the lock and has run Recover.
func Apply(c *config.Config, st *store.Store, p *Plan) (*Swap, error) {
	if err := checkPlace(c); err != nil {
		return nil, err
	}
	var need int64 = 64 << 20
	for _, e := range p.target {
		need += e.Size + 4096
	}
	if free, err := fsx.Free(filepath.Dir(c.Site)); err != nil {
		return nil, err
	} else if free < need {
		return nil, fmt.Errorf("not enough disk space: need %d MB, have %d MB", need>>20, free>>20)
	}
	now := time.Now().UTC()
	s := &Swap{ID: now.Format("20060102T150405.000000Z"), Kind: "rewind", Status: pending, Started: now, Snapshot: p.Snapshot.ID, Site: c.Site, Actions: p.Actions}
	s.Other = filepath.Join(filepath.Dir(c.Site), prefix+s.ID)
	if err := fsx.WriteJSON(journal(c, s.ID), s); err != nil {
		return nil, err
	}
	step("journal")
	if err := build(c, st, p, s); err != nil {
		return nil, errors.Join(err, cancel(c, s))
	}
	if err := exchange(c, s); err != nil {
		return nil, errors.Join(err, cancel(c, s))
	}
	step("exchanged")
	return s, finish(c, s, p.live)
}

// build creates the complete new state in s.Other.
func build(c *config.Config, st *store.Store, p *Plan, s *Swap) error {
	if err := os.Mkdir(s.Other, 0o700); err != nil {
		return err
	}
	id, _, err := fsx.Stat(s.Other)
	if err != nil {
		return err
	}
	s.Incoming = id
	if err := fsx.WriteJSON(journal(c, s.ID), s); err != nil {
		return err
	}
	step("stage")
	if err := fill(st, c.Site, s.Other, p); err != nil {
		return err
	}
	s.OtherTop = p.target[0]
	return nil
}

// fill writes the target state of a plan into an empty private directory and
// verifies it. Kept files are read from site.
func fill(st *store.Store, site, dest string, p *Plan) error {
	if len(p.target) == 0 || p.target[0].Path != "." || p.target[0].Kind != tree.Dir {
		return errors.New("snapshot has no top directory")
	}
	live, err := os.OpenRoot(site)
	if err != nil {
		return err
	}
	defer live.Close()
	stage, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer stage.Close()
	for i, e := range p.target {
		if err := place(st, live, stage, &e, p.kept[e.Path]); err != nil {
			return fmt.Errorf("%s: %w", e.Path, err)
		}
		if i == len(p.target)/2 {
			step("half")
		}
	}
	// Children first: adding files changes the time of their directory.
	for _, e := range slices.Backward(p.target) {
		if e.Kind == tree.Dir && e.Path != "." {
			if err := setMeta(stage, &e); err != nil {
				return fmt.Errorf("%s: %w", e.Path, err)
			}
		}
	}
	step("built")
	got, err := tree.Scan(stage, tree.Options{})
	if err != nil {
		return err
	}
	for _, d := range tree.Diff(p.target, got) {
		if d.Path != "." {
			return fmt.Errorf("verification failed: %s is %s", d.Path, d.What)
		}
	}
	syscall.Sync()
	step("verified")
	return nil
}

func place(st *store.Store, live, stage *os.Root, e *tree.Entry, kept bool) error {
	p := string(e.Path)
	switch e.Kind {
	case tree.Dir:
		if p == "." {
			return nil
		}
		return stage.Mkdir(p, 0o700)
	case tree.Link:
		if err := stage.Symlink(string(e.Target), p); err != nil {
			return err
		}
		return stage.Lchown(p, int(e.UID), int(e.GID))
	}
	f, err := stage.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if kept {
		var in *os.File
		if in, err = tree.OpenFile(live, p); err == nil {
			_, err = io.Copy(f, io.LimitReader(in, e.Size))
			in.Close()
		}
	} else {
		err = st.Copy(f, e.SHA256)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return setMeta(stage, e)
}

func setMeta(r *os.Root, e *tree.Entry) error {
	p := string(e.Path)
	if err := r.Chown(p, int(e.UID), int(e.GID)); err != nil {
		return err
	}
	// Chown clears setuid and setgid, so the mode comes after it.
	if err := r.Chmod(p, fileMode(e.Mode)); err != nil {
		return err
	}
	t := time.Unix(0, e.MTime)
	return r.Chtimes(p, t, t)
}

func fileMode(m uint32) fs.FileMode {
	out := fs.FileMode(m & 0o777)
	for bit, f := range map[uint32]fs.FileMode{0o4000: fs.ModeSetuid, 0o2000: fs.ModeSetgid, 0o1000: fs.ModeSticky} {
		if m&bit != 0 {
			out |= f
		}
	}
	return out
}

// setTop opens or closes the top directory of a state. Its parent is trusted.
func setTop(path string, e tree.Entry) error {
	r, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer r.Close()
	e.Path = "."
	return setMeta(r, &e)
}

func exchange(c *config.Config, s *Swap) error {
	r, err := os.OpenRoot(s.Site)
	if err != nil {
		return err
	}
	defer r.Close()
	fi, err := r.Lstat(".")
	if err != nil {
		return err
	}
	st := fi.Sys().(*syscall.Stat_t)
	s.SiteTop = tree.Entry{Path: ".", Kind: tree.Dir, Mode: st.Mode & 0o7777, UID: st.Uid, GID: st.Gid, MTime: fi.ModTime().UnixNano()}
	if err := fsx.WriteJSON(journal(c, s.ID), s); err != nil {
		return err
	}
	if err := setTop(s.Other, s.OtherTop); err != nil {
		return err
	}
	step("ready")
	return fsx.Exchange(s.Site, s.Other)
}

// finish runs after the swap. The site is already good, so problems here are
// reported as warnings and never undo the swap.
func finish(c *config.Config, s *Swap, before tree.List) error {
	var problems []error
	problems = append(problems, fsx.SyncDir(filepath.Dir(s.Site)))
	if before != nil {
		if r, err := os.OpenRoot(s.Other); err != nil {
			problems = append(problems, err)
		} else {
			now, err := tree.Scan(r, tree.Options{Previous: before.Map()})
			r.Close()
			problems = append(problems, err)
			if err == nil {
				for _, d := range tree.Diff(before, now) {
					s.Late = append(s.Late, d.Path)
				}
			}
		}
	}
	problems = append(problems, lockAway(s))
	if err := errors.Join(problems...); err != nil {
		s.Warning = err.Error()
	}
	s.Status = applied
	return fsx.WriteJSON(journal(c, s.ID), s)
}

// lockAway closes the stored state to everyone but root. It may hold a web shell.
func lockAway(s *Swap) error {
	e := s.SiteTop
	e.UID, e.GID, e.Mode = 0, 0, 0o700
	return setTop(s.Other, e)
}

// cancel removes an unfinished rewind, or closes the stored state again after
// an unfinished undo. The site itself was never touched.
func cancel(c *config.Config, s *Swap) error {
	if id, _, err := fsx.Stat(s.Site); err != nil {
		return err
	} else if id == s.Incoming {
		return errors.New("refusing to cancel a swap that already happened")
	}
	if filepath.Dir(s.Other) != filepath.Dir(s.Site) || !strings.HasPrefix(filepath.Base(s.Other), prefix) {
		return fmt.Errorf("unexpected path in journal: %s", s.Other)
	}
	var err error
	if s.Kind == "rewind" {
		// Only ever a copy that this rewind made itself.
		err = os.RemoveAll(s.Other)
	} else {
		e := s.OtherTop
		e.UID, e.GID, e.Mode = 0, 0, 0o700
		err = setTop(s.Other, e)
	}
	if err != nil {
		return err
	}
	s.Status = cancelled
	return fsx.WriteJSON(journal(c, s.ID), s)
}

// Recover completes or cancels work that a crash interrupted. The caller holds the lock.
func Recover(c *config.Config) ([]string, error) {
	all, err := List(c)
	if err != nil {
		return nil, err
	}
	var did []string
	for _, s := range all {
		if s.Status != pending {
			continue
		}
		if err := fsx.TrustedParents(s.Site); err != nil {
			return did, err
		}
		id, _, err := fsx.Stat(s.Site)
		if err != nil {
			return did, err
		}
		if s.Incoming != (fsx.ID{}) && id == s.Incoming {
			if err := finish(c, s, nil); err != nil {
				return did, err
			}
			did = append(did, fmt.Sprintf("completed interrupted %s %s", s.Kind, s.ID))
			continue
		}
		if err := cancel(c, s); err != nil {
			return did, err
		}
		did = append(did, fmt.Sprintf("cancelled interrupted %s %s; the site was not changed", s.Kind, s.ID))
	}
	return did, nil
}

// Last returns the most recent completed swap, or nil.
func Last(c *config.Config) (*Swap, error) {
	all, err := List(c)
	if err != nil {
		return nil, err
	}
	for _, s := range slices.Backward(all) {
		if s.Status == applied {
			return s, nil
		}
	}
	return nil, nil
}

// Undo swaps back to the state before the last swap. Running it twice returns
// to where you started. The caller holds the lock and has run Recover.
func Undo(c *config.Config) (*Swap, error) {
	if err := checkPlace(c); err != nil {
		return nil, err
	}
	last, err := Last(c)
	if err != nil {
		return nil, err
	}
	if last == nil {
		return nil, errors.New("there is no rewind to undo")
	}
	if last.Site != c.Site {
		return nil, fmt.Errorf("the last rewind was for %s", last.Site)
	}
	id, _, err := fsx.Stat(last.Other)
	if err != nil {
		return nil, fmt.Errorf("the previous state is gone: %w", err)
	}
	now := time.Now().UTC()
	s := &Swap{ID: now.Format("20060102T150405.000000Z"), Kind: "undo", Status: pending, Started: now, Snapshot: last.Snapshot, Site: c.Site,
		Other: last.Other, Incoming: id, OtherTop: last.SiteTop}
	if err := fsx.WriteJSON(journal(c, s.ID), s); err != nil {
		return nil, err
	}
	step("journal")
	if err := exchange(c, s); err != nil {
		return nil, errors.Join(err, cancel(c, s))
	}
	step("exchanged")
	return s, finish(c, s, nil)
}
