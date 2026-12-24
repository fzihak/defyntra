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
	Outgoing fsx.ID    `json:"outgoing"` // what stood at Site; zero if nothing did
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
	if err := errors.Join(c.Validate(), c.CheckSite()); err != nil {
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
	anchor, err := fsx.Anchor(c.Site)
	if err != nil {
		return nil, err
	}
	if free, err := fsx.Free(anchor); err != nil {
		return nil, err
	} else if free < need {
		return nil, fmt.Errorf("not enough disk space: need %d MB, have %d MB", need>>20, free>>20)
	}
	now := time.Now().UTC()
	s := &Swap{ID: now.Format("20060102T150405.000000Z"), Kind: "rewind", Status: pending, Started: now, Snapshot: p.Snapshot.ID, Site: c.Site, Actions: p.Actions}
	// Where only root can reach it, even if the site is in a home directory.
	s.Other = filepath.Join(anchor, prefix+s.ID)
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
	// The journal must not name a folder that a power cut can still remove.
	if err := fsx.SyncDir(filepath.Dir(s.Other)); err != nil {
		return err
	}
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
	var live *os.Root
	if len(p.kept) > 0 {
		var err error
		if live, err = fsx.OpenRoot(site); err != nil {
			return err
		}
		defer live.Close()
	}
	stage, err := fsx.OpenRoot(dest)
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
	if err := tree.WriteXattrs(r, p, e.Xattrs); err != nil {
		return err
	}
	// Chown clears setuid and setgid, and an ACL changes the group bits, so the mode comes last.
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

// is reports whether id is the folder that a journal calls want. The number of
// a device can change with every boot, so it is not compared with the journal.
// Instead the folder must be on the same file system as trusted, the folder
// that only root can change. Otherwise a user could mount something that
// pretends to have the right inode.
func is(trusted string, id, want fsx.ID) (bool, error) {
	d, err := fsx.DirID(trusted)
	return err == nil && id.Ino == want.Ino && id.Dev == d.Dev, err
}

// setTop opens or closes the top directory of a state. It does nothing unless
// the directory is the expected one.
func setTop(path string, want fsx.ID, e tree.Entry) error {
	d, err := fsx.OpenDir(path)
	if err != nil {
		return err
	}
	defer d.Close()
	id, err := fsx.FileID(d)
	if err != nil {
		return err
	}
	if ok, err := is(filepath.Dir(path), id, want); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("%s is not the expected folder; it was left alone", path)
	}
	r, err := os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", d.Fd()))
	if err != nil {
		return err
	}
	defer r.Close()
	e.Path = "."
	return errors.Join(setMeta(r, &e), d.Sync())
}

func exchange(c *config.Config, s *Swap) error {
	parent, err := fsx.OpenDir(filepath.Dir(s.Site))
	if err != nil {
		return err
	}
	defer parent.Close()
	anchor, err := fsx.OpenDir(filepath.Dir(s.Other))
	if err != nil {
		return err
	}
	defer anchor.Close()
	here := fmt.Sprintf("/proc/self/fd/%d/%s", parent.Fd(), filepath.Base(s.Site))
	id, fi, err := fsx.Stat(here)
	if err == nil {
		st := fi.Sys().(*syscall.Stat_t)
		if ok, err := is(filepath.Dir(s.Other), id, id); err != nil {
			return err
		} else if !ok {
			return errors.New("the site folder is a file system or subvolume of its own, which cannot be swapped")
		}
		s.Outgoing = id
		s.SiteTop = tree.Entry{Path: ".", Kind: tree.Other, Mode: st.Mode & 0o7777, UID: st.Uid, GID: st.Gid, MTime: fi.ModTime().UnixNano()}
		if fi.IsDir() {
			s.SiteTop.Kind = tree.Dir
			d, err := fsx.OpenDir(s.Site)
			if err != nil {
				return err
			}
			got, err := fsx.FileID(d)
			if err == nil && got != id {
				err = errors.New("the site folder is being replaced right now; stop all processes of its owner")
			}
			if err == nil {
				s.SiteTop.Xattrs, _, err = tree.ReadXattrs(d)
			}
			d.Close()
			if err != nil {
				return err
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := fsx.WriteJSON(journal(c, s.ID), s); err != nil {
		return err
	}
	if err := setTop(s.Other, s.Incoming, s.OtherTop); err != nil {
		return err
	}
	step("ready")
	if s.Outgoing == (fsx.ID{}) {
		return fsx.Move(anchor, filepath.Base(s.Other), parent, filepath.Base(s.Site))
	}
	return fsx.Exchange(parent, filepath.Base(s.Site), anchor, filepath.Base(s.Other))
}

// finish runs after the swap. The site is already good, so problems here are
// reported as warnings and never undo the swap.
func finish(c *config.Config, s *Swap, before tree.List) error {
	var problems []error
	for _, d := range []string{filepath.Dir(s.Site), filepath.Dir(s.Other)} {
		if f, err := fsx.OpenDir(d); err != nil {
			problems = append(problems, err)
		} else {
			problems = append(problems, f.Sync())
			f.Close()
		}
	}
	if s.SiteTop.Kind == tree.Dir {
		// Whoever owns the parent can replace the site in the last moment. Then
		// something else was stored, and it must not be opened as if it were the site.
		id, _, err := fsx.Stat(s.Other)
		ok := false
		if err == nil {
			ok, err = is(filepath.Dir(s.Other), id, s.Outgoing)
		}
		if err != nil || !ok {
			problems = append(problems, fmt.Errorf("someone replaced the site folder during the swap. The clean site is in place, but %s does not hold the previous state. Stop all processes of the site owner and look for a moved copy", s.Other))
		} else {
			if before != nil {
				late, err := changes(s.Other, before)
				s.Late = late
				problems = append(problems, err)
			}
			problems = append(problems, lockAway(s))
		}
	}
	id, err := fsx.DirID(s.Site)
	ok := false
	if err == nil {
		ok, err = is(filepath.Dir(s.Other), id, s.Incoming)
	}
	if err != nil || !ok {
		problems = append(problems, errors.New("the site folder was replaced again right after the swap. Stop all processes of the site owner, then rewind again"))
	}
	if err := errors.Join(problems...); err != nil {
		s.Warning = err.Error()
	}
	s.Status = applied
	return fsx.WriteJSON(journal(c, s.ID), s)
}

func changes(path string, before tree.List) ([]tree.Path, error) {
	r, err := fsx.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	now, err := tree.Scan(r, tree.Options{Previous: before.Map()})
	if err != nil {
		return nil, err
	}
	var out []tree.Path
	for _, d := range tree.Diff(before, now) {
		out = append(out, d.Path)
	}
	return out, nil
}

func closed(e tree.Entry) tree.Entry {
	e.UID, e.GID, e.Mode, e.Xattrs = 0, 0, 0o700, nil
	return e
}

// lockAway closes the stored state to everyone but root. It may hold a web shell.
func lockAway(s *Swap) error { return setTop(s.Other, s.Outgoing, closed(s.SiteTop)) }

// cancel removes an unfinished rewind, or closes the stored state again after
// an unfinished undo. The site itself was never touched.
func cancel(c *config.Config, s *Swap) error {
	anchor, err := fsx.Anchor(s.Site)
	if err != nil {
		return err
	}
	if filepath.Dir(s.Other) != anchor || !strings.HasPrefix(filepath.Base(s.Other), prefix) {
		return fmt.Errorf("unexpected path in journal: %s", s.Other)
	}
	id, _, err := fsx.Stat(s.Other)
	ours := false
	if err == nil {
		ours, err = is(anchor, id, s.Incoming)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		err = nil // stopped before anything was created, or after it was removed
	case err != nil:
		return err
	case s.Incoming == (fsx.ID{}):
		err = os.Remove(s.Other) // created a moment ago, so it must be empty
	case !ours:
		return errors.New("refusing to cancel a swap that already happened")
	case s.Kind == "rewind":
		// Only ever the copy that this rewind made itself.
		err = os.RemoveAll(s.Other)
	default:
		err = setTop(s.Other, s.Incoming, closed(s.OtherTop))
	}
	if err == nil {
		err = fsx.SyncDir(anchor)
	}
	if err != nil {
		return err
	}
	s.Status = cancelled
	return fsx.WriteJSON(journal(c, s.ID), s)
}

// happened decides whether the swap took place. It looks only at Other, whose
// folder belongs to root. The site may be moved around by its owner.
func happened(s *Swap) (bool, error) {
	if s.Incoming == (fsx.ID{}) {
		return false, nil
	}
	id, _, err := fsx.Stat(s.Other)
	if errors.Is(err, fs.ErrNotExist) {
		// Moved into the place of a missing site. OtherTop is recorded right
		// before a swap, so without it the folder was already removed again.
		return s.OtherTop.Path != "", nil
	}
	if err != nil {
		return false, err
	}
	ours, err := is(filepath.Dir(s.Other), id, s.Incoming)
	return !ours, err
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
		yes, err := happened(s)
		if err != nil {
			return did, err
		}
		if yes {
			if err := finish(c, s, nil); err != nil {
				return did, err
			}
			did = append(did, fmt.Sprintf("completed interrupted %s %s", s.Kind, s.ID))
			if s.Warning != "" {
				did = append(did, "WARNING: "+s.Warning)
			}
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
	if last.SiteTop.Kind != tree.Dir {
		return nil, errors.New("there was no site folder before the last rewind, so there is nothing to return to")
	}
	id, _, err := fsx.Stat(last.Other)
	if err != nil {
		return nil, fmt.Errorf("the previous state is gone: %w", err)
	}
	if ok, err := is(filepath.Dir(last.Other), id, last.Outgoing); err != nil {
		return nil, err
	} else if !ok {
		return nil, fmt.Errorf("%s is not the previous state", last.Other)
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
