//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"

	"github.com/fzihak/defyntra/internal/rewind"
	"github.com/fzihak/defyntra/internal/store"
	"github.com/fzihak/defyntra/internal/tree"
	"github.com/fzihak/defyntra/internal/watch"
)

// check runs in its own mount namespace. It mounts a disk that lost power
// during phase at (all earlier ones had returned) and tests every promise.
func check(image, at, statesFile string) error {
	during, err := strconv.Atoi(at)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(statesFile)
	if err != nil {
		return err
	}
	var states []tree.List
	if err := json.Unmarshal(b, &states); err != nil {
		return err
	}
	opts := "loop"
	if os.Getenv("POWERCUT_FS") == "xfs" {
		opts += ",nouuid"
	}
	if out, err := exec.Command("mount", "-o", opts, image, "/power").CombinedOutput(); err != nil {
		kernel, _ := exec.Command("sh", "-c", "dmesg | grep -iE 'xfs|ext4' | tail -12").Output()
		return fmt.Errorf("the file system itself is broken: %v %s\n%s", err, out, kernel)
	}
	m := open()
	if during == 0 {
		return nil // nothing was promised yet
	}

	// What the next command of the owner does first.
	did, err := rewind.Recover(m.c)
	if err != nil {
		return fmt.Errorf("recovery failed: %w", err)
	}
	all, err := rewind.List(m.c)
	if err != nil {
		return err
	}
	swaps := 0
	var last *rewind.Swap
	for _, s := range all {
		switch s.Status {
		case "applied":
			swaps++
			last = s
		case "pending":
			return errors.New("recovery left work behind")
		}
		if s.Warning != "" {
			return fmt.Errorf("warning: %s", s.Warning)
		}
	}
	promised := 0
	for _, p := range phases[:during] {
		if p.swap {
			promised++
		}
	}
	finished := during == len(phases)
	now, err := scan(m.c.Site)
	if err != nil {
		return err
	}
	switch {
	case swaps < promised:
		return fmt.Errorf("a command had returned, but its result is gone: %d of %d swaps", swaps, promised)
	case swaps == promised:
		if finished || !phases[during].loose {
			if err := same(states[during-1], now); err != nil && !(phases[during-1].loose && phases[during-1].name == "hack without sync") {
				return fmt.Errorf("the site is not in the old state: %w (recovery: %v)", err, did)
			}
		}
	case swaps == promised+1 && !finished && phases[during].swap:
		if err := same(states[during], now); err != nil {
			return fmt.Errorf("the site is not in the new state: %w (recovery: %v)", err, did)
		}
		if before := states[during-1]; before != nil && !phases[during-1].loose || phases[during-1].name == "hack" {
			old, err := scan(last.Other)
			if err != nil {
				return err
			}
			if err := same(before, old); err != nil {
				return fmt.Errorf("the previous state is damaged: %w", err)
			}
		}
	default:
		return fmt.Errorf("%d swaps, %d promised", swaps, promised)
	}
	fmt.Printf("SWAPPED %v\n", swaps > promised)

	snap, err := m.st.Load("")
	if during == 1 && errors.Is(err, store.ErrNone) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("the snapshot is lost: %w", err)
	}
	for _, e := range snap.Files {
		if e.Kind == tree.File {
			if err := m.st.Check(e.SHA256); err != nil {
				return fmt.Errorf("the snapshot is damaged: %w", err)
			}
		}
	}
	incidents, err := watch.Incidents(m.c)
	if err != nil {
		return err
	}
	if during > 3 && len(incidents) == 0 {
		return errors.New("a reported incident is gone")
	}
	for _, i := range incidents {
		for _, f := range i.Findings {
			if f.Evidence != "" {
				if err := m.st.Check(f.Evidence); err != nil {
					return fmt.Errorf("evidence is damaged: %w", err)
				}
			}
		}
	}

	// And the owner can still go on.
	if err := m.rewind(); err != nil {
		return fmt.Errorf("cannot rewind any more: %w", err)
	}
	clean, err := scan(m.c.Site)
	if err != nil {
		return err
	}
	for _, d := range tree.Diff(snap.Files, clean) {
		if d.What != "added" || tree.Active(d.New) != "" {
			return fmt.Errorf("after another rewind %s is %s", d.Path, d.What)
		}
	}
	if now != nil {
		if err := m.undo(); err != nil {
			return fmt.Errorf("cannot undo any more: %w", err)
		}
		back, err := scan(m.c.Site)
		if err != nil {
			return err
		}
		if err := same(now, back); err != nil {
			return fmt.Errorf("after an undo: %w", err)
		}
	}
	return nil
}

// same ignores the top folder of a stored state, which is closed on purpose.
func same(want, got tree.List) error {
	for _, d := range tree.Diff(want, got) {
		if d.Path != "." || (want == nil) != (got == nil) {
			return fmt.Errorf("%s is %s", d.Path, d.What)
		}
	}
	return nil
}
