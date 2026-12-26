package main

import (
	"errors"
	"fmt"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/server"
	"github.com/fzihak/defyntra/internal/store"
	"github.com/fzihak/defyntra/internal/watch"
)

// serverState shows the server or its changes, and saves what was shown.
func serverState(c *config.Config, st *store.Store, accept string) error {
	now := server.Read("", c.WebUser)
	id := server.ID(now)
	if accept != "" {
		if accept != id {
			return fmt.Errorf("the server changed, or this is another list: %q is not the present one. Run: defyntra server", accept)
		}
		if err := server.Save(c.StateDir, st, now); err != nil {
			return err
		}
		if err := watch.ServerApproved(c.StateDir); err != nil {
			return err
		}
		fmt.Printf("Saved. %d things are watched from now on.\n", len(now))
		return nil
	}
	old, err := server.Load(c.StateDir)
	switch {
	case errors.Is(err, server.ErrNone):
		printServer(now)
		fmt.Print("\nLook at this list. An attacker may already have left something in it.\nIs there a user, key, cron job, service or port that you do not know?\n")
	case err != nil:
		return err
	default:
		changes := server.Diff(old.Items, now)
		if len(changes) == 0 {
			fmt.Printf("No change since %s. %d things are watched.\n", old.Saved.Format("2006-01-02 15:04:05 MST"), len(now))
			return nil
		}
		fmt.Printf("%d change(s) since %s:\n", len(changes), old.Saved.Format("2006-01-02 15:04:05 MST"))
		for _, ch := range changes {
			fmt.Printf("  [%s] %s: %s\n", ch.Level(), ch.Item(), ch.What)
		}
		fmt.Println("\nDefyntra does not undo these. Remove what is not yours.")
	}
	fmt.Println("Nothing has been saved. If all of it is yours, run: defyntra server --accept", id)
	return nil
}

// printServer prints everything that is short enough to read, and counts the rest.
func printServer(items []server.Item) {
	for _, a := range server.Areas {
		n, hidden := 0, 0
		for _, i := range items {
			if i.Area != a {
				continue
			}
			n++
			switch a {
			case "user", "password", "ssh-settings", "startup", "web-settings":
				if i.Value != "none" && !(a == "user" && server.CanLogIn(i)) {
					continue // counted below
				}
			}
			if i.Ordinary() {
				hidden++
				continue
			}
			fmt.Println(" ", i)
		}
		if hidden > 0 {
			fmt.Printf("  %d more that belong to installed packages\n", hidden)
		}
		switch a {
		case "user", "ssh-settings", "startup", "web-settings":
			fmt.Printf("  %d %s in total\n", n, server.Plural(a))
		}
	}
}
