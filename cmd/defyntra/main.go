// Command defyntra watches one website on a Linux server, freezes it during an
// attack, and rewinds its files to a clean state.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/freeze"
	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/notify"
	"github.com/fzihak/defyntra/internal/offsite"
	"github.com/fzihak/defyntra/internal/rewind"
	"github.com/fzihak/defyntra/internal/server"
	"github.com/fzihak/defyntra/internal/store"
	"github.com/fzihak/defyntra/internal/tree"
	"github.com/fzihak/defyntra/internal/watch"
)

var (
	version   = "development"
	userUmask int // for deploy commands, whose files the web server must be able to read
)

const usage = `Defyntra: self-healing security for Linux servers. EXPERIMENTAL, see README.

Set up
  init --site DIR [--web-user www-data] [--content DIR]... [--unit NAME.service]...
  snapshot [--note TEXT] [--accept]   save the present state as clean
  deploy -- COMMAND [ARGS]            run your deploy, then take a snapshot
  server [--accept ID]                show users, SSH keys, cron jobs, services and
                                      ports, or what changed; accept saves them as clean
  test-alert                          send a test message to Telegram

Look (changes nothing on the site)
  status
  check                               look for changes now
  watch                               keep looking; used by the system service
  incidents [NUMBER]
  snapshots

Copy to another machine (needs restic here and rest-server --append-only there)
  backup-setup --repository-file FILE [--ca-cert FILE] [--database NAME]...
  backup-confirm CODE                 after you saved the password elsewhere
  backup
  backups
  restore --repository-file FILE --password-file FILE [--ca-cert FILE]
          [--backup ID --into NEWDIR [--to SNAPSHOT]]   on a new, clean server

React
  freeze                              stop site code, block its outgoing connections
  rewind [--to SNAPSHOT]              show what a rewind would do
  rewind [--to SNAPSHOT] --apply PLAN [--while-live]
  undo --yes                          return to the state before the last rewind
  release                             end the freeze
`

func main() {
	log.SetFlags(0)
	userUmask = syscall.Umask(0o077)
	err := command(os.Args[1:])
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		log.Print("defyntra: ", err)
		os.Exit(max(exit.ExitCode(), 1))
	case err != nil:
		log.Fatal("defyntra: ", err)
	}
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func command(args []string) error {
	path := config.DefaultPath
	if p := os.Getenv("DEFYNTRA_CONFIG"); p != "" {
		path = p
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(usage)
		return nil
	}
	name, args := args[0], args[1:]
	if name == "version" {
		fmt.Println(version)
		return nil
	}
	if os.Geteuid() != 0 {
		return errors.New("run this as root")
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	parse := func(maxArgs int) error {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() > maxArgs {
			return fmt.Errorf("unexpected argument %q", fs.Arg(maxArgs))
		}
		return nil
	}
	if name == "init" {
		return initialize(fs, parse, path)
	}
	if name == "restore" { // a new server has no configuration
		return restore(fs, parse)
	}
	c, err := config.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w (run: defyntra init)", err)
	}
	if err != nil {
		return err
	}
	if err := c.Prepare(); err != nil {
		return err
	}
	st := store.Open(c.StateDir)

	switch name {
	case "status":
		return errors.Join(parse(0), status(c, st))
	case "snapshots":
		if err := parse(0); err != nil {
			return err
		}
		ids, err := st.IDs()
		for _, id := range ids {
			s, err := st.Load(id)
			if err != nil {
				fmt.Println(id, "UNUSABLE:", err)
				continue
			}
			fmt.Printf("%s  %6d entries  %q\n", id, len(s.Files), s.Note)
		}
		return err
	case "incidents":
		if err := parse(1); err != nil {
			return err
		}
		return incidents(c, fs.Arg(0))
	case "test-alert":
		if !notify.Enabled(c.Telegram) {
			return errors.New("telegram is not configured in " + path)
		}
		return notify.Send(context.Background(), c.Telegram, "Defyntra test message. Alerts work.")
	case "watch":
		if err := parse(0); err != nil {
			return err
		}
		w, err := watch.New(c)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return w.Run(ctx)
	}

	switch name { // these have their own locks or need none
	case "backup-setup":
		return backupSetup(c, fs, parse, path)
	case "backup-confirm":
		return backupConfirm(c, fs, parse, path)
	case "backup":
		return errors.Join(parse(0), backup(c))
	case "backups":
		if err := parse(0); err != nil {
			return err
		}
		return backups(offsite.FromConfig(c))
	}
	if name == "freeze" { // before the normal lock and recovery: nothing may delay it
		if err := parse(0); err != nil {
			return err
		}
		return doFreeze(c)
	}
	unlock, err := c.LockWait(2 * time.Minute)
	if err != nil {
		return err
	}
	defer unlock()
	did, err := rewind.Recover(c)
	for _, d := range did {
		fmt.Println("Recovery:", d)
	}
	if err != nil {
		return fmt.Errorf("could not recover from an interrupted rewind: %w", err)
	}

	switch name {
	case "snapshot":
		note, accept := fs.String("note", "", ""), fs.Bool("accept", false, "")
		if err := parse(0); err != nil {
			return err
		}
		return snapshot(c, st, *note, *accept)
	case "deploy":
		if err := fs.Parse(args); err != nil {
			return err
		}
		return deploy(c, st, fs.Args())
	case "check":
		if err := parse(0); err != nil {
			return err
		}
		w, err := watch.New(c)
		if err != nil {
			return err
		}
		inc, err := w.Check()
		found, serr := w.CheckServer(true)
		for _, i := range []*watch.Incident{inc, found} {
			if i != nil {
				fmt.Print(i.Text(50))
			}
		}
		if err = errors.Join(err, serr); err == nil && inc == nil && found == nil {
			fmt.Println("Nothing new.")
		}
		return err
	case "server":
		accept := fs.String("accept", "", "")
		if err := parse(0); err != nil {
			return err
		}
		return serverState(c, st, *accept)
	case "release":
		if err := parse(0); err != nil {
			return err
		}
		unlock, err := c.LockFreeze()
		if err != nil {
			return err
		}
		defer unlock()
		_, err = freeze.Release(c)
		if err == nil {
			fmt.Println("Released. The site runs again.")
		}
		return err
	case "rewind":
		to, apply, live := fs.String("to", "", ""), fs.String("apply", "", ""), fs.Bool("while-live", false, "")
		if err := parse(0); err != nil {
			return err
		}
		return doRewind(c, st, *to, *apply, *live)
	case "undo":
		yes := fs.Bool("yes", false, "")
		if err := parse(0); err != nil {
			return err
		}
		if !*yes {
			return errors.New("undo brings back everything the rewind removed, including any web shell; repeat with --yes if you want that")
		}
		s, err := rewind.Undo(c)
		if err == nil {
			fmt.Printf("Undone. The other state is kept in %s\n", s.Other)
			warn(s)
		}
		return err
	}
	return fmt.Errorf("unknown command %q (try: defyntra help)", name)
}

func initialize(fs *flag.FlagSet, parse func(int) error, path string) error {
	var content, units list
	site, user := fs.String("site", "", ""), fs.String("web-user", "www-data", "")
	state := fs.String("state", "/var/lib/defyntra", "")
	fs.Var(&content, "content", "")
	fs.Var(&units, "unit", "")
	if err := parse(0); err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists; edit it instead", path)
	}
	c := &config.Config{Site: *site, StateDir: *state, ContentDirs: content, IntervalSeconds: 30, WebUser: *user, FreezeUnits: units}
	app, detected := config.Detect(*site)
	if len(content) == 0 {
		c.ContentDirs = detected
	}
	if len(units) == 0 {
		names, _ := filepath.Glob("/etc/php/*/fpm")
		for _, n := range names {
			c.FreezeUnits = append(c.FreezeUnits, "php"+filepath.Base(filepath.Dir(n))+"-fpm.service")
		}
	}
	if err := errors.Join(c.Validate(), c.CheckSite()); err != nil {
		return err
	}
	if _, err := fsx.DirID(c.Site); err != nil {
		return err
	}
	if err := fsx.TrustedParents(c.Site); err != nil {
		// In a home directory PHP normally runs as its owner.
		_, fi, err := fsx.Stat(c.Site)
		if err != nil {
			return err
		}
		owner, err := osuser.LookupId(strconv.Itoa(int(fi.Sys().(*syscall.Stat_t).Uid)))
		if err != nil {
			return err
		}
		given := false
		fs.Visit(func(f *flag.Flag) { given = given || f.Name == "web-user" })
		if !given && owner.Uid != "0" {
			c.WebUser = owner.Username
		}
		fmt.Printf(`NOTE: %s can change the folder above this site.
  A rewind only restores the site folder. "defyntra server" shows SSH keys, cron
  jobs and startup files of that user, but you must clean them yourself.
`, owner.Username)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := fsx.TrustedParents(path); err != nil {
		return err
	}
	if err := c.Prepare(); err != nil {
		return err
	}
	if err := fsx.WriteJSON(path, c); err != nil {
		return err
	}
	fmt.Printf("Wrote %s\n  application: %s\n  content folders: %v\n  web user: %s\n  freeze stops: %v (with every other site that uses it)\n", path, app, c.ContentDirs, c.WebUser, c.FreezeUnits)
	if len(c.FreezeUnits) == 0 {
		fmt.Println("WARNING: no PHP service found. Set freeze_units, or freeze cannot stop site code.")
	}
	fmt.Println("Next: make sure the site is clean, then run: defyntra snapshot\nThen look at the rest of the server: defyntra server")
	return nil
}

func snapshot(c *config.Config, st *store.Store, note string, accept bool) error {
	s, err := st.Create(c.Site, note, func(files tree.List) error {
		odd := 0
		for i := range files {
			if why := tree.Active(&files[i]); why != "" && tree.InContent(files[i].Path, c.ContentDirs) {
				if odd++; odd <= 30 {
					fmt.Printf("  %s: %s\n", files[i].Path, why)
				}
			}
		}
		if odd > 0 && !accept {
			return fmt.Errorf("%d file(s) in content folders could run code. A snapshot of a hacked site is useless, so look at them first, then repeat with --accept", odd)
		}
		return nil
	})
	if err == nil {
		fmt.Printf("Snapshot %s: %d entries.\n", s.ID, len(s.Files))
	}
	return err
}

func doFreeze(c *config.Config) error {
	unlock, err := c.LockFreeze()
	if err != nil {
		return err
	}
	defer unlock()
	r, err := freeze.Freeze(c)
	if r != nil {
		fmt.Printf("Freeze %s: stopped %v, recorded %d processes.\n", r.ID, r.Stopped, len(r.Processes))
		for _, p := range freeze.Leftover(c) {
			fmt.Printf("Still running as %s: pid %d %q %q\n", c.WebUser, p.PID, p.Name, p.Exe)
		}
	}
	return err
}

func deploy(c *config.Config, st *store.Store, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: defyntra deploy -- COMMAND [ARGS]")
	}
	if f, err := freeze.Current(c); err != nil || f != nil {
		return errors.Join(err, errors.New("the site is frozen; finish the incident first"))
	}
	old, err := st.Load("")
	if err != nil {
		return err
	}
	r, err := fsx.OpenRoot(c.Site)
	if err != nil {
		return err
	}
	files, err := tree.Scan(r, tree.Options{})
	r.Close()
	if err != nil {
		return err
	}
	if before := watch.Judge(tree.Diff(old.Files, files), c.ContentDirs); len(before) > 0 {
		return fmt.Errorf("the site already differs from the last snapshot in %d place(s); a deploy now would mark them as clean. Run: defyntra check, then rewind or snapshot", len(before))
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	started := time.Now()
	private := syscall.Umask(userUmask)
	err = cmd.Run()
	syscall.Umask(private)
	if err != nil {
		return fmt.Errorf("the deploy failed, so no snapshot was taken: %w", err)
	}
	s, err := st.CreateSince(c.Site, "deploy", started, func(files tree.List) error {
		after := watch.Judge(tree.Diff(old.Files, files), c.ContentDirs)
		fmt.Printf("The deploy changed %d path(s):\n", len(after))
		high := 0
		for i, f := range after {
			if f.Level == "high" {
				high++
			}
			if i < 30 {
				fmt.Printf("  %s %s\n", f.Change.What, f.Change.Path)
			}
		}
		if high > 0 {
			return fmt.Errorf("%d change(s) look dangerous, so no snapshot was taken. Look at them, then run: defyntra snapshot --accept", high)
		}
		return nil
	})
	if err == nil {
		fmt.Printf("Snapshot %s.\n", s.ID)
	}
	return err
}

func doRewind(c *config.Config, st *store.Store, to, apply string, live bool) error {
	snap, err := st.Load(to)
	if err != nil {
		return err
	}
	p, err := rewind.Make(c, snap)
	if err != nil {
		return err
	}
	if apply == "" {
		show(os.Stdout, p)
		return nil
	}
	if apply != p.ID {
		return fmt.Errorf("the site changed, or this is another plan: %q is not the present plan %s. Run: defyntra rewind", apply, p.ID)
	}
	f, err := freeze.Current(c)
	if err != nil {
		return err
	}
	if f == nil && !live {
		return errors.New("the site is live, so the attacker may still be active and new uploads can be missed. Run: defyntra freeze (or add --while-live)")
	}
	if f != nil && !freeze.Holding() {
		return errors.New("the freeze is no longer in place, probably because the server restarted. Run: defyntra freeze")
	}
	s, err := rewind.Apply(c, st, p)
	if err != nil {
		return err
	}
	if s.SiteTop.Kind == "" {
		fmt.Println("Done. There was no previous site folder to keep.")
	} else {
		fmt.Printf("Done. The previous state, including all evidence, is kept in %s\n", s.Other)
	}
	warn(s)
	fmt.Println("Files are back, but the way in is probably still open, and the database was not touched.\nBefore you run \"defyntra release\": update the site, change passwords and keys, run \"defyntra server\" to look for ways back in, and check the database for new admin users.")
	return nil
}

func warn(s *rewind.Swap) {
	if len(s.Late) > 0 {
		fmt.Printf("%d path(s) changed during the swap. They are safe in the previous state but not on the site:\n", len(s.Late))
		for _, p := range s.Late {
			fmt.Println(" ", p)
		}
	}
	if s.Warning != "" {
		fmt.Println("WARNING:", s.Warning)
	}
}

func show(w io.Writer, p *rewind.Plan) {
	fmt.Fprintf(w, "Rewind to snapshot %s from %s\n", p.Snapshot.ID, p.Snapshot.Created.Format("2006-01-02 15:04:05 MST"))
	if p.Gone {
		fmt.Fprintln(w, "\nThe site folder is MISSING or was replaced. Everything comes from the snapshot.\nUploads made after it are not on this server any more, unless somebody only moved the folder. Look for it, and in your backup.")
	}
	for _, g := range []struct{ do, title string }{{"restore", "Restore from the snapshot"}, {"set-aside", "Remove from the site (kept as evidence)"}, {"keep", "Keep"}} {
		n := p.Count(g.do)
		if n == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s: %d\n", g.title, n)
		for _, a := range p.Actions {
			if a.Do != g.do {
				continue
			}
			fmt.Fprintf(w, "  %s (%s)\n", a.Path, a.Reason)
		}
	}
	if p.Count("restore")+p.Count("set-aside") == 0 {
		fmt.Fprintln(w, "\nNothing to rewind.")
		return
	}
	fmt.Fprintf(w, "\nThe database is NOT touched. If the attacker changed it, those changes stay.\nNothing has been changed yet. To go ahead: defyntra rewind --to %s --apply %s\n", p.Snapshot.ID, p.ID)
}

func incidents(c *config.Config, number string) error {
	all, err := watch.Incidents(c)
	if err != nil {
		return err
	}
	if number == "" {
		for _, i := range all {
			fmt.Printf("%d  %s  %d change(s)\n", i.Number, i.Time.Format("2006-01-02 15:04:05 MST"), len(i.Findings))
		}
		return nil
	}
	n, err := strconv.Atoi(number)
	if err != nil {
		return err
	}
	for _, i := range all {
		if i.Number == n {
			fmt.Print(i.Text(len(i.Findings)))
			for _, f := range i.Findings {
				if p := f.Program; p != nil {
					fmt.Printf("%s pid %d, parent %d, user %d: %q\n", p.Time.Format("15:04:05.000"), p.PID, p.Parent, p.UID, p.Args)
				}
				if s := f.Server; s != nil {
					for _, x := range []struct {
						when string
						item *server.Item
					}{{"before", s.Old}, {"now", s.New}} {
						if x.item != nil && x.item.Object != "" {
							fmt.Printf("%s %s: %s\n", x.when, x.item, filepath.Join(c.StateDir, "objects", x.item.Object[:2], x.item.Object))
						}
					}
				}
				if f.Evidence != "" {
					fmt.Printf("evidence %s: %s\n", f.Change.Path, filepath.Join(c.StateDir, "objects", f.Evidence[:2], f.Evidence))
				}
			}
			return nil
		}
	}
	return fmt.Errorf("no incident %d", n)
}

func status(c *config.Config, st *store.Store) error {
	fmt.Println("Site:     ", c.Site)
	ids, err := st.IDs()
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		fmt.Println("Snapshots: none. NOT PROTECTED. Run: defyntra snapshot")
	} else {
		fmt.Printf("Snapshots: %d, newest %s\n", len(ids), ids[len(ids)-1])
	}
	switch state, err := server.Load(c.StateDir); {
	case errors.Is(err, server.ErrNone):
		fmt.Println("Server:    NOT WATCHED. Run: defyntra server")
	case err != nil:
		return err
	default:
		s := "as it was"
		if n := len(server.Diff(state.Items, server.Read("", c.WebUser))); n > 0 {
			s = fmt.Sprintf("%d DIFFERENCE(S). Run: defyntra server", n)
		}
		fmt.Printf("Server:    %s, saved %s\n", s, state.Saved.Format("2006-01-02 15:04:05 MST"))
	}
	all, err := watch.Incidents(c)
	if err != nil {
		return err
	}
	fmt.Println("Incidents:", len(all))
	fmt.Println("Watcher:  ", watch.Health(c, time.Now()))
	f, err := freeze.Current(c)
	if err != nil {
		return err
	}
	switch {
	case f == nil:
		fmt.Println("Frozen:    no")
	case freeze.Holding():
		fmt.Println("Frozen:    yes, since", f.Time.Format("2006-01-02 15:04:05 MST"))
	default:
		fmt.Println("Frozen:    INCOMPLETE, probably because the server restarted. Run: defyntra freeze")
	}
	if !notify.Enabled(c.Telegram) {
		fmt.Println("Alerts:    off, only written to the log")
	} else {
		fmt.Println("Alerts:    Telegram")
	}
	switch last, err := offsite.Last(c); {
	case !c.Backup.Confirmed:
		fmt.Println("Backup:    NOT SET UP. If this server is lost, everything is lost. Run: defyntra backup-setup")
	case err != nil:
		return err
	case offsite.Overdue(c, time.Now()) != "":
		fmt.Println("Backup:    PROBLEM:", offsite.Overdue(c, time.Now()))
	case last.Error != "":
		fmt.Println("Backup:    LAST TRY FAILED:", last.Error)
	default:
		fmt.Println("Backup:   ", last.LastSuccess.Format("2006-01-02 15:04:05 MST"))
	}
	return nil
}
