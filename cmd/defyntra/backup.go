package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/notify"
	"github.com/fzihak/defyntra/internal/offsite"
	"github.com/fzihak/defyntra/internal/rewind"
	"github.com/fzihak/defyntra/internal/store"
)

// interruptible lets a stopped command remove its temporary database dumps.
func interruptible() (context.Context, func()) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func backupSetup(c *config.Config, fs *flag.FlagSet, parse func(int) error, path string) error {
	var dbs list
	repoFile, ca := fs.String("repository-file", "", ""), fs.String("ca-cert", "", "")
	fs.Var(&dbs, "database", "")
	if err := parse(0); err != nil {
		return err
	}
	if *repoFile == "" {
		return errors.New("--repository-file is missing. Write the address into a file with mode 600: rest:https://USER:PASSWORD@HOST:8000/USER/")
	}
	c.Backup = config.Backup{RepositoryFile: *repoFile, PasswordFile: config.BackupPassword, CACert: *ca, Databases: dbs}
	if err := c.Validate(); err != nil {
		return err
	}
	if _, err := os.Lstat(c.Backup.PasswordFile); errors.Is(err, os.ErrNotExist) {
		if _, err := offsite.NewPassword(c.Backup.PasswordFile); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	ctx, stop := interruptible()
	defer stop()
	repo := offsite.FromConfig(c)
	if err := repo.Init(ctx); err != nil {
		return err
	}
	if err := repo.CheckAppendOnly(ctx); err != nil {
		return err
	}
	if err := fsx.WriteJSON(path, c); err != nil {
		return err
	}
	password, err := os.ReadFile(c.Backup.PasswordFile)
	if err != nil {
		return err
	}
	fmt.Printf(`The backup server works and refuses deletion.

SAVE THIS OUTSIDE THIS SERVER NOW, on paper or in a password manager:

  Backup password: %s
  Backup address:  the line in %s

Without both, nobody can open your backups. Not you, and not the Defyntra project.
An attacker with root on this server can READ old backups with it, but not delete them.

After saving it, run this with the last 5 characters of the password:
  defyntra backup-confirm CODE
No backup is made until then.
`, strings.TrimSpace(string(password)), *repoFile)
	if len(dbs) == 0 {
		fmt.Println("\nWARNING: no --database given. Orders, users and posts will NOT be in the backup.")
	}
	return nil
}

func backupConfirm(c *config.Config, fs *flag.FlagSet, parse func(int) error, path string) error {
	if err := parse(1); err != nil {
		return err
	}
	if c.Backup.RepositoryFile == "" {
		return errors.New("run defyntra backup-setup first")
	}
	code, err := offsite.FromConfig(c).Code()
	if err != nil {
		return err
	}
	if fs.Arg(0) != code {
		return errors.New("that is not the end of the password. Look at the copy you saved")
	}
	c.Backup.Confirmed = true
	if err := fsx.WriteJSON(path, c); err != nil {
		return err
	}
	fmt.Println("Confirmed. Next:\n  defyntra backup\n  systemctl enable --now defyntra-backup.timer\n  systemctl restart defyntra")
	return nil
}

func backup(c *config.Config) error {
	if !c.Backup.Confirmed {
		return errors.New("backups are not set up; run defyntra backup-setup, then defyntra backup-confirm")
	}
	unlock, err := fsx.Lock(filepath.Join(c.StateDir, "backup.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	ctx, stop := interruptible()
	defer stop()
	r, err := offsite.Run(ctx, c)
	if err != nil {
		if notify.Enabled(c.Telegram) {
			err = errors.Join(err, notify.Send(context.Background(), c.Telegram, "Defyntra backup failed: "+err.Error()))
		}
		return err
	}
	fmt.Printf("Backup %.8s complete.\n", r.ID)
	return nil
}

func backups(r offsite.Repo) error {
	if r.RepositoryFile == "" {
		return errors.New("backups are not set up; run defyntra backup-setup")
	}
	ctx, stop := interruptible()
	defer stop()
	l, err := r.List(ctx)
	for _, b := range l {
		fmt.Printf("%.8s  %s  from %q\n", b.ID, b.Time.UTC().Format("2006-01-02 15:04:05 MST"), b.Hostname)
	}
	return err
}

func restore(fs *flag.FlagSet, parse func(int) error) error {
	var r offsite.Repo
	fs.StringVar(&r.RepositoryFile, "repository-file", "", "")
	fs.StringVar(&r.PasswordFile, "password-file", "", "")
	fs.StringVar(&r.CACert, "ca-cert", "", "")
	id, to, into := fs.String("backup", "", ""), fs.String("to", "", ""), fs.String("into", "", "")
	if err := parse(0); err != nil {
		return err
	}
	if r.RepositoryFile == "" || r.PasswordFile == "" {
		return errors.New("restore needs --repository-file and --password-file")
	}
	if *id == "" {
		if err := backups(r); err != nil {
			return err
		}
		fmt.Println("\nChoose a backup from BEFORE the attack, then add: --backup ID --into /srv/NEW-FOLDER")
		return nil
	}
	if !filepath.IsAbs(*into) || filepath.Clean(*into) != *into {
		return errors.New("--into must be a clean absolute path")
	}
	if err := fsx.TrustedParents(*into); err != nil {
		return err
	}
	if err := os.Mkdir(*into, 0o700); err != nil {
		return err // never restore over something that exists
	}
	ctx, stop := interruptible()
	defer stop()
	old := filepath.Join(*into, "old-server")
	if err := os.Mkdir(old, 0o700); err != nil {
		return err
	}
	fmt.Println("Downloading ...")
	info, err := r.Fetch(ctx, *id, old)
	if err != nil {
		return err
	}
	st := store.Open(filepath.Join(old, info.StateDir))
	snap, err := st.Load(*to)
	if err != nil {
		return err
	}
	if snap.Site != info.Site {
		return fmt.Errorf("snapshot %s belongs to another site", snap.ID)
	}
	site := filepath.Join(*into, "site")
	p, err := rewind.Export(st, snap, filepath.Join(old, info.Site), info.ContentDirs, site)
	if err != nil {
		return err
	}
	fmt.Printf("Clean site: %s\n  from snapshot %s, plus %d newer passive file(s)\n", site, snap.ID, p.Count("keep"))
	if n := p.Count("set-aside") + p.Count("restore"); n > 0 {
		fmt.Printf("  %d changed or suspicious path(s) were NOT used. Look at them in %s:\n", n, filepath.Join(old, info.Site))
		shown := 0
		for _, a := range p.Actions {
			if a.Do == "keep" {
				continue
			}
			if shown++; shown > 30 {
				fmt.Println("  ...")
				break
			}
			fmt.Printf("  %s (%s)\n", a.Path, a.Reason)
		}
	}
	for _, d := range info.Dumps {
		fmt.Printf("Database: %s\n  exactly as it was at backup time. It may hold changes by the attacker.\n", filepath.Join(old, d))
	}
	if len(info.Dumps) == 0 {
		fmt.Println("This backup holds NO database.")
	}
	fmt.Printf(`
Nothing outside %s was changed. Before you go online:
  1. Compare the list above and look through the site.
  2. Check that file owners fit this server (user numbers can differ).
  3. Import the database into a NEW, empty one. Look for unknown admin users.
  4. Change every password and key that was on the old server.
  5. Move the site into place, update it, then run defyntra init here.
`, *into)
	return nil
}
