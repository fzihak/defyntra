// Package config loads and checks the settings of one protected site.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fzihak/defyntra/internal/fsx"
)

// DefaultPath is where the configuration lives.
const DefaultPath = "/etc/defyntra/config.json"

// Config is the whole configuration file.
type Config struct {
	Site            string   `json:"site"`
	StateDir        string   `json:"state_dir"`
	ContentDirs     []string `json:"content_dirs"` // relative to site; new passive files here are normal
	IntervalSeconds int      `json:"interval_seconds"`
	WebUser         string   `json:"web_user"`
	FreezeUnits     []string `json:"freeze_units"`               // systemd units that run site code, such as php8.3-fpm.service
	AllowedPrograms []string `json:"allowed_programs,omitempty"` // names the site may start besides mail and image tools
	Telegram        Telegram `json:"telegram"`
	Backup          Backup   `json:"backup"`
}

// Backup describes the copy on another machine. Secrets stay in their own files.
type Backup struct {
	RepositoryFile string   `json:"repository_file,omitempty"`
	PasswordFile   string   `json:"password_file,omitempty"`
	CACert         string   `json:"ca_cert,omitempty"`
	Databases      []string `json:"databases,omitempty"`
	Confirmed      bool     `json:"confirmed,omitempty"` // the user has saved the password elsewhere
}

// BackupPassword is where the generated repository password is kept.
const BackupPassword = "/etc/defyntra/backup-password"

var databaseName = regexp.MustCompile(`^[A-Za-z0-9_$][A-Za-z0-9_$-]*$`)

// Telegram names the chat for alerts. The token stays in its own file.
type Telegram struct {
	TokenFile string `json:"token_file,omitempty"`
	ChatID    string `json:"chat_id,omitempty"`
}

// Load reads and validates path.
func Load(path string) (*Config, error) {
	if err := fsx.TrustedParents(path); err != nil {
		return nil, err
	}
	_, fi, err := fsx.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s must be a regular file writable only by root", path)
	}
	var c Config
	if err := fsx.ReadJSON(path, &c); err != nil {
		return nil, err
	}
	return &c, c.Validate()
}

// CheckSite refuses places where a rewind could not work safely. It is not part
// of Validate: an attacker who breaks the site folder must not be able to stop
// commands such as freeze.
func (c *Config) CheckSite() error {
	anchor, err := fsx.Anchor(c.Site)
	if err != nil {
		return err
	}
	if anchor == "/" {
		return fmt.Errorf("site: no folder above %s except / belongs to root alone, so there is no safe place next to it", c.Site)
	}
	parent, err := fsx.OpenDir(filepath.Dir(c.Site))
	if err != nil {
		return fmt.Errorf("site: %w (links in the path are not allowed)", err)
	}
	defer parent.Close()
	for dir := filepath.Dir(c.Site); dir != anchor; dir = filepath.Dir(dir) {
		if _, fi, err := fsx.Stat(dir); err != nil {
			return err
		} else if fi.Mode().Perm()&0o002 != 0 {
			return fmt.Errorf("site: %s is writable by everyone", dir)
		}
	}
	a, err := fsx.DirID(anchor)
	if err != nil {
		return err
	}
	p, err := fsx.FileID(parent)
	if err != nil {
		return err
	}
	if a.Dev != p.Dev {
		return fmt.Errorf("site: %s and %s are on different file systems, so they cannot be swapped", anchor, filepath.Dir(c.Site))
	}
	return nil
}

// Validate refuses any setting that would make Defyntra unsafe to run.
func (c *Config) Validate() error {
	for name, p := range map[string]string{"site": c.Site, "state_dir": c.StateDir} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.Count(p, "/") < 2 {
			return fmt.Errorf("%s %q must be a clean absolute path at least two levels deep", name, p)
		}
	}
	if err := fsx.TrustedParents(c.StateDir); err != nil {
		return fmt.Errorf("state_dir: %w", err)
	}
	if within(c.Site, c.StateDir) || within(c.StateDir, c.Site) {
		return errors.New("site and state_dir must not contain each other")
	}
	for _, d := range c.ContentDirs {
		if !filepath.IsLocal(d) || filepath.Clean(d) != d || d == "." {
			return fmt.Errorf("content directory %q must be a clean path inside the site", d)
		}
	}
	for _, u := range c.FreezeUnits {
		if strings.HasPrefix(u, "-") || !strings.HasSuffix(u, ".service") || strings.ContainsAny(u, "/ \t\n*?[") {
			return fmt.Errorf("freeze unit %q must be a plain name ending in .service", u)
		}
	}
	if c.IntervalSeconds < 5 || c.IntervalSeconds > 3600 {
		return errors.New("interval_seconds must be between 5 and 3600")
	}
	if (c.Telegram.TokenFile == "") != (c.Telegram.ChatID == "") {
		return errors.New("telegram needs both token_file and chat_id")
	}
	for _, p := range c.AllowedPrograms {
		if p == "" || strings.ContainsAny(p, "/ \t\n") {
			return fmt.Errorf("allowed program %q must be a plain name", p)
		}
	}
	for _, d := range c.Backup.Databases {
		if !databaseName.MatchString(d) {
			return fmt.Errorf("database name %q is not supported", d)
		}
	}
	if (c.Backup.RepositoryFile == "") != (c.Backup.PasswordFile == "") {
		return errors.New("backup needs both repository_file and password_file")
	}
	return nil
}

// Interval is the time between two checks.
func (c *Config) Interval() time.Duration { return time.Duration(c.IntervalSeconds) * time.Second }

// Prepare creates the private state directory.
func (c *Config) Prepare() error {
	for _, d := range []string{"", "objects", "tmp", "snapshots", "incidents", "swaps", "freezes", "dumps", "cache"} {
		if err := os.MkdirAll(filepath.Join(c.StateDir, d), 0o700); err != nil {
			return err
		}
	}
	return os.Chmod(c.StateDir, 0o700)
}

// Lock allows one changing command at a time.
func (c *Config) Lock() (func(), error) { return fsx.Lock(filepath.Join(c.StateDir, "lock")) }

// LockWait waits for a check by the watcher to finish.
func (c *Config) LockWait(limit time.Duration) (func(), error) {
	return wait(limit, c.Lock)
}

// LockFreeze is separate from Lock, so that a long check, deploy or rewind can
// never delay a freeze.
func (c *Config) LockFreeze() (func(), error) {
	return wait(10*time.Second, func() (func(), error) { return fsx.Lock(filepath.Join(c.StateDir, "freeze.lock")) })
}

func wait(limit time.Duration, lock func() (func(), error)) (func(), error) {
	for end := time.Now().Add(limit); ; time.Sleep(100 * time.Millisecond) {
		unlock, err := lock()
		if !errors.Is(err, fsx.ErrLocked) || time.Now().After(end) {
			return unlock, err
		}
	}
}

// Detect suggests content directories for well-known applications.
func Detect(site string) (app string, content []string) {
	exists := func(p string) bool { _, err := os.Lstat(filepath.Join(site, p)); return err == nil }
	switch {
	case exists("wp-includes"):
		return "WordPress", []string{"wp-content/uploads", "wp-content/cache"}
	case exists("artisan"):
		return "Laravel", []string{"storage"}
	}
	return "unknown", nil
}

func within(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }
