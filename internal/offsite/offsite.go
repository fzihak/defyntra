// Package offsite copies everything needed to rebuild a site to a restic
// rest-server on another machine. That server must run in append-only mode, so
// that an attacker with root here can add backups but not remove them.
package offsite

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fzihak/defyntra/internal/config"
	"github.com/fzihak/defyntra/internal/fsx"
)

// MaxAge is how old the newest backup may be before the watcher complains.
const MaxAge = 24 * time.Hour

const (
	tag      = "defyntra"
	infoName = "backup-info.json"
)

// Repo is the address of a repository and the files with its secrets.
type Repo struct {
	RepositoryFile string
	PasswordFile   string
	CACert         string
	CacheDir       string
}

// FromConfig returns the repository of a configured site.
func FromConfig(c *config.Config) Repo {
	return Repo{c.Backup.RepositoryFile, c.Backup.PasswordFile, c.Backup.CACert, filepath.Join(c.StateDir, "cache")}
}

func secret(path string) (string, error) {
	if err := fsx.TrustedParents(path); err != nil {
		return "", err
	}
	_, fi, err := fsx.Stat(path)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s must be a regular file readable only by root (chmod 600)", path)
	}
	b, err := os.ReadFile(path)
	s := strings.TrimSpace(string(b))
	if err == nil && (s == "" || strings.ContainsAny(s, "\r\n")) {
		err = fmt.Errorf("%s must hold exactly one line", path)
	}
	return s, err
}

// address checks the repository URL. Errors never contain it, because it holds a password.
func (r Repo) address() (*url.URL, error) {
	s, err := secret(r.RepositoryFile)
	if err != nil {
		return nil, err
	}
	raw, ok := strings.CutPrefix(s, "rest:")
	if !ok {
		return nil, fmt.Errorf("%s must hold an address like rest:https://USER:PASSWORD@HOST:8000/USER/ (only rest-server can refuse deletion)", r.RepositoryFile)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%s does not hold a valid address", r.RepositoryFile)
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, fmt.Errorf("%s must use https, or anyone on the network can read its password", r.RepositoryFile)
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	return u, nil
}

// CheckAppendOnly proves that the server refuses deletion. It asks to delete an
// object that does not exist: an append-only server answers 403, any other
// server reports success or not found. Nothing can be lost either way.
func (r Repo) CheckAppendOnly(ctx context.Context) error {
	u, err := r.address()
	if err != nil {
		return err
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	if r.CACert != "" {
		pem, err := os.ReadFile(r.CACert)
		if err != nil {
			return err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return fmt.Errorf("%s holds no certificate", r.CACert)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	client := &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ask := func(method, path string) (int, error) {
		full := *u
		full.Path += path
		req, err := http.NewRequestWithContext(ctx, method, full.String(), nil)
		if err != nil {
			return 0, errors.New("invalid backup server address")
		}
		resp, err := client.Do(req)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err // the outer error prints the address
			}
			return 0, fmt.Errorf("backup server: %w", err)
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	code, err := ask(http.MethodHead, "config")
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("backup server answered %d for this repository; check the address, user and password", code)
	}
	b := make([]byte, 32)
	rand.Read(b)
	if code, err = ask(http.MethodDelete, "data/"+hex.EncodeToString(b)); err != nil {
		return err
	}
	if code != http.StatusForbidden {
		return fmt.Errorf("the backup server allows deletion (answer %d), so an attacker could destroy your backups. Start rest-server with --append-only", code)
	}
	return nil
}

// restic runs one restic command. Secrets go through files, never arguments.
func (r Repo) restic(ctx context.Context, args ...string) ([]byte, error) {
	u, err := r.address()
	if err != nil {
		return nil, err
	}
	if _, err := secret(r.PasswordFile); err != nil {
		return nil, err
	}
	all := []string{"--repository-file", r.RepositoryFile, "--password-file", r.PasswordFile}
	if r.CACert != "" {
		all = append(all, "--cacert", r.CACert)
	}
	if r.CacheDir != "" {
		all = append(all, "--cache-dir", r.CacheDir)
	} else {
		all = append(all, "--no-cache")
	}
	cmd := exec.CommandContext(ctx, "restic", append(all, args...)...)
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/root"}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("restic is not installed (Debian and Ubuntu: apt install restic)")
		}
		msg := strings.TrimSpace(errb.String())
		if p, ok := u.User.Password(); ok && p != "" {
			msg = strings.NewReplacer(p, "***", url.QueryEscape(p), "***", url.PathEscape(p), "***").Replace(msg)
		}
		if len(msg) > 1500 {
			msg = msg[:1500] + "..."
		}
		return out.Bytes(), fmt.Errorf("restic %s: %w: %s", args[0], err, msg)
	}
	return out.Bytes(), nil
}

// NewPassword writes a random repository password and returns it.
func NewPassword(path string) (string, error) {
	b := make([]byte, 25) // 200 bits
	rand.Read(b)
	s := base32.StdEncoding.EncodeToString(b)
	var parts []string
	for i := 0; i < len(s); i += 5 {
		parts = append(parts, s[i:i+5])
	}
	p := strings.Join(parts, "-")
	return p, fsx.WriteFile(path, []byte(p+"\n"), 0o600)
}

// Code is the part of the password a user types to show that it was saved.
func (r Repo) Code() (string, error) {
	p, err := secret(r.PasswordFile)
	return p[max(0, len(p)-5):], err
}

// Init creates the repository, or opens it if it exists with the same password.
func (r Repo) Init(ctx context.Context) error {
	if _, err := r.restic(ctx, "cat", "config"); err == nil {
		return nil
	}
	_, err := r.restic(ctx, "init")
	return err
}

// Info describes a backup, so that it can be used on a server without configuration.
type Info struct {
	Site        string   `json:"site"`
	StateDir    string   `json:"state_dir"`
	ContentDirs []string `json:"content_dirs"`
	Dumps       []string `json:"dumps"` // absolute paths
}

// Result is remembered between runs.
type Result struct {
	LastSuccess time.Time `json:"last_success"`
	LastTry     time.Time `json:"last_try"`
	ID          string    `json:"id,omitempty"`
	Error       string    `json:"error,omitempty"`
}

func resultPath(c *config.Config) string { return filepath.Join(c.StateDir, "backup.json") }

// Last returns the result of the last backup.
func Last(c *config.Config) (Result, error) {
	var r Result
	err := fsx.ReadJSON(resultPath(c), &r)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return r, err
}

// Overdue explains why there is no recent backup, or returns "".
func Overdue(c *config.Config, now time.Time) string {
	if !c.Backup.Confirmed {
		return ""
	}
	r, err := Last(c)
	switch {
	case err != nil:
		return "the backup state cannot be read: " + err.Error()
	case r.LastSuccess.After(now.Add(time.Hour)):
		return "the last backup is dated in the future; check the clock of this server"
	case now.Sub(r.LastSuccess) > MaxAge:
		when := "never"
		if !r.LastSuccess.IsZero() {
			when = r.LastSuccess.Format("2006-01-02 15:04 MST")
		}
		s := "no complete backup in the last 24 hours (last: " + when + ")"
		if r.Error != "" {
			s += ". Last error: " + r.Error
		}
		return s
	}
	return ""
}

// Run makes one backup and records how it went.
func Run(ctx context.Context, c *config.Config) (Result, error) {
	r, err := Last(c)
	if err != nil {
		r = Result{}
	}
	r.LastTry, r.Error = time.Now().UTC(), ""
	id, err := backup(ctx, c)
	if err != nil {
		r.Error = err.Error()
	} else {
		r.ID, r.LastSuccess = id, r.LastTry
	}
	return r, errors.Join(err, fsx.WriteJSON(resultPath(c), r))
}

func backup(ctx context.Context, c *config.Config) (string, error) {
	repo := FromConfig(c)
	// Checked every time: someone may have restarted the server without append-only.
	if err := repo.CheckAppendOnly(ctx); err != nil {
		return "", err
	}
	// Snapshots are listed before restic starts. Their objects are already
	// complete, so a snapshot made meanwhile cannot end up without its content.
	var paths []string
	for _, d := range []string{"snapshots", "incidents", "freezes"} {
		m, err := filepath.Glob(filepath.Join(c.StateDir, d, "*.json"))
		if err != nil {
			return "", err
		}
		if d == "snapshots" && len(m) == 0 {
			return "", errors.New("take a snapshot first; without one a backup cannot tell clean files from hacked ones")
		}
		paths = append(paths, m...)
	}
	info := Info{Site: c.Site, StateDir: c.StateDir, ContentDirs: c.ContentDirs}
	if old, err := filepath.Glob(filepath.Join(c.StateDir, "dumps", "*")); err == nil {
		for _, p := range old { // left by a run that was killed
			os.Remove(p)
		}
	}
	for _, db := range c.Backup.Databases {
		p := filepath.Join(c.StateDir, "dumps", db+".sql")
		defer os.Remove(p) // it holds customer data
		if err := dump(ctx, db, p); err != nil {
			return "", fmt.Errorf("database %s: %w", db, err)
		}
		info.Dumps = append(info.Dumps, p)
	}
	infoPath := filepath.Join(c.StateDir, infoName)
	if err := fsx.WriteJSON(infoPath, info); err != nil {
		return "", err
	}
	paths = append(append(paths, infoPath, filepath.Join(c.StateDir, "objects"), c.Site), info.Dumps...)
	list := filepath.Join(c.StateDir, "tmp", "backup-paths")
	if err := fsx.WriteFile(list, []byte(strings.Join(paths, "\x00")+"\x00"), 0o600); err != nil {
		return "", err
	}
	defer os.Remove(list)
	out, err := repo.restic(ctx, "backup", "--json", "--tag", tag, "--files-from-raw", list)
	if err != nil {
		return "", err // also when some files could not be read: that backup is not complete
	}
	for _, line := range bytes.Split(out, []byte("\n")) {
		var m struct {
			Type string `json:"message_type"`
			ID   string `json:"snapshot_id"`
		}
		if json.Unmarshal(line, &m) == nil && m.Type == "summary" && m.ID != "" {
			return m.ID, nil
		}
	}
	return "", errors.New("restic did not confirm the backup")
}

func dump(ctx context.Context, db, path string) error {
	bin := "mysqldump"
	if _, err := exec.LookPath(bin); err != nil {
		bin = "mariadb-dump"
	}
	tmp := path + ".partial"
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	defer f.Close()
	cmd := exec.CommandContext(ctx, bin, "--single-transaction", "--quick", "--routines", "--triggers", "--events", "--hex-blob", "--default-character-set=utf8mb4", db)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/root"}
	var errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = f, &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %.500s", bin, err, strings.TrimSpace(errb.String()))
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	end := make([]byte, min(200, fi.Size()))
	if _, err := f.ReadAt(end, fi.Size()-int64(len(end))); err != nil {
		return err
	}
	if !bytes.Contains(end, []byte("-- Dump completed")) {
		return errors.New("the dump is not complete")
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Backup is one entry in the repository.
type Backup struct {
	ID       string    `json:"id"`
	Short    string    `json:"short_id"`
	Time     time.Time `json:"time"`
	Hostname string    `json:"hostname"`
	Paths    []string  `json:"paths"`
}

// List returns the backups, oldest first.
func (r Repo) List(ctx context.Context) ([]Backup, error) {
	out, err := r.restic(ctx, "snapshots", "--json", "--no-lock", "--tag", tag)
	if err != nil {
		return nil, err
	}
	var l []Backup
	if err := json.Unmarshal(out, &l); err != nil {
		return nil, fmt.Errorf("restic snapshots: %w", err)
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Time.Before(l[j].Time) })
	return l, nil
}

var idFormat = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

// Fetch downloads one backup into dir and returns its description. Everything
// in it comes from a server that may have been hacked, so nothing is trusted.
func (r Repo) Fetch(ctx context.Context, id, dir string) (Info, error) {
	var info Info
	if !idFormat.MatchString(id) {
		return info, fmt.Errorf("%q is not a backup ID", id)
	}
	all, err := r.List(ctx)
	if err != nil {
		return info, err
	}
	var found []Backup
	for _, b := range all {
		if strings.HasPrefix(b.ID, id) {
			found = append(found, b)
		}
	}
	if len(found) != 1 {
		return info, fmt.Errorf("%d backups match %q", len(found), id)
	}
	path := ""
	for _, p := range found[0].Paths {
		if filepath.Base(p) == infoName {
			path = p
		}
	}
	if path == "" {
		return info, errors.New("this backup was not made by defyntra")
	}
	if _, err := r.restic(ctx, "restore", found[0].ID, "--no-lock", "--target", dir); err != nil {
		return info, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return info, err
	}
	defer root.Close()
	b, err := root.ReadFile(strings.TrimPrefix(filepath.Clean(path), "/"))
	if err != nil {
		return info, err
	}
	if err := json.Unmarshal(b, &info); err != nil {
		return info, fmt.Errorf("%s: %w", infoName, err)
	}
	for _, p := range append([]string{info.Site, info.StateDir}, info.Dumps...) {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return info, fmt.Errorf("the backup names an unsafe path %q", p)
		}
		// No link on the way: it could point into this server.
		for q := strings.TrimPrefix(p, "/"); q != "."; q = filepath.Dir(q) {
			fi, err := root.Lstat(q)
			if err != nil {
				return info, err
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return info, fmt.Errorf("the backup hides a link at %q", q)
			}
		}
	}
	for _, d := range info.ContentDirs {
		if !filepath.IsLocal(d) || filepath.Clean(d) != d || d == "." {
			return info, fmt.Errorf("the backup names an unsafe folder %q", d)
		}
	}
	return info, nil
}
