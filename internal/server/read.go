// Package server notices changes to the places where attackers leave a way back
// into a server: users, SSH keys, sudo rules, cron jobs, services, startup
// files, the web server's settings and open ports. It only reads.
//
// Home directories belong to possible attackers. Nothing in them may block a
// check, use up memory, or stay silent because it cannot be read.
package server

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

const (
	maxFile  = 1 << 20  // larger files are reported, not read
	maxTotal = 64 << 20 // for one check
	maxDir   = 1000     // entries of one folder
	maxDepth = 5
	oPath    = 0x200000 // O_PATH, which package syscall does not name
)

// Item is one thing that should not change unnoticed. Names and details are
// escaped, because an attacker chooses many of them.
type Item struct {
	Area   string `json:"area"`
	Name   string `json:"name"`
	Value  string `json:"value"`            // compared
	Detail string `json:"detail,omitempty"` // only shown
	Object string `json:"object,omitempty"` // stored copy of a file
	Web    bool   `json:"web,omitempty"`    // belongs to the user that runs the site

	raw []byte
}

func (i Item) key() string { return i.Area + "\x00" + i.Name }

type reader struct {
	root  string // "" except in tests
	web   string
	left  int64
	items []Item
	users []user
}

type user struct {
	name, home, shell string
	uid, gid          string
}

// Read lists the present state of the server. What cannot be read becomes an
// item that says so, which then differs from the saved state.
func Read(root, webUser string) []Item {
	r := &reader{root: root, web: webUser, left: maxTotal}
	r.accounts()
	r.system()
	r.homes()
	r.ports()
	slices.SortStableFunc(r.items, func(a, b Item) int { return strings.Compare(a.key(), b.key()) })
	// The same file can be reached twice, for example when users share a home.
	out := r.items[:0]
	for _, i := range r.items {
		if n := len(out); n > 0 && out[n-1].key() == i.key() {
			out[n-1].Web = out[n-1].Web || i.Web
			continue
		}
		out = append(out, i)
	}
	return out
}

func (r *reader) add(i Item) { r.items = append(r.items, i) }

func escape(s string) string {
	q := strconv.Quote(s)
	return q[1 : len(q)-1]
}

func short(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// open never blocks and never opens a device: the type is known before the
// content is touched. Links are followed, as sshd and cron do.
func (r *reader) open(path string) (*os.File, fs.FileInfo, error) {
	fd, err := syscall.Open(r.root+path, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	defer syscall.Close(fd)
	self := fmt.Sprintf("/proc/self/fd/%d", fd)
	fi, err := os.Stat(self)
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() && !fi.IsDir() {
		return nil, fi, errors.New("not a regular file")
	}
	f, err := os.OpenFile(self, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	return f, fi, err
}

func missing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

func (r *reader) read(path string) ([]byte, fs.FileInfo, error) {
	f, fi, err := r.open(path)
	if err != nil {
		return nil, fi, err
	}
	defer f.Close()
	if fi.IsDir() {
		return nil, fi, errors.New("is a folder")
	}
	b, err := io.ReadAll(io.LimitReader(f, min(maxFile, r.left)+1))
	if err != nil {
		return nil, fi, err
	}
	if int64(len(b)) > min(maxFile, r.left) {
		return nil, fi, errors.New("too large to check")
	}
	r.left -= int64(len(b))
	return b, fi, nil
}

func (r *reader) failed(area, path string, err error) {
	var e *fs.PathError
	if errors.As(err, &e) {
		err = e.Err // without the changing /proc/self/fd number
	}
	r.add(Item{Area: area, Name: escape(path), Value: "unreadable: " + err.Error(), Detail: "cannot be read: " + err.Error()})
}

// Snap changes these numbers in its units at every automatic update.
var snapRevision = regexp.MustCompile(`(snap-[a-z0-9\\-]+-)[0-9x]+(\.mount)`)

// file adds one file. A missing file adds nothing.
func (r *reader) file(area, path string, web bool) {
	b, fi, err := r.read(path)
	if missing(err) {
		return
	}
	if err != nil {
		r.failed(area, path, err)
		return
	}
	st := fi.Sys().(*syscall.Stat_t)
	r.add(Item{Area: area, Name: escape(path), Web: web, raw: b,
		Value: fmt.Sprintf("%o %d:%d %s", st.Mode&0o7777, st.Uid, st.Gid, digest(snapRevision.ReplaceAll(b, []byte("${1}N$2"))))})
}

// dir adds every file below path. With inside, the content behind links counts
// too, not only where they lead.
func (r *reader) dir(area, path string, inside, web bool) { r.walk(area, path, inside, web, 0) }

func (r *reader) walk(area, path string, inside, web bool, depth int) {
	f, fi, err := r.open(path)
	if missing(err) {
		return
	}
	if err == nil && !fi.IsDir() {
		f.Close()
		err = errors.New("not a folder")
	}
	if err != nil {
		r.failed(area, path, err)
		return
	}
	names, err := f.Readdirnames(maxDir + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		r.failed(area, path, err)
		return
	}
	if len(names) > maxDir || depth > maxDepth {
		r.failed(area, path, errors.New("too many files or folders to check"))
		return
	}
	slices.Sort(names)
	for _, n := range names {
		p := filepath.Join(path, n)
		fi, err := os.Lstat(r.root + p)
		if err != nil {
			continue // gone again
		}
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			to, _ := os.Readlink(r.root + p)
			if area == "service" && snapUnit(n, to) {
				continue
			}
			r.add(Item{Area: area, Name: escape(p) + " (link)", Value: "link " + escape(to), Detail: "leads to " + escape(to), Web: web})
			if inside {
				r.file(area, p, web)
			}
		case fi.IsDir():
			r.walk(area, p, inside, web, depth+1)
		case area == "service" && snapUnit(n, ""):
		default:
			r.file(area, p, web)
		}
	}
}

var snapMount = regexp.MustCompile(`^snap-[a-z0-9\\-]+-[0-9x]+\.mount$`)

// snapUnit recognises the mount units that snapd replaces at every automatic
// update. A mount unit cannot start a program.
func snapUnit(name, to string) bool {
	return snapMount.MatchString(name) && (to == "" || to == "/etc/systemd/system/"+name)
}

var powerful = map[string]bool{"root": true, "sudo": true, "wheel": true, "admin": true, "docker": true, "lxd": true, "libvirt": true, "disk": true, "shadow": true}

func (r *reader) lines(area, path string) [][]string {
	b, _, err := r.read(path)
	if err != nil {
		r.failed(area, path, err) // these files always exist
		return nil
	}
	var out [][]string
	for l := range strings.Lines(string(b)) {
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
			out = append(out, strings.Split(l, ":"))
		}
	}
	return out
}

func (r *reader) accounts() {
	for _, f := range r.lines("user", "/etc/passwd") {
		if len(f) != 7 {
			r.add(Item{Area: "user", Name: "unusual line " + digest([]byte(strings.Join(f, ":")))[:12]})
			continue
		}
		u := user{name: f[0], uid: f[2], gid: f[3], home: f[5], shell: f[6]}
		r.users = append(r.users, u)
		r.add(Item{Area: "user", Name: escape(u.name), Value: escape(strings.Join(f[2:4], ":") + ":" + u.home + ":" + u.shell),
			Detail: escape("uid " + u.uid + ", home " + u.home + ", shell " + u.shell)})
	}
	for _, f := range r.lines("password", "/etc/shadow") {
		if len(f) < 2 {
			continue
		}
		i := Item{Area: "password", Name: escape(f[0]), Value: "set " + digest([]byte(f[1]))[:16], Detail: "set"}
		if f[1] == "" {
			i.Value, i.Detail = "none", "NONE, so anyone can log in"
		} else if strings.HasPrefix(f[1], "!") || strings.HasPrefix(f[1], "*") {
			i.Value, i.Detail = "locked", "locked"
		}
		r.add(i)
	}
	for _, f := range r.lines("group", "/etc/group") {
		if len(f) != 4 {
			continue
		}
		if !powerful[f[0]] {
			continue
		}
		for _, m := range strings.Split(f[3], ",") {
			if m != "" {
				r.add(Item{Area: "group", Name: escape(m + " in " + f[0]), Web: m == r.web})
			}
		}
		for _, u := range r.users {
			if u.gid == f[2] && u.name != f[0] {
				r.add(Item{Area: "group", Name: escape(u.name + " in " + f[0]), Web: u.name == r.web})
			}
		}
	}
}

func (r *reader) system() {
	r.file("sudo", "/etc/sudoers", false)
	r.dir("sudo", "/etc/sudoers.d", true, false)
	r.file("ssh-settings", "/etc/ssh/sshd_config", false)
	r.dir("ssh-settings", "/etc/ssh/sshd_config.d", true, false)
	for _, p := range []string{"/etc/crontab", "/etc/anacrontab"} {
		r.file("cron", p, false)
	}
	for _, p := range []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.yearly"} {
		r.dir("cron", p, true, false)
	}
	r.spool()
	for _, p := range []string{"/etc/systemd/system", "/etc/systemd/user", "/usr/local/lib/systemd/system"} {
		r.dir("service", p, false, false)
	}
	for _, p := range []string{"/etc/ld.so.preload", "/etc/rc.local", "/etc/profile", "/etc/bash.bashrc", "/etc/environment", "/etc/ssh/sshrc", "/etc/modules"} {
		r.file("startup", p, false)
	}
	for _, p := range []string{"/etc/profile.d", "/etc/init.d", "/etc/update-motd.d", "/etc/pam.d", "/etc/apt/apt.conf.d", "/etc/modules-load.d", "/etc/udev/rules.d", "/etc/ld.so.conf.d"} {
		r.dir("startup", p, true, false)
	}
	for _, p := range []string{"/etc/nginx", "/etc/apache2", "/etc/httpd/conf", "/etc/httpd/conf.d", "/etc/php"} {
		r.dir("web-settings", p, false, false)
	}
}

// spool reads the jobs that users made with crontab and at.
func (r *reader) spool() {
	for _, d := range []string{"/var/spool/cron/crontabs", "/var/spool/cron", "/var/spool/cron/atjobs"} {
		f, fi, err := r.open(d)
		if missing(err) {
			continue
		}
		if err != nil || !fi.IsDir() {
			r.failed("cron", d, errors.Join(err, errors.New("not readable")))
			continue
		}
		names, err := f.Readdirnames(maxDir + 1)
		f.Close()
		if err != nil && !errors.Is(err, io.EOF) || len(names) > maxDir {
			r.failed("cron", d, errors.New("too many files to check"))
			continue
		}
		slices.Sort(names)
		for _, n := range names {
			p := filepath.Join(d, n)
			fi, err := os.Lstat(r.root + p)
			if err != nil || fi.IsDir() || n == ".SEQ" || strings.HasPrefix(n, "tmp.") {
				// tmp. is a file that crontab is still writing. cron never runs it.
				continue
			}
			web := n == r.web
			if u := r.byID(fi); u != "" {
				web = web || u == r.web
			}
			r.file("cron", p, web)
		}
	}
}

func (r *reader) byID(fi fs.FileInfo) string {
	id := strconv.Itoa(int(fi.Sys().(*syscall.Stat_t).Uid))
	for _, u := range r.users {
		if u.uid == id {
			return u.name
		}
	}
	return ""
}

func (r *reader) homes() {
	keyFiles := r.keyFiles()
	for _, u := range r.users {
		web := u.name == r.web
		for _, p := range keyFiles {
			p = strings.NewReplacer("%%", "%", "%h", u.home, "%u", u.name, "%U", u.uid).Replace(p)
			if !filepath.IsAbs(p) {
				p = filepath.Join(u.home, p)
			}
			r.keys(filepath.Clean(p), web)
		}
		if !filepath.IsAbs(u.home) || filepath.Clean(u.home) == "/" {
			continue
		}
		for _, n := range []string{".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zshenv", ".zprofile", ".ssh/rc", ".ssh/environment"} {
			r.file("startup", filepath.Join(u.home, n), web)
		}
		for _, n := range []string{".config/systemd/user", ".local/share/systemd/user"} {
			r.dir("service", filepath.Join(u.home, n), true, web)
		}
	}
}

// keyFiles returns where sshd looks for keys: the usual places, and any other
// place that its settings name.
func (r *reader) keyFiles() []string {
	out := []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}
	for _, i := range r.items {
		if i.Area != "ssh-settings" {
			continue
		}
		s := bufio.NewScanner(bytes.NewReader(i.raw))
		for s.Scan() {
			f := strings.FieldsFunc(s.Text(), func(c rune) bool { return c == ' ' || c == '\t' || c == '=' || c == '"' })
			if len(f) < 2 || !strings.EqualFold(f[0], "AuthorizedKeysFile") {
				continue
			}
			for _, p := range f[1:] {
				if p[0] == '#' {
					break
				}
				if p != "none" && !slices.Contains(out, p) {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func (r *reader) keys(path string, web bool) {
	b, _, err := r.read(path)
	if missing(err) {
		return
	}
	if err != nil {
		r.failed("ssh-key", path, err)
		return
	}
	for l := range strings.Lines(string(b)) {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		i := Item{Area: "ssh-key", Web: web}
		if print, options, comment, ok := parseKey(l); ok {
			i.Name, i.Detail = print+" in "+escape(path), escape(short(comment, 80))
			if options != "" {
				i.Value = "options " + digest([]byte(options))[:16]
			}
		} else { // sshd may understand what we do not
			i.Name = "unusual line " + digest([]byte(l))[:12] + " in " + escape(path)
		}
		r.add(i)
	}
}

// parseKey splits a line of authorized_keys. The fingerprint is the one that
// ssh-keygen -l shows.
func parseKey(l string) (fingerprint, options, comment string, ok bool) {
	var first string
	first, rest := field(l)
	if !keyType(first) {
		options = first
		first, rest = field(rest)
	}
	blob, comment := field(rest)
	raw, err := base64.StdEncoding.DecodeString(blob)
	if !keyType(first) || err != nil || len(raw) < 16 {
		return "", "", "", false
	}
	h := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:]), options, comment, true
}

func keyType(s string) bool {
	return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-") || strings.HasPrefix(s, "sk-")
}

// field returns the first word. Spaces inside double quotes do not end it.
func field(s string) (word, rest string) {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && quoted:
			i++
		case s[i] == '"':
			quoted = !quoted
		case (s[i] == ' ' || s[i] == '\t') && !quoted:
			return s[:i], strings.TrimLeft(s[i:], " \t")
		}
	}
	return s, ""
}

// ports adds TCP ports that other machines may reach.
func (r *reader) ports() {
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(r.root + p)
		if missing(err) {
			continue // no IPv6
		}
		if err != nil {
			r.failed("port", p, err)
			continue
		}
		s := bufio.NewScanner(f)
		for s.Scan() {
			l := strings.Fields(s.Text())
			if len(l) < 8 || l[3] != "0A" { // listening
				continue
			}
			addr, port, _ := strings.Cut(l[1], ":")
			n, err := strconv.ParseUint(port, 16, 16)
			if err != nil || loopback(addr) {
				continue
			}
			owner := "uid " + l[7]
			for _, u := range r.users {
				if u.uid == l[7] {
					owner = u.name
					break
				}
			}
			r.add(Item{Area: "port", Name: escape(fmt.Sprintf("TCP %d by %s", n, owner)), Web: owner == r.web})
		}
		if err := s.Err(); err != nil {
			r.failed("port", p, err)
		}
		f.Close()
	}
}

// loopback understands the addresses of /proc/net/tcp: 32-bit words in the
// byte order of the machine, which is little endian everywhere we run.
func loopback(a string) bool {
	return len(a) == 8 && a[6:] == "7F" || a == "00000000000000000000000001000000" ||
		len(a) == 32 && a[:24] == "0000000000000000FFFF0000" && a[30:] == "7F"
}
