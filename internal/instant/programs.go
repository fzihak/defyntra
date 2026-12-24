package instant

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Program is something the site started.
type Program struct {
	Time   time.Time `json:"time"`
	PID    int       `json:"pid"`
	Parent int       `json:"parent,omitempty"`
	UID    int       `json:"uid"`
	Name   string    `json:"name"`
	Args   []string  `json:"args,omitempty"`
	Level  string    `json:"level"`
	Why    string    `json:"why"`
}

var (
	shells = set("sh bash dash ash zsh ksh busybox")
	risky  = set("curl wget nc ncat netcat socat ssh scp telnet python python2 python3 perl ruby lua node gcc cc make base64 xxd openssl crontab at chmod chown chattr id whoami uname cat find grep ps ss netstat ip ifconfig sudo su pkexec nmap tar mysql mysqldump kill nohup setsid screen tmux")
	// Normal helpers of websites: mail and images.
	helpers = set("sendmail postdrop exim exim4 msmtp ssmtp convert magick identify composite mogrify gs ffmpeg ffprobe jpegoptim jpegtran optipng pngquant cwebp gifsicle")
)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// names adds the 15 characters that the kernel keeps of a longer name.
func names(l []string) map[string]bool {
	m := set(strings.Join(l, " "))
	for n := range m {
		m[n[:min(len(n), 15)]] = true
	}
	return m
}

// JudgeProgram decides whether a program started by site code is suspicious.
// It returns an empty level for normal helpers.
func JudgeProgram(name string, args []string, allowed map[string]bool) (level, why string) {
	helper := func(word string) bool {
		base := path.Base(word)
		if !helpers[base] && !allowed[base] {
			return false
		}
		if !strings.Contains(word, "/") {
			return true
		}
		switch path.Dir(path.Clean(word)) {
		case "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local/bin", "/usr/local/sbin", "/usr/lib/postfix/sbin":
			return true
		}
		return false
	}
	if shells[name] {
		if len(args) > 2 && args[1] == "-c" {
			cmd := args[2]
			if cmd == "--" && len(args) > 3 { // newer C libraries add this
				cmd = args[3]
			}
			for _, quiet := range []string{"2>&1", "2>/dev/null", "2> /dev/null", ">/dev/null", "> /dev/null"} {
				cmd = strings.ReplaceAll(cmd, quiet, "")
			}
			if w := strings.Fields(cmd); len(w) > 0 && !strings.ContainsAny(cmd, ";|&`<>\n") && !strings.Contains(cmd, "$(") && helper(strings.Trim(w[0], `'"`)) {
				return "", ""
			}
		}
		return "high", "the site started a shell"
	}
	if name == "" {
		return "medium", "the site started a program that ended before it could be identified"
	}
	if len(args) > 1 && shells[path.Base(args[0])] && path.Base(args[1]) != args[1] {
		args = args[1:] // a helper that is a shell script
	}
	if helper(name) && (len(args) == 0 || helper(args[0])) {
		return "", ""
	}
	if risky[name] || strings.HasPrefix(name, "python") {
		return "high", "the site started a tool that attackers use"
	}
	return "medium", "the site started an unusual program"
}

// Programs watches everything started inside the services that run site code.
type Programs struct {
	Started chan struct{}

	units   []string
	allowed map[string]bool
	fd      int
	in      *os.File
	inside  map[int]bool // process belongs to site code; used only by the reading goroutine

	done chan struct{}

	mu   sync.Mutex
	list []Program
	more int
	lost int
	err  error
}

const (
	maxPrograms = 200

	netlinkConnector = 11
	soRcvbufForce    = 33

	eventNone = 0
	eventFork = 1
	eventExec = 2
	eventUID  = 4
	eventExit = 0x80000000
)

// WatchPrograms subscribes to process events of the kernel. This needs
// CAP_NET_ADMIN and does not work in most containers.
func WatchPrograms(units, allowed []string) (*Programs, error) {
	if len(units) == 0 {
		return nil, errors.New("freeze_units is empty, so nothing says which programs belong to the site")
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, netlinkConnector)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	p := &Programs{Started: make(chan struct{}, 1), units: units, allowed: names(allowed), fd: fd, in: os.NewFile(uintptr(fd), "netlink"), inside: map[int]bool{}, done: make(chan struct{})}
	fail := func(err error) (*Programs, error) { p.in.Close(); return nil, err }
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soRcvbufForce, 4<<20)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 1}); err != nil {
		return fail(os.NewSyscallError("bind", err))
	}
	msg := make([]byte, 40)
	le := binary.NativeEndian
	le.PutUint32(msg, 40)
	le.PutUint16(msg[4:], syscall.NLMSG_DONE)
	le.PutUint32(msg[16:], 1) // CN_IDX_PROC
	le.PutUint32(msg[20:], 1) // CN_VAL_PROC
	le.PutUint16(msg[32:], 4)
	le.PutUint32(msg[36:], 1) // PROC_CN_MCAST_LISTEN
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fail(os.NewSyscallError("sendto", err))
	}
	// The kernel confirms. Silence means that events never reach this container.
	ready := make(chan struct{})
	go p.read(ready)
	select {
	case <-ready:
		return p, nil
	case <-time.After(3 * time.Second):
		p.Close()
		return nil, errors.New("the kernel does not report process events here")
	}
}

// Close stops watching.
func (p *Programs) Close() {
	p.in.Close()
	<-p.done
}

// Take returns what was started since the last call. The count tells how many
// programs or messages could not be recorded.
func (p *Programs) Take() (list []Program, missed int, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	list, missed, err = p.list, p.more+p.lost, p.err
	p.list, p.more, p.lost = nil, 0, 0
	return
}

func (p *Programs) read(ready chan struct{}) {
	defer close(p.done)
	conn, err := p.in.SyscallConn()
	buf := make([]byte, 64<<10)
	for err == nil {
		var n int
		var from syscall.Sockaddr
		var rerr error
		err = conn.Read(func(fd uintptr) bool {
			n, from, rerr = syscall.Recvfrom(int(fd), buf, 0)
			return rerr != syscall.EAGAIN
		})
		if err != nil {
			break
		}
		if errors.Is(rerr, syscall.ENOBUFS) {
			p.inside = map[int]bool{} // forks were missed; look everything up again
			p.mu.Lock()
			p.lost++
			p.mu.Unlock()
			p.kick()
			continue
		}
		if errors.Is(rerr, syscall.EINTR) {
			continue
		}
		if rerr != nil {
			err = rerr
			break
		}
		if a, ok := from.(*syscall.SockaddrNetlink); !ok || a.Pid != 0 {
			continue // only the kernel is believed
		}
		for b := buf[:n]; len(b) >= 16; {
			size := int(binary.NativeEndian.Uint32(b))
			if size < 16 || size > len(b) {
				break
			}
			if size >= 16+20+16+8 {
				e := b[36:size]
				if binary.NativeEndian.Uint32(e) == eventNone && ready != nil {
					close(ready)
					ready = nil
				}
				p.event(e)
			}
			b = b[min((size+3)&^3, len(b)):]
		}
	}
	p.mu.Lock()
	p.err = err
	p.mu.Unlock()
	p.kick()
}

func (p *Programs) event(e []byte) {
	word := func(i int) int {
		if 16+4*i+4 > len(e) {
			return 0
		}
		return int(int32(binary.NativeEndian.Uint32(e[16+4*i:])))
	}
	pid, tgid := word(0), word(1)
	switch binary.NativeEndian.Uint32(e) {
	case eventFork: // parent pid, parent tgid, child pid, child tgid
		if word(2) != word(3) {
			return // a thread
		}
		if p.belongs(tgid) {
			p.inside[word(3)] = true
		} else {
			delete(p.inside, word(3))
		}
	case eventUID: // a PHP worker becomes the web user after it is forked
		if v, ok := p.inside[tgid]; ok && !v {
			delete(p.inside, tgid)
		}
	case eventExit:
		if pid == tgid {
			delete(p.inside, tgid)
		}
	case eventExec:
		if !p.belongs(tgid) {
			return
		}
		x := describe(tgid)
		x.Level, x.Why = JudgeProgram(x.Name, x.Args, p.allowed)
		if x.Level == "" {
			return
		}
		p.mu.Lock()
		if len(p.list) < maxPrograms {
			p.list = append(p.list, x)
		} else {
			p.more++
		}
		p.mu.Unlock()
		p.kick()
	}
}

// belongs reports whether a process runs site code: it is in the control group
// of a service that runs the site, and not as root. Its children inherit the
// answer, even when they become root or finish before anyone can look.
func (p *Programs) belongs(pid int) bool {
	if v, ok := p.inside[pid]; ok {
		return v
	}
	dir := "/proc/" + strconv.Itoa(pid)
	b, err := os.ReadFile(dir + "/cgroup")
	if err != nil {
		return false // gone; do not remember
	}
	v := false
	if inUnit(string(b), p.units) {
		uid, _, ok := owner(dir)
		v = ok && uid != 0
	}
	if len(p.inside) > 100_000 {
		p.inside = map[int]bool{}
	}
	p.inside[pid] = v
	return v
}

func inUnit(cgroup string, units []string) bool {
	for _, line := range strings.Split(cgroup, "\n") {
		for _, part := range strings.Split(line, "/") {
			for _, u := range units {
				if part == u {
					return true
				}
			}
		}
	}
	return false
}

// owner returns the real user, which setuid programs do not change, and the parent.
func owner(dir string) (uid, parent int, ok bool) {
	b, err := os.ReadFile(dir + "/status")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 1 {
			switch f[0] {
			case "PPid:":
				parent, _ = strconv.Atoi(f[1])
			case "Uid:":
				uid, err = strconv.Atoi(f[1])
				ok = err == nil
			}
		}
	}
	return uid, parent, ok
}

func describe(pid int) Program {
	dir := "/proc/" + strconv.Itoa(pid)
	x := Program{Time: time.Now().UTC(), PID: pid, UID: -1}
	if b, err := os.ReadFile(dir + "/comm"); err == nil {
		x.Name = strings.TrimSuffix(string(b), "\n")
	}
	if b, err := os.ReadFile(dir + "/cmdline"); err == nil && len(b) > 0 {
		x.Args = strings.Split(strings.TrimSuffix(string(b[:min(len(b), 4096)]), "\x00"), "\x00")
	}
	if uid, parent, ok := owner(dir); ok {
		x.UID, x.Parent = uid, parent
	}
	return x
}

// Key groups repeated starts of the same program.
func (x Program) Key() string { return fmt.Sprintf("%s %q", x.Name, x.Args) }

func (p *Programs) kick() {
	select {
	case p.Started <- struct{}{}:
	default:
	}
}
