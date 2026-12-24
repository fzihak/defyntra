//go:build linux

package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fzihak/defyntra/internal/tree"
)

func env(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return def
}

// run does everything in the current directory, which must be empty.
func run(kind, kernel, initramfs string) error {
	seed := int64(env("POWERCUT_SEED", int(time.Now().UnixNano()%1e9)))
	fmt.Printf("%s, seed %d\n", kind, seed)
	r := rand.New(rand.NewSource(seed))
	if err := os.MkdirAll("/power", 0o755); err != nil {
		return err
	}
	os.Setenv("POWERCUT_FS", kind)
	if err := format(kind, "empty.img"); err != nil {
		return err
	}
	took, err := boot(kind, kernel, initramfs, "empty.img", true, 0)
	if err != nil {
		return err
	}
	b, err := os.ReadFile("states.img")
	if err != nil {
		return err
	}
	b, _, _ = bytes.Cut(b, []byte("\n"))
	var states []tree.List
	if err := json.Unmarshal(b, &states); err != nil || len(states) != len(phases) {
		return fmt.Errorf("states: %d %v", len(states), err)
	}
	if err := os.WriteFile("states.json", b, 0o644); err != nil {
		return err
	}
	fmt.Printf("the machine worked for %v\n", took.Round(time.Millisecond))
	t := &tally{failed: map[string]int{}, first: map[string]string{}}
	return errors.Join(cuts(r, t, env("POWERCUT_CUTS", 100)), kills(r, t, kind, kernel, initramfs, took, env("POWERCUT_KILLS", 12)), t.err())
}

func format(kind, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(fsBytes); err != nil {
		return err
	}
	args := []string{"mkfs.ext4", "-q", "-F", "-b", "4096", "-E", "lazy_itable_init=0,lazy_journal_init=0,nodiscard", path}
	if kind == "xfs" {
		args = []string{"mkfs.xfs", "-q", "-f", "-K", path}
	}
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v %s", args[0], err, out)
	}
	return f.Truncate(fsBytes + 1<<20)
}

// boot starts the machine on a copy of an empty disk and returns how long the
// phases took. If killAfter is set, the machine loses power that long after
// the first mark.
func boot(kind, kernel, initramfs, disk string, logged bool, killAfter time.Duration) (time.Duration, error) {
	name := fmt.Sprintf("run-%d", killAfter)
	if logged {
		name = "logged"
	}
	if out, err := exec.Command("cp", "--sparse=always", disk, name+".img").CombinedOutput(); err != nil {
		return 0, fmt.Errorf("cp: %s", out)
	}
	states := name + "-states.img"
	if logged {
		states = "states.img"
	}
	for p, size := range map[string]int64{states: 16 << 20, "write.log": 2 << 30} {
		if p == "write.log" && !logged {
			continue
		}
		f, err := os.Create(p)
		if err != nil {
			return 0, err
		}
		f.Truncate(size)
		f.Close()
	}
	args := []string{"-accel", "kvm", "-cpu", "host", "-m", "1024", "-smp", "2", "-nographic", "-no-reboot", "-nodefaults", "-serial", "stdio",
		"-kernel", kernel, "-initrd", initramfs, "-append", "console=ttyS0 quiet panic=-1 powercut=" + kind,
		"-blockdev", "driver=file,filename=" + name + ".img,node-name=file0", "-blockdev", "driver=raw,file=file0,node-name=disk0",
		"-blockdev", "driver=file,filename=" + states + ",node-name=file1", "-blockdev", "driver=raw,file=file1,node-name=disk1"}
	drive := "disk0"
	if logged {
		drive = "log0"
		args = append(args, "-blockdev", "driver=file,filename=write.log,node-name=file2", "-blockdev", "driver=raw,file=file2,node-name=disk2",
			"-blockdev", "driver=blklogwrites,file=disk0,log=disk2,node-name=log0")
	}
	args = append(args, "-device", "virtio-blk-pci,drive="+drive+",discard=off,write-zeroes=off", "-device", "virtio-blk-pci,drive=disk1")
	cmd := exec.Command("qemu-system-x86_64", args...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	limit := time.AfterFunc(2*time.Minute, func() { cmd.Process.Kill() })
	defer limit.Stop()
	var began, ended time.Time
	var console []string
	for in := bufio.NewScanner(out); in.Scan(); {
		line := strings.TrimSpace(in.Text())
		console = append(console, line)
		if strings.HasSuffix(line, "MARK 0") {
			began = time.Now()
			if killAfter > 0 {
				time.AfterFunc(killAfter, func() { cmd.Process.Kill() })
			}
		}
		if strings.HasSuffix(line, "GUEST DONE") {
			ended = time.Now()
		}
	}
	err = cmd.Wait()
	if began.IsZero() || killAfter == 0 && ended.IsZero() {
		return 0, fmt.Errorf("the machine failed: %v\n%s", err, strings.Join(console[max(0, len(console)-40):], "\n"))
	}
	return ended.Sub(began), nil
}

type entry struct {
	sector, count, flags uint64
	at                   int64 // of the data in the log
}

const (
	flagFlush   = 1
	flagFUA     = 2
	flagDiscard = 4
)

func readLog(f *os.File) ([]entry, error) {
	head := make([]byte, 512)
	if _, err := f.ReadAt(head, 0); err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	if le.Uint64(head) != 0x6a736677736872 || le.Uint32(head[24:]) != 512 {
		return nil, fmt.Errorf("not a write log: %x", head[:32])
	}
	var out []entry
	at := int64(512)
	for range le.Uint64(head[16:]) {
		if _, err := f.ReadAt(head[:32], at); err != nil {
			return nil, err
		}
		at += 512
		e := entry{le.Uint64(head), le.Uint64(head[8:]), le.Uint64(head[16:]), at}
		if e.flags&flagDiscard == 0 {
			at += int64(e.count) * 512
		}
		out = append(out, e)
	}
	return out, nil
}

// cuts rebuilds the disk at many moments of the logged run.
func cuts(r *rand.Rand, t *tally, perPhase int) error {
	disk, err := os.ReadFile("empty.img")
	if err != nil {
		return err
	}
	disk = disk[:fsBytes]
	used, zero := make([]bool, fsBytes/block), make([]byte, block)
	for i := range used {
		used[i] = !bytes.Equal(disk[i*block:(i+1)*block], zero)
	}
	f, err := os.Open("write.log")
	if err != nil {
		return err
	}
	defer f.Close()
	log, err := readLog(f)
	if err != nil {
		return err
	}

	// A moment belongs to the phase after the last mark, and to an epoch
	// between two flushes. Every epoch gets its turn, because the dangerous
	// ones are short.
	epochs := make([][][]int, len(phases)+1)
	reached, flushes := 0, 0
	fresh := true
	phaseOf := make([]int, len(log))
	for i, e := range log {
		if e.sector >= fsBytes/512 && e.count > 0 {
			reached++
			fresh = true
		}
		phaseOf[i] = reached
		if e.flags&flagFlush != 0 {
			flushes++
			fresh = true
		}
		if fresh {
			epochs[reached] = append(epochs[reached], nil)
			fresh = false
		}
		last := &epochs[reached][len(epochs[reached])-1]
		*last = append(*last, i)
	}
	if reached != len(phases) {
		return fmt.Errorf("%d marks in the log, want %d", reached, len(phases))
	}
	fmt.Printf("%d disk operations, %d flushes\n", len(log), flushes)
	todo := map[int][]string{}
	for p := 1; p < len(epochs); p++ {
		for n := range max(perPhase, 2*len(epochs[p])) {
			if n >= 4*perPhase || len(epochs[p]) == 0 {
				break
			}
			e := epochs[p][n%len(epochs[p])]
			mode := []string{"all", "none", "some", "some", "torn"}[r.Intn(5)]
			i := e[r.Intn(len(e))]
			if n < len(epochs[p]) {
				i = e[len(e)-1]
			}
			todo[i] = append(todo[i], mode)
		}
	}

	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan bool, 6)
	var pending []entry
	read := func(e entry) ([]byte, error) {
		b := make([]byte, e.count*512)
		_, err := f.ReadAt(b, e.at)
		return b, err
	}
	n := 0
	for i, e := range log {
		if e.flags&flagFlush != 0 {
			for _, p := range pending {
				b, err := read(p)
				if err != nil {
					return err
				}
				copy(disk[p.sector*512:], b)
				for k := p.sector / 8; k <= (p.sector+p.count-1)/8; k++ {
					used[k] = true
				}
			}
			pending = pending[:0]
		}
		if e.flags&flagDiscard != 0 {
			return errors.New("unexpected discard")
		}
		if e.count > 0 && e.sector < fsBytes/512 {
			pending = append(pending, e)
		}
		for _, mode := range todo[i] {
			slots <- true
			n++
			img := fmt.Sprintf("cut-%d.img", n)
			lost, err := build(img, disk, used, pending, mode, r, read)
			if err != nil {
				return err
			}
			wg.Add(1)
			go func() {
				defer func() { <-slots; wg.Done() }()
				t.check(img, phaseOf[i], fmt.Sprintf("cut after operation %d, unflushed writes: %s, %d of %d lost", i, mode, lost, len(pending)))
			}()
		}
	}
	return nil
}

func build(path string, disk []byte, used []bool, pending []entry, mode string, r *rand.Rand, read func(entry) ([]byte, error)) (lost int, err error) {
	f, err := os.Create(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if err := f.Truncate(fsBytes); err != nil {
		return 0, err
	}
	for i := 0; i < len(used); i++ {
		if !used[i] {
			continue
		}
		j := i
		for j < len(used) && used[j] {
			j++
		}
		if _, err := f.WriteAt(disk[i*block:j*block], int64(i)*block); err != nil {
			return 0, err
		}
		i = j
	}
	for k, e := range pending {
		b, err := read(e)
		if err != nil {
			return 0, err
		}
		keep := mode == "all" || mode == "some" && r.Intn(2) == 0 || mode == "torn"
		if mode == "torn" && k == len(pending)-1 {
			// A disk may stop between two blocks of a request. Blocks of 4 KB stay
			// whole: ext4 and XFS rely on that for their own metadata, and cannot
			// be mounted otherwise.
			first := block - int(e.sector*512%block)
			ends := []int{0}
			for end := first; end < len(b); end += block {
				ends = append(ends, end)
			}
			b = b[:ends[r.Intn(len(ends))]]
			lost++
		}
		if !keep {
			lost++
			continue
		}
		if _, err := f.WriteAt(b, int64(e.sector)*512); err != nil {
			return 0, err
		}
	}
	return lost, nil
}

// kills takes the power away from running machines.
func kills(r *rand.Rand, t *tally, kind, kernel, initramfs string, took time.Duration, n int) error {
	var wg sync.WaitGroup
	slots := make(chan bool, 2)
	errs := make([]error, n)
	for i := range n {
		after := time.Duration(float64(took)*(float64(i)+r.Float64())/float64(n)) + 1
		wg.Add(1)
		slots <- true
		go func() {
			defer func() { <-slots; wg.Done() }()
			if _, err := boot(kind, kernel, initramfs, "empty.img", false, after); err != nil {
				errs[i] = err
				return
			}
			img := fmt.Sprintf("run-%d.img", after)
			f, err := os.Open(img)
			if err != nil {
				errs[i] = err
				return
			}
			reached := 0
			for b := make([]byte, 5); reached < len(phases); reached++ {
				if _, err := f.ReadAt(b, fsBytes+int64(reached)*block); err != nil && err != io.EOF || string(b) != "MARK " {
					break
				}
			}
			f.Close()
			t.check(img, reached, fmt.Sprintf("machine killed after %v", after.Round(time.Millisecond)))
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

type tally struct {
	mu      sync.Mutex
	total   [32]int
	swapped [32]int
	bad     int
	failed  map[string]int
	first   map[string]string
}

func (t *tally) check(img string, during int, how string) {
	defer os.Remove(img)
	self, err := os.Executable()
	if err != nil {
		panic(err)
	}
	cmd := exec.Command(self, "check", img, strconv.Itoa(during), "states.json")
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	b, err := cmd.CombinedOutput()
	out := string(b)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.total[during]++
	if strings.Contains(out, "SWAPPED true") {
		t.swapped[during]++
	}
	if err != nil {
		t.bad++
		msg := strings.TrimSpace(out[max(0, strings.LastIndex(out, "FAIL:")):])
		name := "end"
		if during < len(phases) {
			name = phases[during].name
		}
		key := name + ": " + msg[:min(len(msg), 110)]
		t.failed[key]++
		if t.first[key] == "" {
			t.first[key] = how + "\n      " + msg
		}
	}
}

func (t *tally) err() error {
	var errs []error
	for i := 1; i <= len(phases); i++ {
		name := "after everything"
		if i < len(phases) {
			name = phases[i].name
		}
		fmt.Printf("  %-32s %4d power cuts", name, t.total[i])
		if i < len(phases) && phases[i].swap {
			fmt.Printf(", site old %d, new %d", t.total[i]-t.swapped[i], t.swapped[i])
			if t.swapped[i] == 0 || t.swapped[i] == t.total[i] {
				errs = append(errs, fmt.Errorf("%s: only one side of the swap was tested", name))
			}
		}
		fmt.Println()
	}
	keys := make([]string, 0, len(t.failed))
	for k := range t.failed {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		fmt.Printf("%4d x %s\n      first: %s\n", t.failed[k], k, t.first[k])
	}
	if t.bad > 0 {
		errs = append(errs, fmt.Errorf("%d power cuts broke a promise", t.bad))
	}
	return errors.Join(errs...)
}
