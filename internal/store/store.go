// Package store keeps snapshots. File content is stored once under its SHA-256
// and checked against it every time it is used.
package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/tree"
)

// Store lives inside the state directory.
type Store struct{ dir string }

// Open returns the store in stateDir.
func Open(stateDir string) *Store { return &Store{stateDir} }

// Snapshot is a known-good state of the site.
type Snapshot struct {
	ID      string    `json:"id"`
	Created time.Time `json:"created"`
	Note    string    `json:"note"`
	Since   time.Time `json:"since,omitzero"` // start of the deploy that led to it
	Site    string    `json:"site"`
	Files   tree.List `json:"files"`
}

func (s *Store) object(sha string) (string, error) {
	if b, err := hex.DecodeString(sha); err != nil || len(b) != sha256.Size {
		return "", fmt.Errorf("invalid object name %q", sha)
	}
	return filepath.Join(s.dir, "objects", sha[:2], sha), nil
}

type blob struct {
	s *Store
	f *os.File
}

// Begin implements tree.Saver.
func (s *Store) Begin() (tree.Blob, error) {
	f, err := os.CreateTemp(filepath.Join(s.dir, "tmp"), "object-")
	if err != nil {
		return nil, err
	}
	return &blob{s, f}, nil
}

func (b *blob) Write(p []byte) (int, error) { return b.f.Write(p) }

func (b *blob) Abort() {
	b.f.Close()
	os.Remove(b.f.Name()) // no effect after Commit renamed it
}

func (b *blob) Commit(sha string) error {
	path, err := b.s.object(sha)
	if err != nil {
		return err
	}
	if err := b.f.Close(); err != nil {
		return err
	}
	// An existing copy may be damaged, for example by a crash. Reuse it only if it is intact.
	if b.s.Check(sha) == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.Rename(b.f.Name(), path)
}

// Check verifies one stored object.
func (s *Store) Check(sha string) error { return s.Copy(io.Discard, sha) }

// Copy writes an object to w and fails if its content is damaged.
func (s *Store) Copy(w io.Writer, sha string) error {
	path, err := s.object(sha)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, h), f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != sha {
		return fmt.Errorf("stored object %s is damaged", sha)
	}
	return nil
}

// Create stores the present state of site as a new snapshot. The optional
// approve function sees exactly the files that will be saved and can refuse them.
func (s *Store) Create(site, note string, approve func(tree.List) error) (*Snapshot, error) {
	return s.CreateSince(site, note, time.Time{}, approve)
}

// CreateSince is Create after a deploy that began at since. Files that came and
// went during a deploy are not suspicious.
func (s *Store) CreateSince(site, note string, since time.Time, approve func(tree.List) error) (*Snapshot, error) {
	r, err := fsx.OpenRoot(site)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	files, err := tree.Scan(r, tree.Options{Save: s})
	if err != nil {
		return nil, err
	}
	for _, e := range files {
		if e.Unstable {
			return nil, fmt.Errorf("%s kept changing while it was being saved; try again when the site is quiet", e.Path)
		}
		if e.Unsupported != "" { // better now than in the middle of an attack
			return nil, fmt.Errorf("%s has the attribute %q, which defyntra cannot restore, so a rewind would lose it", e.Path, e.Unsupported)
		}
	}
	if approve != nil {
		if err := approve(files); err != nil {
			return nil, err
		}
	}
	now := time.Now().UTC()
	snap := &Snapshot{ID: now.Format("20060102T150405.000000Z"), Created: now, Note: note, Since: since.UTC(), Site: site, Files: files}
	body, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	syscall.Sync() // objects must reach the disk before the snapshot that names them
	sum := sha256.Sum256(body)
	return snap, fsx.WriteFile(s.snapshotPath(snap.ID), append([]byte(hex.EncodeToString(sum[:])+"\n"), body...), 0o600)
}

func (s *Store) snapshotPath(id string) string {
	return filepath.Join(s.dir, "snapshots", id+".json")
}

// IDs lists snapshots, oldest first.
func (s *Store) IDs() ([]string, error) {
	names, err := filepath.Glob(filepath.Join(s.dir, "snapshots", "*.json"))
	for i := range names {
		names[i] = strings.TrimSuffix(filepath.Base(names[i]), ".json")
	}
	sort.Strings(names)
	return names, err
}

// ErrNone means that no snapshot exists yet.
var ErrNone = errors.New("no snapshot yet; run: defyntra snapshot")

// Load reads a snapshot. An empty id means the newest one.
func (s *Store) Load(id string) (*Snapshot, error) {
	ids, err := s.IDs()
	if err != nil {
		return nil, err
	}
	if id == "" {
		if len(ids) == 0 {
			return nil, ErrNone
		}
		id = ids[len(ids)-1]
	}
	known := false
	for _, k := range ids {
		known = known || k == id
	}
	if !known {
		return nil, fmt.Errorf("snapshot %q does not exist", id)
	}
	b, err := os.ReadFile(s.snapshotPath(id))
	if err != nil {
		return nil, err
	}
	head, body, _ := bytes.Cut(b, []byte("\n"))
	sum := sha256.Sum256(body)
	if string(head) != hex.EncodeToString(sum[:]) {
		return nil, fmt.Errorf("snapshot %s is damaged", id)
	}
	var snap Snapshot
	return &snap, json.Unmarshal(body, &snap)
}

// Free returns the disk space left for the store.
func (s *Store) Free() (int64, error) { return fsx.Free(s.dir) }

// SaveFile keeps a copy of one site file as evidence.
func (s *Store) SaveFile(r *os.Root, p tree.Path) (string, error) {
	f, err := tree.OpenFile(r, string(p))
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := s.Begin()
	if err != nil {
		return "", err
	}
	defer b.Abort()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(b, h), io.LimitReader(f, fi.Size())); err != nil {
		return "", err
	}
	sha := hex.EncodeToString(h.Sum(nil))
	return sha, b.Commit(sha)
}
