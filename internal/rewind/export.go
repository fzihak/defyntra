package rewind

import (
	"errors"
	"os"

	"github.com/fzihak/defyntra/internal/fsx"
	"github.com/fzihak/defyntra/internal/store"
	"github.com/fzihak/defyntra/internal/tree"
)

// Export rebuilds a site in the new directory dest from a snapshot and a copy
// of the site as it was, which may be hacked. The rules are those of a rewind.
//
// The snapshot comes from a server where the attacker may have been root, so
// programs lose any right to run as another user.
func Export(st *store.Store, snap *store.Snapshot, site string, contentDirs []string, dest string) (*Plan, error) {
	p, err := compare(site, contentDirs, snap, false)
	if err != nil {
		return nil, err
	}
	if p.Gone {
		return nil, errors.New("the backup does not hold the site folder")
	}
	for i := range p.target {
		if p.target[i].Kind == tree.File {
			p.target[i].Mode &^= 0o6000
		}
	}
	if err := os.Mkdir(dest, 0o700); err != nil {
		return nil, err
	}
	if err := fill(st, site, dest, p); err != nil {
		return nil, err
	}
	id, err := fsx.DirID(dest)
	if err != nil {
		return nil, err
	}
	return p, setTop(dest, id, p.target[0])
}
