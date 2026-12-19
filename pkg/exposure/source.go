package exposure

import (
	"context"
	"time"
)

// SudoNonMember identifies a local account outside the package group.
const SudoNonMember = "outside the alpacon group"

// SudoSSSDUnconfigured selects the direct-login message when NSS lists
// SSSD for identities but the host has no evidence of SSSD configuration.
const SudoSSSDUnconfigured = "only the Alpacon grant with SSSD unconfigured"

// loaded is the outcome of reading one source through the secure reader.
// data is set only when status is read and the content is usable: a file
// that hit a cap or changed during the read comes back with no data.
type loaded struct {
	status   string
	reasons  reasonSet
	data     []byte
	mtime    time.Time
	statTime time.Time
	viaRun   bool // the rooted directory walk traversed /run
	uid      uint32
	mode     uint32
}

func (l loaded) usable() bool { return l.status == statusRead && l.data != nil }

// complete reports whether the source was enumerated in full or verified
// absent, before any parse errors are counted.
func (l loaded) complete() bool {
	return l.status == statusAbsent || (l.status == statusRead && len(l.reasons) == 0)
}

func (l loaded) envelope(path string) envelope {
	r := reasonSet{}
	r.merge(l.reasons)
	return envelope{Path: path, Status: l.status, Complete: l.complete(), Reasons: r.list()}
}

// systemSource reads root-owned system files and directories. The Linux
// collector implements it on the secure reader; parser tests use a map.
type systemSource interface {
	// load reads a root-owned regular file.
	load(ctx context.Context, path string) loaded
	// list returns the entry names of a root-owned directory.
	list(ctx context.Context, path string) ([]string, loaded)
}

// includeWalker shares the traversal bounds and active include stack.
type includeWalker struct {
	src   systemSource
	stack map[string]bool
	files int
}

func (w *includeWalker) file(ctx context.Context, name string, depth int, visit func(loaded), fail func(string)) {
	if depth > maxIncludeDepth || w.files >= maxIncludeFiles {
		fail(reasonLimitExceeded)
		return
	}
	if w.stack[name] {
		fail(reasonParseError)
		return
	}
	if w.stack == nil {
		w.stack = map[string]bool{}
	}
	w.files++
	w.stack[name] = true
	defer delete(w.stack, name)
	visit(w.src.load(ctx, name))
}
