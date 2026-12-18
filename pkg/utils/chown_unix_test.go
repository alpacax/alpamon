//go:build !windows

package utils

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const newOwnerID = 4242

func ownerOf(t *testing.T, path string) (uid, gid int) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	st, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	return int(st.Uid), int(st.Gid)
}

func assertOwner(t *testing.T, path string, uid, gid int) {
	t.Helper()
	gotUID, gotGID := ownerOf(t, path)
	assert.Equal(t, uid, gotUID, path)
	assert.Equal(t, gid, gotGID, path)
}

// newOwnerFor returns an owner that path does not have yet, so a passing chown
// test proves the entry was changed: another uid as root, else another of our groups.
func newOwnerFor(t *testing.T, path string) (uid, gid int) {
	t.Helper()
	if os.Geteuid() == 0 {
		return newOwnerID, newOwnerID
	}
	_, curGID := ownerOf(t, path)
	groups, err := os.Getgroups()
	require.NoError(t, err)
	for _, g := range groups {
		if g != curGID {
			return os.Getuid(), g
		}
	}
	t.Skip("needs root or a second group to change an owner")
	return 0, 0
}

// afterListing runs fn once the walk has listed dir.
func afterListing(t *testing.T, dir string, fn func()) {
	t.Helper()
	prev := afterReadDir
	t.Cleanup(func() { afterReadDir = prev })
	afterReadDir = func(listed string) {
		if listed == dir {
			fn()
		}
	}
}

// beforeOpening runs fn once the walk has stat'ed child, before it opens it.
func beforeOpening(t *testing.T, child string, fn func()) {
	t.Helper()
	prev := beforeOpen
	t.Cleanup(func() { beforeOpen = prev })
	beforeOpen = func(opened string) {
		if opened == child {
			fn()
		}
	}
}

// treeWithVictim makes root/sub/file.txt and outside/victim beside the tree.
func treeWithVictim(t *testing.T) (root, sub, outside, victim string) {
	t.Helper()
	root, outside = t.TempDir(), t.TempDir()
	sub = filepath.Join(root, "sub")
	require.NoError(t, os.Mkdir(sub, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "file.txt"), []byte("x"), 0o644))
	victim = filepath.Join(outside, "victim")
	require.NoError(t, os.WriteFile(victim, []byte("x"), 0o644))
	return root, sub, outside, victim
}

// assertUnchanged checks that ChownRecursive left path with the owner it had when this was called.
func assertUnchanged(t *testing.T, path string) func() {
	t.Helper()
	uid, gid := ownerOf(t, path)
	return func() { assertOwner(t, path, uid, gid) }
}

func TestChownRecursive_ChownsEveryEntryInTheTree(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "a", "b"), 0o755))
	files := []string{
		filepath.Join(root, "top.txt"),
		filepath.Join(root, "a", "mid.txt"),
		filepath.Join(root, "a", "b", "leaf.txt"),
	}
	for _, f := range files {
		require.NoError(t, os.WriteFile(f, []byte("x"), 0o644))
	}
	dirs := []string{root, filepath.Join(root, "a"), filepath.Join(root, "a", "b")}
	uid, gid := newOwnerFor(t, root)

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	for _, p := range append(files, dirs...) {
		assertOwner(t, p, uid, gid)
	}
}

func TestChownRecursive_ChownsAFileRoot(t *testing.T) {
	f := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(f, []byte("x"), 0o644))
	uid, gid := newOwnerFor(t, f)

	_, err := ChownRecursive(t.Context(), f, uid, gid, -1)

	require.NoError(t, err)
	assertOwner(t, f, uid, gid)
}

func TestChownRecursive_LeavesASymlinkRootAlone(t *testing.T) {
	_, _, outside, victim := treeWithVictim(t)
	for name, target := range map[string]string{
		"to a directory": outside,
		"to a file":      victim,
		"dangling":       filepath.Join(outside, "missing"),
	} {
		t.Run(name, func(t *testing.T) {
			link := filepath.Join(t.TempDir(), "link")
			require.NoError(t, os.Symlink(target, link))
			uid, gid := newOwnerFor(t, link)
			outsideKept, victimKept, linkKept := assertUnchanged(t, outside), assertUnchanged(t, victim), assertUnchanged(t, link)

			_, err := ChownRecursive(t.Context(), link, uid, gid, -1)

			require.NoError(t, err)
			outsideKept()
			victimKept()
			linkKept()
		})
	}
}

func TestChownRecursive_RejectsEmptyPath(t *testing.T) {
	_, err := ChownRecursive(t.Context(), "", 0, 0, -1)

	assert.EqualError(t, err, "path must not be empty")
}

func TestChownRecursive_FailsOnAMissingPath(t *testing.T) {
	_, err := ChownRecursive(t.Context(), filepath.Join(t.TempDir(), "missing"), 0, 0, -1)

	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestChownRecursive_FailsWhenAParentIsAFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o644))

	_, err := ChownRecursive(t.Context(), filepath.Join(file, "child"), os.Getuid(), os.Getgid(), -1)

	assert.ErrorIs(t, err, syscall.ENOTDIR)
}

func TestChownRecursive_ChownsAFifoRootWithoutBlocking(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o644))
	uid, gid := newOwnerFor(t, fifo)

	_, err := ChownRecursive(t.Context(), fifo, uid, gid, -1)

	require.NoError(t, err)
	assertOwner(t, fifo, uid, gid)
}

func TestChownRecursive_DoesNotFollowAFileSymlinkOutOfTheTree(t *testing.T) {
	root, sub, _, victim := treeWithVictim(t)
	link := filepath.Join(root, "link")
	require.NoError(t, os.Symlink(victim, link))
	uid, gid := newOwnerFor(t, root)
	victimKept, linkKept := assertUnchanged(t, victim), assertUnchanged(t, link)

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	victimKept()
	linkKept()
	assertOwner(t, filepath.Join(sub, "file.txt"), uid, gid)
}

func TestChownRecursive_DoesNotDescendIntoADirectorySymlink(t *testing.T) {
	root, _, outside, victim := treeWithVictim(t)
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "dirlink")))
	uid, gid := newOwnerFor(t, root)
	outsideKept, victimKept := assertUnchanged(t, outside), assertUnchanged(t, victim)

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	outsideKept()
	victimKept()
	assertOwner(t, root, uid, gid)
}

func TestChownRecursive_ChownsATreeDeeperThanTheFdLimit(t *testing.T) {
	root := t.TempDir()
	leafDir := root
	for range 200 {
		leafDir = filepath.Join(leafDir, "d")
	}
	require.NoError(t, os.MkdirAll(leafDir, 0o755))
	leaf := filepath.Join(leafDir, "leaf.txt")
	require.NoError(t, os.WriteFile(leaf, []byte("x"), 0o644))
	uid, gid := newOwnerFor(t, root)
	var prev syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_NOFILE, &prev))
	lowered := prev
	lowered.Cur = 64
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lowered))
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &prev) })

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	assertOwner(t, leafDir, uid, gid)
	assertOwner(t, leaf, uid, gid)
}

func TestChownRecursive_SkipsEntriesRemovedDuringTheWalk(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "gone-dir"), 0o755))
	gone := filepath.Join(root, "gone.txt")
	require.NoError(t, os.WriteFile(gone, []byte("x"), 0o644))
	kept := filepath.Join(root, "kept.txt")
	require.NoError(t, os.WriteFile(kept, []byte("x"), 0o644))
	uid, gid := newOwnerFor(t, root)
	afterListing(t, root, func() { // directories are entered only once their parent is listed
		require.NoError(t, os.Remove(filepath.Join(root, "gone-dir")))
	})
	beforeOpening(t, gone, func() { require.NoError(t, os.Remove(gone)) })

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	assertOwner(t, root, uid, gid)
	assertOwner(t, kept, uid, gid)
	for _, p := range []string{gone, filepath.Join(root, "gone-dir")} {
		_, statErr := os.Stat(p)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "the race hook must have run for %s", p)
	}
}

func TestChownRecursive_DoesNotFollowADirectorySwappedForASymlinkAfterListing(t *testing.T) {
	root, sub, outside, victim := treeWithVictim(t)
	uid, gid := newOwnerFor(t, root)
	victimKept := assertUnchanged(t, victim)
	afterListing(t, root, func() {
		require.NoError(t, os.RemoveAll(sub))
		require.NoError(t, os.Symlink(outside, sub))
	})

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	victimKept()
	assertOwner(t, root, uid, gid)
}

func TestChownRecursive_FailsClosedWhenADirectoryBecomesASymlinkBeforeItIsOpened(t *testing.T) {
	root, sub, outside, victim := treeWithVictim(t)
	uid, gid := newOwnerFor(t, root)
	victimKept := assertUnchanged(t, victim)
	beforeOpening(t, sub, func() {
		require.NoError(t, os.RemoveAll(sub))
		require.NoError(t, os.Symlink(outside, sub))
	})

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	assert.ErrorContains(t, err, "open "+sub)
	victimKept()
}

func TestChownRecursive_FailsClosedWhenADirectoryBecomesAFileBeforeItIsOpened(t *testing.T) {
	root, sub, _, _ := treeWithVictim(t)
	uid, gid := newOwnerFor(t, root)
	beforeOpening(t, sub, func() {
		require.NoError(t, os.RemoveAll(sub))
		require.NoError(t, os.WriteFile(sub, []byte("x"), 0o644))
	})

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	assert.ErrorIs(t, err, syscall.ENOTDIR)
	assert.ErrorContains(t, err, "open "+sub)
}

func TestChownRecursive_FailsClosedWhenADirectoryMovesOutOfTheTree(t *testing.T) {
	root, sub, outside, _ := treeWithVictim(t)
	uid, gid := newOwnerFor(t, root)
	afterListing(t, sub, func() {
		require.NoError(t, os.Rename(sub, filepath.Join(outside, "sub")))
	})

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	assert.EqualError(t, err, root+" changed while walking")
}

func TestChownRecursive_ClimbsBackWhenTheCurrentDirectoryIsRemoved(t *testing.T) {
	root := t.TempDir()
	gone := filepath.Join(root, "gone")
	require.NoError(t, os.Mkdir(gone, 0o755))
	kept := filepath.Join(root, "kept.txt")
	require.NoError(t, os.WriteFile(kept, []byte("x"), 0o644))
	uid, gid := newOwnerFor(t, root)
	afterListing(t, gone, func() {
		require.NoError(t, os.Remove(gone))
	})

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	assertOwner(t, root, uid, gid)
	assertOwner(t, kept, uid, gid)
}

func TestChownRecursive_ChownsAHardLinkOnlyWhenLinkOwnerOwnsIt(t *testing.T) {
	for name, tc := range map[string]struct {
		linkOwner func(fileUID int) int
		changed   bool
	}{
		"owned by linkOwner":    {linkOwner: func(fileUID int) int { return fileUID }, changed: true},
		"owned by someone else": {linkOwner: func(fileUID int) int { return fileUID + 1 }},
		"linkOwner is -1":       {linkOwner: func(int) int { return -1 }},
	} {
		t.Run(name, func(t *testing.T) {
			root, _, _, victim := treeWithVictim(t)
			link := filepath.Join(root, "link")
			require.NoError(t, os.Link(victim, link))
			uid, gid := newOwnerFor(t, root)
			fileUID, _ := ownerOf(t, victim)
			victimKept := assertUnchanged(t, victim)

			skipped, err := ChownRecursive(t.Context(), root, uid, gid, tc.linkOwner(fileUID))

			require.NoError(t, err)
			assertOwner(t, root, uid, gid)
			if tc.changed {
				assert.Zero(t, skipped)
				assertOwner(t, victim, uid, gid)
			} else {
				assert.Equal(t, 1, skipped)
				victimKept()
			}
		})
	}
}

func TestChownRecursive_SkipsAFileSwappedForAHardLinkBeforeItIsOpened(t *testing.T) {
	root, sub, _, victim := treeWithVictim(t)
	file := filepath.Join(sub, "file.txt")
	uid, gid := newOwnerFor(t, root)
	fileUID, _ := ownerOf(t, victim)
	victimKept := assertUnchanged(t, victim)
	beforeOpening(t, file, func() {
		require.NoError(t, os.Remove(file))
		require.NoError(t, os.Link(victim, file))
	})

	skipped, err := ChownRecursive(t.Context(), root, uid, gid, fileUID+1)

	require.NoError(t, err)
	assert.Equal(t, 1, skipped)
	victimKept()
	assertOwner(t, sub, uid, gid)
}

func TestChownRecursive_SkipsASocket(t *testing.T) {
	root, err := os.MkdirTemp("", "sock") // short: a socket path is capped near 100 bytes
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	sock := filepath.Join(root, "s")
	l, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	uid, gid := newOwnerFor(t, root)
	sockKept := assertUnchanged(t, sock)

	_, err = ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	assertOwner(t, root, uid, gid)
	sockKept()
}

func TestChownRecursive_ChownsAnUnreadableFile(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "secret")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o000))
	uid, gid := newOwnerFor(t, root)

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	assertOwner(t, file, uid, gid)
}

func TestChownRecursive_LeavesAHardLinkedFileRootAloneUnlessLinkOwnerOwnsIt(t *testing.T) {
	_, _, _, victim := treeWithVictim(t)
	root := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Link(victim, root))
	uid, gid := newOwnerFor(t, root)
	fileUID, _ := ownerOf(t, victim)
	victimKept := assertUnchanged(t, victim)

	skipped, err := ChownRecursive(t.Context(), root, uid, gid, fileUID+1)

	require.NoError(t, err)
	assert.Equal(t, 1, skipped)
	victimKept()
}

func TestChownRecursive_FailsClosedWhenRootCannotOpenAFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root is kept off the chown-by-name fallback")
	}
	root := t.TempDir()
	file := filepath.Join(root, "secret")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o000))
	if f, err := os.Open(file); err == nil {
		_ = f.Close()
		t.Skip("root bypasses read permission here (CAP_DAC_OVERRIDE)")
	}
	fileKept := assertUnchanged(t, file)
	t.Cleanup(func() { _ = os.Chown(root, 0, 0) }) // let TempDir remove it without CAP_DAC_OVERRIDE

	_, err := ChownRecursive(t.Context(), root, newOwnerID, newOwnerID, -1)

	assert.ErrorIs(t, err, syscall.EACCES)
	fileKept()
}

func TestChownRecursive_ChownsEveryEntryAcrossReaddirBatches(t *testing.T) {
	root := t.TempDir()
	entries := make([]string, 2*readdirBatch+1)
	for i := range entries {
		entries[i] = filepath.Join(root, strconv.Itoa(i))
		if i%2 == 0 {
			require.NoError(t, os.Mkdir(entries[i], 0o755))
		} else {
			require.NoError(t, os.WriteFile(entries[i], nil, 0o644))
		}
	}
	uid, gid := newOwnerFor(t, root)

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	for _, e := range entries {
		assertOwner(t, e, uid, gid)
	}
}

// deepChain nests depth directories with long names under a new root, by fd so no path
// gets near PATH_MAX, and returns the root.
func deepChain(t *testing.T, depth int) string {
	t.Helper()
	root := t.TempDir()
	name := strings.Repeat("d", 10) // 300 levels stay under PATH_MAX, which Linux CI enforces on mkdirat
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	require.NoError(t, err)
	for range depth {
		require.NoError(t, unix.Mkdirat(fd, name, 0o755))
		next, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		require.NoError(t, err)
		require.NoError(t, unix.Close(fd))
		fd = next
	}
	require.NoError(t, unix.Close(fd))
	return root
}

func allocatedByChown(t *testing.T, root string, uid, gid int) uint64 {
	t.Helper()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)
	runtime.ReadMemStats(&after)
	require.NoError(t, err)
	return after.TotalAlloc - before.TotalAlloc
}

// A user can nest a chain deep enough that memory growing with the square of the depth
// would exhaust the root agent, so doubling the depth must about double the allocation.
func TestChownRecursive_AllocatesInProportionToDepth(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector makes directory reads allocate at random")
	}
	const depth = 150
	shallow, deep := deepChain(t, depth), deepChain(t, 2*depth)
	uid, gid := newOwnerFor(t, shallow)

	small := allocatedByChown(t, shallow, uid, gid)
	large := allocatedByChown(t, deep, uid, gid)

	assert.Less(t, 2*large, 5*small, "allocated %d bytes at depth %d and %d at depth %d", small, depth, large, 2*depth) // 2x linear, 2.9x quadratic
}

func TestChownRecursive_StopsMidDirectoryOnCancel(t *testing.T) {
	root := t.TempDir()
	files := make([]string, readdirBatch+1)
	for i := range files {
		files[i] = filepath.Join(root, strconv.Itoa(i))
		require.NoError(t, os.WriteFile(files[i], nil, 0o644))
	}
	uid, gid := newOwnerFor(t, root)
	ctx, cancel := context.WithCancel(t.Context())
	prev := beforeOpen
	t.Cleanup(func() { beforeOpen = prev })
	beforeOpen = func(string) { cancel() }

	_, err := ChownRecursive(ctx, root, uid, gid, -1)

	assert.ErrorIs(t, err, context.Canceled)
	changed := 0
	for _, f := range files {
		if u, g := ownerOf(t, f); u == uid && g == gid {
			changed++
		}
	}
	assert.Equal(t, 1, changed, "the cancel must land before the next entry, not after the directory")
}

func TestChownRecursive_StopsBeforeTheNextSubdirectoryOnCancel(t *testing.T) {
	root := t.TempDir()
	a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
	require.NoError(t, os.Mkdir(a, 0o755))
	require.NoError(t, os.Mkdir(b, 0o755))
	uid, gid := newOwnerFor(t, root)
	aKept, bKept := assertUnchanged(t, a), assertUnchanged(t, b)
	ctx, cancel := context.WithCancel(t.Context())
	afterListing(t, root, cancel)

	_, err := ChownRecursive(ctx, root, uid, gid, -1)

	assert.ErrorIs(t, err, context.Canceled)
	assertOwner(t, root, uid, gid)
	aKept()
	bKept()
}

func withPendingBudget(t *testing.T, names int) {
	t.Helper()
	prev := maxPendingBytes
	maxPendingBytes = names * (1 + stringHeader) // for one-letter names
	t.Cleanup(func() { maxPendingBytes = prev })
}

func TestChownRecursive_FailsWhenMoreSubdirectoriesWaitThanTheBudget(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"a", "b", "c", "d", "e"} {
		require.NoError(t, os.Mkdir(filepath.Join(root, d), 0o755))
	}
	uid, gid := newOwnerFor(t, root)
	withPendingBudget(t, 4)

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	assert.ErrorIs(t, err, errTooWide)
}

func TestChownRecursive_ReturnsTheBudgetOfADirectoryItLeaves(t *testing.T) {
	root := t.TempDir()
	var dirs []string
	for _, d := range []string{"a", "b"} {
		for _, sub := range []string{"x", "y"} {
			dirs = append(dirs, filepath.Join(root, d, sub))
			require.NoError(t, os.MkdirAll(filepath.Join(root, d, sub), 0o755))
		}
	}
	uid, gid := newOwnerFor(t, root)
	withPendingBudget(t, 4) // root's two and one child's two wait at once; all six never do

	_, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	for _, d := range dirs {
		assertOwner(t, d, uid, gid)
	}
}

func TestChownDirRecursive_RefusesARootThatIsNotADirectory(t *testing.T) {
	dir, target := t.TempDir(), t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o644))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(target, link))
	uid, gid := newOwnerFor(t, file)
	fileKept, targetKept := assertUnchanged(t, file), assertUnchanged(t, target)

	_, fileErr := ChownDirRecursive(t.Context(), file, uid, gid, -1)
	_, linkErr := ChownDirRecursive(t.Context(), link, uid, gid, -1)

	assert.ErrorIs(t, fileErr, syscall.ENOTDIR)
	assert.Error(t, linkErr) // ELOOP on Linux, ENOTDIR on macOS
	fileKept()
	targetKept()
}

func TestChownRecursive_StopsOnACancelledContextBeforeTouchingTheRoot(t *testing.T) {
	root, sub, _, _ := treeWithVictim(t)
	uid, gid := newOwnerFor(t, root)
	rootKept, subKept := assertUnchanged(t, root), assertUnchanged(t, sub)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := ChownRecursive(ctx, root, uid, gid, -1)

	assert.ErrorIs(t, err, context.Canceled)
	rootKept()
	subKept()
}

func TestChownRecursive_ResolvesASymlinkedParent(t *testing.T) {
	target := t.TempDir()
	tree := filepath.Join(target, "tree")
	require.NoError(t, os.Mkdir(tree, 0o755))
	file := filepath.Join(tree, "f")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o644))
	home := filepath.Join(t.TempDir(), "home")
	require.NoError(t, os.Symlink(target, home))
	uid, gid := newOwnerFor(t, tree)

	_, err := ChownRecursive(t.Context(), filepath.Join(home, "tree"), uid, gid, -1)

	require.NoError(t, err)
	assertOwner(t, tree, uid, gid)
	assertOwner(t, file, uid, gid)
}

func TestChownRecursive_EntersAFileSwappedForADirectoryBeforeItIsOpened(t *testing.T) {
	root, sub, _, _ := treeWithVictim(t)
	file := filepath.Join(sub, "file.txt")
	inner := filepath.Join(file, "inner.txt")
	uid, gid := newOwnerFor(t, root)
	swapped := false
	beforeOpening(t, file, func() { // runs again when the walk reopens it as a directory
		if swapped {
			return
		}
		swapped = true
		require.NoError(t, os.Remove(file))
		require.NoError(t, os.Mkdir(file, 0o755))
		require.NoError(t, os.WriteFile(inner, []byte("x"), 0o644))
	})

	skipped, err := ChownRecursive(t.Context(), root, uid, gid, -1)

	require.NoError(t, err)
	assert.Zero(t, skipped, "a directory is not a hard-linked file")
	assertOwner(t, file, uid, gid)
	assertOwner(t, inner, uid, gid)
}
