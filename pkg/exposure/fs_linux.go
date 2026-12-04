//go:build linux

package exposure

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// fsReader reads files under a pinned root directory. Only root-owned
// directory symlinks reached entirely through root-owned directories without
// group/world write permission are resolved; account paths use no-follow opens.
type fsReader struct {
	scan   *sshdDirectoryBudget
	rootFD int
	root   unix.Stat_t
	// mapOwner turns a file's uid into the uid ownership is judged by. It is
	// the identity in production; tests, which run unprivileged, map their
	// own uid to root or to an account.
	mapOwner   func(path string, uid uint32) uint32
	noOpenat2  atomic.Bool
	cache      *sourceCache
	epoch      int64
	trace      *sourceTrace
	now        func() time.Time
	collection uint64
	// cacheStat is nil in production; tests can model coarse filesystem clocks.
	cacheStat func(string, *unix.Stat_t)
}

type collectionFSKey struct{}

type collectionFS struct {
	reader *fsReader
	refs   atomic.Int64
}

func (s *collectionFS) release() {
	if s.refs.Add(-1) == 0 && s.reader != nil {
		s.reader.close()
	}
}

func retainCollectionFS(ctx context.Context) func() {
	if shared, ok := ctx.Value(collectionFSKey{}).(*collectionFS); ok {
		shared.refs.Add(1)
		return shared.release
	}
	return func() {}
}

// Test hooks; nil outside tests.
var (
	// testHookOpen runs before each component is opened and may fail it.
	testHookOpen      func(path string) error
	testHookOpenFlags func(name string, flags int)
	// testHookFstat may rewrite the fstat result of a final component.
	testHookFstat func(path string, st *unix.Stat_t)
	// testHookRead runs before a file's content is read; it may block.
	testHookRead func(path string)
	// testHookAfterRead runs between the read and the second fstat.
	testHookAfterRead func(path string)
	// testForceNoOpenat2 makes new readers use the O_NOFOLLOW fallback.
	testForceNoOpenat2 bool
)

func newFSReader(root string, mapOwner func(string, uint32) uint32) (*fsReader, error) {
	readHook("open-root")
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := &fsReader{rootFD: fd, mapOwner: mapOwner, now: time.Now}
	if err := unix.Fstat(fd, &f.root); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if testForceNoOpenat2 {
		f.noOpenat2.Store(true)
	}
	return f, nil
}

func (f *fsReader) close() { _ = unix.Close(f.rootFD) }

// ownerRule says who may own what is read: system sources must be owned by
// root, account sources by root or the account, with a single hard link.
type ownerRule struct {
	system bool
	uid    uint32
}

func (o ownerRule) allows(uid uint32) bool {
	return uid == 0 || (!o.system && uid == o.uid)
}

// pathStat is the ownership and mode of one walked component.
type pathStat struct {
	path string
	uid  uint32
	mode uint32
}

func retryEINTR(fn func() (int, error)) (int, error) {
	for {
		fd, err := fn()
		if !errors.Is(err, unix.EINTR) {
			return fd, err
		}
	}
}

func (f *fsReader) openAt(dirfd int, name string, flags int) (int, error) {
	flags |= unix.O_CLOEXEC | unix.O_NOFOLLOW
	if testHookOpenFlags != nil {
		testHookOpenFlags(name, flags)
	}
	if !f.noOpenat2.Load() {
		how := &unix.OpenHow{
			Flags:   uint64(flags),
			Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_BENEATH,
		}
		fd, err := retryEINTR(func() (int, error) { return unix.Openat2(dirfd, name, how) })
		if !errors.Is(err, unix.ENOSYS) {
			return fd, err
		}
		f.noOpenat2.Store(true)
	}
	return retryEINTR(func() (int, error) { return unix.Openat(dirfd, name, flags, 0) })
}

func (f *fsReader) openDirectory(dirfd int, name string) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	fd, err := f.openAt(dirfd, name, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return -1, st, err
	}
	if err = unix.Fstat(fd, &st); err == nil {
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			return fd, st, nil
		case unix.S_IFLNK:
			err = unix.ELOOP
		default:
			err = unix.ENOTDIR
		}
	}
	_ = unix.Close(fd)
	return -1, st, err
}

// statusOf maps an open error to a source status and its reason.
func statusOf(err error) (string, string) {
	switch {
	case errors.Is(err, unix.ENOENT):
		return statusAbsent, ""
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.EXDEV), errors.Is(err, unix.ENOTDIR),
		errors.Is(err, unix.ENXIO), errors.Is(err, unix.EOPNOTSUPP):
		return statusRejected, reasonFileRejected
	}
	return statusUnreadable, reasonFileUnreadable
}

func failed(status, reason string) loaded {
	l := loaded{status: status, reasons: reasonSet{}}
	if reason != "" {
		l.reasons.add(reason)
	}
	return l
}

// walkDirs opens every directory of p's parent chain and returns the
// descriptor of the parent with the stats of each directory from the root.
// The caller closes the descriptor unless it is the root's.
func (f *fsReader) walkDirs(p string, rule ownerRule, includeLast bool) (int, string, []pathStat, loaded, bool) {
	return f.walkDirsBefore(p, rule, includeLast, time.Time{})
}

// A cutoff applies only to links resolving the final directory being inspected.
func (f *fsReader) walkDirsBefore(p string, rule ownerRule, includeLast bool, cutoff time.Time) (int, string, []pathStat, loaded, bool) {
	if p != "/" && !validPath(p) {
		return -1, "", nil, failed(statusUnresolved, reasonPathTokenUnresolved), false
	}
	comps := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if p == "/" {
		comps = nil
	}
	last := ""
	if !includeLast && len(comps) > 0 {
		last, comps = comps[len(comps)-1], comps[:len(comps)-1]
	}
	stats := []pathStat{{path: "/", uid: f.mapOwner("/", f.root.Uid), mode: f.root.Mode}}
	if rule.system && stats[0].uid != 0 {
		return -1, "", nil, failed(statusRejected, reasonFileRejected), false
	}
	cur := f.rootFD
	prefix := ""
	parents := []int{cur}
	paths := []string{""}
	trusted := stats[0].uid == 0 && stats[0].mode&0o022 == 0
	hops := 0
	viaRun := false
	keepFD := -1
	defer func() {
		for _, fd := range parents[1:] {
			if fd != keepFD {
				_ = unix.Close(fd)
			}
		}
	}()
	for len(comps) > 0 {
		c := comps[0]
		comps = comps[1:]
		if c == "" || c == "." {
			continue
		}
		if c == ".." {
			if len(parents) > 1 {
				_ = unix.Close(cur)
				parents, paths = parents[:len(parents)-1], paths[:len(paths)-1]
				stats = stats[:len(stats)-1]
				cur, prefix = parents[len(parents)-1], paths[len(paths)-1]
			}
			continue
		}
		next := prefix + "/" + c
		if next == "/run" {
			viaRun = true
		}
		if testHookOpen != nil {
			if err := testHookOpen(next); err != nil {
				return -1, "", nil, failed(statusOf(err)), false
			}
		}
		fd, st, err := f.openDirectory(cur, c)
		if trusted && (errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR)) {
			var st unix.Stat_t
			if err := unix.Fstatat(cur, c, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return -1, "", nil, failed(statusOf(err)), false
			}
			if st.Mode&unix.S_IFMT == unix.S_IFLNK {
				if !cutoff.IsZero() && len(comps) == 0 && !viaRun && mtimeOf(&st).After(cutoff) {
					return -1, "", nil, failed(statusRejected, reasonFileRejected), false
				}
				var parent unix.Stat_t
				if err := unix.Fstat(cur, &parent); err != nil {
					return -1, "", nil, failed(statusUnreadable, reasonFileUnreadable), false
				}
				hops++
				if f.mapOwner(next, st.Uid) != 0 || f.mapOwner(stats[len(stats)-1].path, parent.Uid) != 0 || parent.Mode&0o022 != 0 || hops > 40 {
					return -1, "", nil, failed(statusRejected, reasonFileRejected), false
				}
				buf := make([]byte, unix.PathMax+1)
				n, err := unix.Readlinkat(cur, c, buf)
				if err != nil {
					return -1, "", nil, failed(statusOf(err)), false
				}
				if n == len(buf) {
					return -1, "", nil, failed(statusRejected, reasonFileRejected), false
				}
				target := string(buf[:n])
				if strings.HasPrefix(target, "/") {
					for _, fd := range parents[1:] {
						_ = unix.Close(fd)
					}
					parents, paths = parents[:1], paths[:1]
					stats = stats[:1]
					cur, prefix = f.rootFD, ""
				}
				comps = append(strings.Split(target, "/"), comps...)
				continue
			}
		}
		if err != nil {
			return -1, "", nil, failed(statusOf(err)), false
		}
		cur, prefix = fd, next
		parents, paths = append(parents, cur), append(paths, prefix)
		ps := pathStat{path: prefix, uid: f.mapOwner(prefix, st.Uid), mode: st.Mode}
		if rule.system && ps.uid != 0 {
			return -1, "", nil, failed(statusRejected, reasonFileRejected), false
		}
		stats = append(stats, ps)
		trusted = trusted && ps.uid == 0 && ps.mode&0o022 == 0
	}
	keepFD = cur
	return cur, last, stats, loaded{status: statusRead, reasons: reasonSet{}, viaRun: viaRun}, true
}

// openRegular opens p for reading and validates the descriptor: a regular
// file, owned as rule allows, with one hard link for an account source. A
// FIFO or device is never opened for reading: the first open is O_PATH, and
// the read descriptor is checked to be the same inode.
func (f *fsReader) openRegular(ctx context.Context, p string, rule ownerRule) (*os.File, unix.Stat_t, []pathStat, loaded) {
	var st unix.Stat_t
	dirfd, last, dirs, l, ok := f.walkDirs(p, rule, false)
	if !ok {
		return nil, st, nil, l
	}
	defer func() {
		if dirfd != f.rootFD {
			_ = unix.Close(dirfd)
		}
	}()
	f.rememberDirectory(ctx, path.Dir(p), dirfd, rule, false)
	if testHookOpen != nil {
		if err := testHookOpen(p); err != nil {
			return nil, st, dirs, failed(statusOf(err))
		}
	}
	if err := unix.Fstatat(dirfd, last, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, st, dirs, failed(statusOf(err))
	}
	if !f.acceptsRegular(p, rule, &st, dirs) {
		return nil, st, dirs, failed(statusRejected, reasonFileRejected)
	}
	pathFD, err := f.openAt(dirfd, last, unix.O_PATH)
	if err != nil {
		return nil, st, dirs, failed(statusOf(err))
	}
	defer func() { _ = unix.Close(pathFD) }()
	statTime := f.now()
	if err := unix.Fstat(pathFD, &st); err != nil {
		return nil, st, dirs, failed(statusUnreadable, reasonFileUnreadable)
	}
	if testHookFstat != nil {
		testHookFstat(p, &st)
	}
	if !f.acceptsRegular(p, rule, &st, dirs) {
		return nil, st, dirs, failed(statusRejected, reasonFileRejected)
	}
	fd, err := retryEINTR(func() (int, error) {
		return unix.Open("/proc/self/fd/"+strconv.Itoa(pathFD), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	})
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		fd, err = f.openAt(dirfd, last, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
	}
	if err != nil {
		return nil, st, dirs, failed(statusOf(err))
	}
	var st2 unix.Stat_t
	if err := unix.Fstat(fd, &st2); err != nil || st2.Dev != st.Dev || st2.Ino != st.Ino {
		_ = unix.Close(fd)
		return nil, st, dirs, failed(statusRead, reasonConcurrentChange)
	}
	return os.NewFile(uintptr(fd), p), st, dirs, loaded{status: statusRead, reasons: reasonSet{}, statTime: statTime}
}

func (f *fsReader) acceptsRegular(p string, rule ownerRule, st *unix.Stat_t, dirs []pathStat) bool {
	if st.Mode&unix.S_IFMT != unix.S_IFREG || !rule.allows(f.mapOwner(p, st.Uid)) || (!rule.system && st.Nlink != 1) {
		return false
	}
	// Ownership alone cannot distinguish a root-owned orphaned hard link
	// from its original secret. In an account-controlled parent chain only
	// root files already readable by everyone are safe to parse.
	if !rule.system && f.mapOwner(p, st.Uid) == 0 && st.Mode&0o004 == 0 {
		for _, dir := range dirs {
			if dir.uid != 0 || dir.mode&0o022 != 0 {
				return false
			}
		}
	}
	return true
}

func mtimeOf(st *unix.Stat_t) time.Time {
	return time.Unix(st.Mtim.Sec, st.Mtim.Nsec)
}

func changed(a, b *unix.Stat_t) bool {
	return a.Size != b.Size || a.Mtim != b.Mtim
}

// read reads p in full. Content is returned only when the file was read to
// its end within maxReadBytes and did not change while it was read.
func (f *fsReader) read(p string, rule ownerRule) (loaded, []pathStat) {
	return f.readContext(context.Background(), p, rule)
}

func (f *fsReader) readContext(ctx context.Context, p string, rule ownerRule) (loaded, []pathStat) {
	file, st, dirs, l := f.openRegular(ctx, p, rule)
	defer func() { f.rememberFile(p, rule, st, dirs, l) }()
	if file == nil {
		return l, dirs
	}
	defer func() { _ = file.Close() }()
	l.mtime, l.uid, l.mode = mtimeOf(&st), f.mapOwner(p, st.Uid), st.Mode
	if testHookRead != nil {
		testHookRead(p)
	}
	data, err := readSized(io.LimitReader(file, maxReadBytes+1), st.Size, maxReadBytes+1)
	if err != nil {
		clear(data)
		l.status = statusUnreadable
		l.reasons.add(reasonFileUnreadable)
		return l, dirs
	}
	if testHookAfterRead != nil {
		testHookAfterRead(p)
	}
	var after unix.Stat_t
	statErr := unix.Fstat(int(file.Fd()), &after)
	switch {
	case len(data) > maxReadBytes:
		l.reasons.add(reasonLimitExceeded)
	case statErr != nil || changed(&st, &after) || int64(len(data)) != st.Size:
		l.reasons.add(reasonConcurrentChange)
	default:
		l.data = data
		return l, dirs
	}
	clear(data)
	return l, dirs
}

// readTail reads at most maxReadBytes of whole records from the end of a
// root-owned file. A file longer than that is marked limit_exceeded and its
// tail is still returned: the newest records are at the end.
func (f *fsReader) readTail(p string, record int64) loaded {
	file, st, dirs, l := f.openRegular(context.Background(), p, ownerRule{system: true})
	defer func() { f.rememberFile(p, ownerRule{system: true}, st, dirs, l) }()
	if file == nil {
		return l
	}
	defer func() { _ = file.Close() }()
	l.mtime = mtimeOf(&st)
	window := int64(maxReadBytes) / record * record
	offset := int64(0)
	if st.Size > window {
		offset = (st.Size - window + record - 1) / record * record
		l.reasons.add(reasonLimitExceeded)
	}
	if testHookRead != nil {
		testHookRead(p)
	}
	data, err := readSized(io.NewSectionReader(file, offset, window), st.Size-offset, window)
	if err != nil {
		l.status = statusUnreadable
		l.reasons.add(reasonFileUnreadable)
		return l
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &after); err != nil || changed(&st, &after) {
		clear(data)
		l.reasons.add(reasonConcurrentChange)
		return l
	}
	l.data = data
	return l
}

// readRecords reads fixed-size records at the given offsets of a root-owned
// file, for lastlog, which is indexed by uid and usually sparse.
func (f *fsReader) readRecords(p string, size int64, offsets []int64) (loaded, map[int64][]byte) {
	file, st, dirs, l := f.openRegular(context.Background(), p, ownerRule{system: true})
	defer func() { f.rememberFile(p, ownerRule{system: true}, st, dirs, l) }()
	if file == nil {
		return l, nil
	}
	defer func() { _ = file.Close() }()
	if testHookRead != nil {
		testHookRead(p)
	}
	out := map[int64][]byte{}
	for _, off := range offsets {
		if off < 0 || off+size > st.Size {
			continue
		}
		buf := make([]byte, size)
		if _, err := file.ReadAt(buf, off); err != nil {
			l.status = statusUnreadable
			l.reasons.add(reasonFileUnreadable)
			return l, nil
		}
		out[off] = buf
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &after); err != nil || changed(&st, &after) {
		l.reasons.add(reasonConcurrentChange)
		return l, nil
	}
	l.data = []byte{}
	return l, out
}

// statDir walks to directory p and returns the stats of every component,
// p's own last.
func (f *fsReader) statDir(p string, rule ownerRule) ([]pathStat, loaded) {
	fd, _, stats, l, ok := f.walkDirs(p, rule, true)
	if !ok {
		return nil, l
	}
	if fd != f.rootFD {
		_ = unix.Close(fd)
	}
	return stats, l
}

// list returns the entry names of directory p.
func (f *fsReader) list(p string, rule ownerRule, recordsOnly bool) ([]string, loaded) {
	return f.listBefore(context.Background(), p, rule, recordsOnly, time.Time{})
}

func (f *fsReader) listBefore(ctx context.Context, p string, rule ownerRule, recordsOnly bool, cutoff time.Time) (names []string, result loaded) {
	defer func() {
		if f.trace != nil {
			if !result.complete() {
				f.trace.failed = true
			} else if result.status == statusAbsent {
				f.trace.dependencies = append(f.trace.dependencies, sourceDependency{path: p, rule: rule, directory: true, listed: true, absent: true})
			}
		}
	}()
	fd, _, _, l, ok := f.walkDirsBefore(p, rule, true, cutoff)
	if !ok {
		return nil, l
	}
	f.rememberDirectory(ctx, p, fd, rule, true)
	readable, err := f.openAt(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY)
	if fd != f.rootFD {
		_ = unix.Close(fd)
	}
	if err != nil {
		return nil, failed(statusOf(err))
	}
	fd = readable
	dir := os.NewFile(uintptr(fd), p)
	defer func() { _ = dir.Close() }()
	if !f.scan.take(ctx) {
		return nil, failed(statusUnreadable, reasonLimitExceeded)
	}
	names, err = dir.Readdirnames(maxDirEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, failed(statusUnreadable, reasonFileUnreadable)
	}
	if len(names) > maxDirEntries {
		l.reasons.add(reasonLimitExceeded)
		return nil, l
	}
	if recordsOnly {
		files := names[:0]
		for _, name := range names {
			var st unix.Stat_t
			if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return nil, failed(statusUnreadable, reasonFileUnreadable)
			}
			if kind := st.Mode & unix.S_IFMT; kind == unix.S_IFREG || kind == unix.S_IFLNK {
				files = append(files, name)
			}
		}
		names = files
	}
	if !cutoff.IsZero() && !l.viaRun {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return nil, failed(statusUnreadable, reasonFileUnreadable)
		}
		if mtimeOf(&st).After(cutoff) {
			return nil, failed(statusRejected, reasonFileRejected)
		}
	}
	l.data = []byte{}
	return names, l
}

// exists reports whether p's last component exists, without following it,
// so an enablement symlink counts as present.
func (f *fsReader) exists(p string) (bool, loaded) {
	fd, last, _, l, ok := f.walkDirs(p, ownerRule{system: true}, false)
	if !ok {
		return false, l
	}
	defer func() {
		if fd != f.rootFD {
			_ = unix.Close(fd)
		}
	}()
	var st unix.Stat_t
	err := unix.Fstatat(fd, last, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		l.uid, l.mode, l.mtime = f.mapOwner(p, st.Uid), st.Mode, mtimeOf(&st)
		return true, l
	}
	status, reason := statusOf(err)
	if status == statusAbsent {
		return false, loaded{status: statusAbsent, reasons: reasonSet{}}
	}
	return false, failed(status, reason)
}

// systemFiles adapts the reader to systemSource for root-owned sources.
type systemFiles struct{ f *fsReader }

func (s systemFiles) load(ctx context.Context, p string) loaded {
	l, _ := s.f.readContext(ctx, p, ownerRule{system: true})
	return l
}

func (s systemFiles) list(ctx context.Context, p string) ([]string, loaded) {
	return s.f.listBefore(ctx, p, ownerRule{system: true}, false, time.Time{})
}

func readSized(reader io.Reader, size, limit int64) ([]byte, error) {
	n := max(0, min(size, limit))
	buf := make([]byte, n+1)
	read, err := io.ReadFull(reader, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		clear(buf)
		return nil, err
	}
	return buf[:read], nil
}
