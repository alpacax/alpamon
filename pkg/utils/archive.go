package utils

import (
	"archive/zip"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/alpacax/alpamon/v2/internal/transferio"
)

const (
	// maxSymlinkTarget is past any platform's path limit, so a longer body is a
	// malformed entry, not a target worth reading into memory.
	maxSymlinkTarget = 4096

	// maxLinkResolution is past every kernel's own resolution bound (Linux
	// follows at most 40 links, darwin 32), so a walk still following links
	// here is resolving something no program will ever be handed. Components
	// are not counted: a deep tree with no link in it is not a chain.
	maxLinkResolution = 64

	// maxLinkWalk bounds the components isValidLinkTarget will visit in all,
	// since every link it follows splices a whole target in and the hop bound
	// alone leaves a small archive able to hold a worker for tens of seconds.
	maxLinkWalk = 8192

	// zipCreatorUnix and zipCreatorMacOSX are the creator halves of a zip
	// header's CreatorVersion under which archive/zip reads a Unix mode out of
	// ExternalAttrs; SetMode writes the first. FAT, NTFS and VFAT creators get a
	// mode derived from FAT attributes instead; every other creator gets none.
	zipCreatorUnix   = 3
	zipCreatorMacOSX = 19

	// symlinkAttempts bounds createSymlink's retry, so a path that another
	// extraction keeps refilling ends the entry instead of spinning on it.
	symlinkAttempts = 3
)

var (
	errNotRegular  = errors.New("not a regular file")
	errLinkSkipped = errors.New("symlink creation unsupported")
)

// SkippedEntry is a path left out of the archive, with the reason it was left
// out. Everything else was archived.
type SkippedEntry struct {
	Path   string
	Reason error
}

// SkippedReport is what an archive left out: the paths it can name, and how
// many there were altogether. The two differ when the archive worker had to
// bound the list to keep its status message inside the capped buffer that
// carries it, so Total is the only honest source for a count.
type SkippedReport struct {
	Entries []SkippedEntry
	Total   int
}

// unreadable separates a source that cannot be opened, which costs one entry,
// from a failure once the entry is already being written, which costs the whole
// archive. It carries the cause unchanged so the reported reason stays readable.
type unreadable struct{ error }

func (u unreadable) Unwrap() error { return u.error }

// deferredEntry is an entry whose work waits until the regular entries are out:
// a link, so what it points at exists first, or a directory's mode, so a
// read-only one cannot block the entries below it.
type deferredEntry struct {
	file *zip.File
	path string
}

type extractionDir struct {
	name    string
	mode    os.FileMode
	created bool
}

type extractionDirs map[string]extractionDir

func (dirs extractionDirs) mkdir(path string, mkdir func(string, os.FileMode) error) error {
	if err := mkdir(path, 0700); err != nil {
		return err
	}
	dirs[path] = extractionDir{name: path, created: true}
	return nil
}

func (dirs extractionDirs) ensureRoot(path string) (string, error) {
	var missing []string
	var resolved string
	for {
		fi, err := os.Lstat(path)
		if err == nil {
			resolved, err = resolveExtractionDir(path, fi)
			if err != nil {
				return "", err
			}
			break
		}
		parent := filepath.Dir(path)
		if !os.IsNotExist(err) || parent == path {
			return "", err
		}
		missing = append(missing, filepath.Base(path))
		path = parent
	}

	for _, name := range slices.Backward(missing) {
		path = filepath.Join(resolved, name)
		err := dirs.mkdir(path, os.Mkdir)
		if err == nil {
			resolved = path
			continue
		}
		if !os.IsExist(err) {
			return "", err
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		resolved, err = resolveExtractionDir(path, fi)
		if err != nil {
			return "", err
		}
	}
	return resolved, nil
}

func resolveExtractionDir(path string, fi os.FileInfo) (string, error) {
	if fi.Mode()&os.ModeSymlink != 0 {
		var err error
		fi, err = os.Stat(path)
		if os.IsNotExist(err) {
			return "", fmt.Errorf("destination is a dangling symlink: %s", path)
		}
		if err != nil {
			return "", err
		}
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a directory", path)
	}
	return filepath.EvalSymlinks(path)
}

func (dirs extractionDirs) record(path string, entry *zip.File) {
	dir := dirs[path]
	dir.name = entry.Name
	// Only Unix creators carry a directory mode. A missing mode keeps
	// the default for a new directory and leaves an existing one alone.
	if creator := entry.CreatorVersion >> 8; creator == zipCreatorUnix || creator == zipCreatorMacOSX {
		if mode := entry.Mode().Perm(); mode != 0 {
			dir.mode = mode
		}
	}
	dirs[path] = dir
}

// CreateZipWithProgress creates a zip archive at destPath containing the specified paths.
// If recursive is true and a path is a directory, its contents are included
// recursively. A directory holding nothing gets an entry of its own, since it
// has no contents to carry it across.
// A symlink listed explicitly is followed, so its whole target tree is archived
// even when that tree lives outside the listed path. A symlink met while walking
// is stored as a link entry (target path, not content), so it cannot recurse into
// a cycle and its target is not pulled in. Sockets, FIFOs and device nodes are
// never archived, wherever they are found.
//
// A listed path that cannot be opened, or that is not a regular file, is left
// out and reported in skipped, so one bad path does not cost the user the rest
// of the archive. A failure to write the archive itself returns an error, and so
// does a read that fails once an entry is already being written. An archive that
// holds nothing while something was skipped is an error too: an empty archive is
// a failed request, not a partial one.
//
// Progress reports archive writes and source reads in bytes.
// A zero count marks a boundary where pending progress can be flushed.
func CreateZipWithProgress(ctx context.Context, destPath string, paths []string, recursive bool, progress func(int)) (_ []SkippedEntry, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// 0600, not os.Create's 0666: the archive holds whatever the requested
	// paths held, and the WebFTP download builds it under os.TempDir().
	f, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to create zip file: %w", err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("failed to close zip file: %w", cerr)
		}
	}()

	return writeZip(ctx, f, paths, recursive, progress)
}

func writeZip(ctx context.Context, dst io.Writer, paths []string, recursive bool, progress func(int)) (skipped []SkippedEntry, err error) {
	note := func(path string, reason error) {
		// A PathError repeats the path the entry already carries, so keep
		// the cause on its own and let the caller pair the two.
		var perr *os.PathError
		if errors.As(reason, &perr) {
			reason = perr.Err
		}
		skipped = append(skipped, SkippedEntry{Path: path, Reason: reason})
	}
	// skip records a source that could not be opened and reports whether err
	// was one, so both branches agree on what costs a single entry.
	skip := func(path string, err error) bool {
		var u unreadable
		if !errors.As(err, &u) {
			return false
		}
		note(path, u.error)
		return true
	}

	// A caller keys off success, so an archive that ended up holding nothing
	// must not be handed over as one.
	archived := false

	w := zip.NewWriter(transferio.Writer(ctx, dst, progress))
	// Close writes the central directory, so discarding its error would
	// report a truncated archive as a successful one.
	defer func() {
		if cerr := w.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("failed to finalize zip file: %w", cerr)
		}
		if progress != nil {
			progress(0)
		}
	}()

	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return skipped, err
		}
		info, err := os.Stat(path)
		if err != nil {
			note(path, err)
			continue
		}

		if info.IsDir() && recursive {
			// filepath.Walk lstats its root and would not descend into a
			// symlinked directory, so resolve the explicitly requested path.
			root, err := filepath.EvalSymlinks(path)
			if err != nil {
				note(path, err)
				continue
			}
			base := filepath.Base(path)
			if base == string(filepath.Separator) {
				// Base of "/" is "/", which would make every entry name absolute.
				base = ""
			}
			err = filepath.Walk(root, func(fpath string, fi os.FileInfo, err error) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err != nil {
					// Walk hands over the directory it could not read and
					// carries on with its siblings once this returns nil.
					note(fpath, err)
					return nil
				}
				relPath, err := filepath.Rel(root, fpath)
				if err != nil {
					return err
				}
				name := filepath.Join(base, relPath)
				if fi.IsDir() {
					if name == "." {
						// Base of "/" left nothing to name the walk root with.
						return nil
					}
					// Every other directory arrives with the entries below it,
					// so only one holding nothing needs an entry of its own. It
					// is still not content, and must not make an archive that
					// holds only directories look like a finished one.
					empty, err := isEmptyDir(ctx, fpath)
					if err != nil {
						note(fpath, err)
						return nil
					}
					if !empty {
						return nil
					}
					return addDirToZip(w, name, fi)
				}
				switch {
				case fi.Mode()&os.ModeSymlink != 0:
					err = addSymlinkToZip(w, fpath, name, fi)
				case !fi.Mode().IsRegular():
					// Sockets, FIFOs and device nodes carry nothing to archive,
					// and opening a FIFO blocks until a writer shows up.
					return nil
				default:
					err = addFileToZip(ctx, w, fpath, name, fi, progress)
				}
				if skip(fpath, err) {
					return nil
				}
				if err != nil {
					return err
				}
				archived = true
				return nil
			})
			if err != nil {
				return skipped, err
			}
		} else {
			if !info.Mode().IsRegular() {
				// Failing here would cost the user every path listed alongside it.
				note(path, errNotRegular)
				continue
			}
			err := addFileToZip(ctx, w, path, filepath.Base(path), info, progress)
			if skip(path, err) {
				continue
			}
			if err != nil {
				return skipped, err
			}
			archived = true
		}
	}

	if !archived && len(skipped) > 0 {
		// Every path was skipped, so this is the all-or-nothing failure in the
		// other direction: an empty archive that reports a finished download.
		return skipped, fmt.Errorf("nothing could be archived, skipped %d path(s): %w",
			len(skipped), skipped[0].Reason)
	}

	return skipped, nil
}

// newZipEntry opens an entry carrying the source mode bits, which w.Create
// would replace with 0666. Zip archive names use forward slashes (ZIP spec).
func newZipEntry(w *zip.Writer, archiveName string, fi os.FileInfo, method uint16) (io.Writer, error) {
	hdr := &zip.FileHeader{
		Name:     filepath.ToSlash(archiveName),
		Method:   method,
		Modified: fi.ModTime(),
	}
	// Permissions and the type flags only: setuid, setgid and sticky mean
	// nothing in a download and Unzip would hand them to os.OpenFile.
	hdr.SetMode(fi.Mode().Perm() | fi.Mode()&(os.ModeSymlink|os.ModeDir))

	zw, err := w.CreateHeader(hdr)
	if err != nil {
		return nil, fmt.Errorf("failed to create zip entry: %w", err)
	}
	return zw, nil
}

// addSymlinkToZip writes the link target as the entry body with ModeSymlink
// in the mode bits—the zip --symlinks layout.
func addSymlinkToZip(w *zip.Writer, filePath, archiveName string, fi os.FileInfo) error {
	target, err := os.Readlink(filePath)
	if err != nil {
		return unreadable{err}
	}

	zw, err := newZipEntry(w, archiveName, fi, zip.Store)
	if err != nil {
		return err
	}

	// The separator the reading host expects, the same normalization entry
	// names get: a backslash target written on Windows must not come back on
	// Unix as a single opaque component.
	if _, err := zw.Write([]byte(filepath.ToSlash(target))); err != nil {
		return fmt.Errorf("failed to write zip entry: %w", err)
	}

	return nil
}

// addDirToZip writes a directory entry. The trailing slash is what every other
// zip reader keys off; the mode bit alone is not enough.
func addDirToZip(w *zip.Writer, archiveName string, fi os.FileInfo) error {
	_, err := newZipEntry(w, archiveName+"/", fi, zip.Store)
	return err
}

func addFileToZip(ctx context.Context, w *zip.Writer, filePath, archiveName string, fi os.FileInfo, progress func(int)) error {
	f, err := os.Open(filePath)
	if err != nil {
		return unreadable{err}
	}
	defer func() { _ = f.Close() }()

	zw, err := newZipEntry(w, archiveName, fi, zip.Deflate)
	if err != nil {
		return err
	}

	if _, err := io.Copy(zw, transferio.Reader(ctx, f, progress)); err != nil {
		// A read failing here has already written a partial entry that
		// archive/zip cannot take back, so it ends the archive rather than
		// leaving a silently truncated file in it.
		return fmt.Errorf("failed to write zip entry: %w", err)
	}

	if progress != nil {
		progress(0)
	}
	return nil
}

// isEmptyDir reports whether the archive will see the directory as empty.
// FIFOs, sockets and device nodes are dropped by the walk, so they must not
// hold a directory back from the entry that keeps it in the download.
func isEmptyDir(ctx context.Context, path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	for {
		// One archivable entry answers the question; os.ReadDir would read
		// and sort them all.
		if err := ctx.Err(); err != nil {
			return false, err
		}
		entries, err := f.ReadDir(64)
		for _, e := range entries {
			if t := e.Type(); t.IsRegular() || t.IsDir() || t&os.ModeSymlink != 0 {
				return false, nil
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return true, nil
			}
			return false, err
		}
	}
}

// Unzip extracts a zip archive to the specified destination directory.
// It validates that extracted paths stay within the destination (zip slip protection).
func Unzip(src, destDir string) error {
	f, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("failed to open zip: %w", err)
	}
	defer func() { _ = f.Close() }()
	return UnzipFile(f, destDir)
}

// UnzipFile extracts an already-opened zip file into destDir. Caller owns f.
// Taking the open file rather than a path is what lets the extract worker read
// the descriptor its parent validated, so the archive is never resolved by name
// twice.
func UnzipFile(f *os.File, destDir string) error {
	return unzipFile(context.Background(), f, destDir, nil)
}

func unzipFile(ctx context.Context, f *os.File, destDir string, progress func(int)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	r, err := zip.NewReader(transferio.ReaderAt(ctx, f, progress), info.Size())
	if err != nil {
		return fmt.Errorf("failed to open zip: %w", err)
	}
	return unzipReader(ctx, r, destDir, progress)
}

// UnzipReader extracts an already-opened zip into destDir. Caller owns r.
// Used when the caller has pre-validated the same handle to close TOCTOU windows.
//
// A link entry—the target path as the body with ModeSymlink set, the layout
// CreateZipWithProgress writes—comes back as a real symlink, dropped on a Windows host that
// makes none rather than failing the whole extraction.
//
// Nothing may leave destDir: an escaping entry name, a link target that lands
// outside once every link on the way to it is followed, and an entry written
// through a link are each refused. An entry naming destDir itself adds nothing
// and changes nothing, since the destination is the caller's and not the
// archive's.
//
// A directory entry's mode lands last, deepest first, so a read-only directory
// cannot block the entries below it.
func UnzipReader(r *zip.Reader, destDir string) error {
	return unzipReader(context.Background(), r, destDir, nil)
}

func unzipReader(ctx context.Context, r *zip.Reader, destDir string, progress func(int)) error {
	return (*transferExtraction)(nil).extract(ctx, r, destDir, progress)
}

func zipEntryPath(root string, f *zip.File) (string, error) {
	name := filepath.Clean(f.Name)
	if !filepath.IsLocal(name) || hasControlBytes(f.Name) {
		return "", fmt.Errorf("illegal file path in zip: %q", f.Name)
	}
	path := filepath.Join(root, name)
	if !isInside(root, path) || (path == root && !f.FileInfo().IsDir()) {
		return "", fmt.Errorf("illegal file path in zip: %q", f.Name)
	}
	return path, nil
}

// extractionOutput keeps member operations on the same filesystem, including
// deferred links, cleanup and mode changes.
type extractionOutput struct {
	*transferExtraction
	openFile func(string, int, os.FileMode) (*os.File, error)
	mkdir    func(string, os.FileMode) error
	lstat    func(string) (os.FileInfo, error)
	remove   func(string) error
	readlink func(string) (string, error)
	symlink  func(string, string) error
	chmodDir func(string, os.FileMode, bool) error
}

func localOutput(x *transferExtraction) *extractionOutput {
	return &extractionOutput{
		transferExtraction: x, openFile: os.OpenFile, mkdir: os.Mkdir, lstat: os.Lstat,
		remove: os.Remove, readlink: os.Readlink, symlink: os.Symlink, chmodDir: chmodDir,
	}
}

func rootedOutput(x *transferExtraction, root *os.Root) *extractionOutput {
	return &extractionOutput{
		transferExtraction: x, openFile: root.OpenFile, mkdir: root.Mkdir, lstat: root.Lstat,
		remove: root.Remove, readlink: root.Readlink, symlink: root.Symlink,
		chmodDir: func(name string, mode os.FileMode, _ bool) error { return root.Chmod(name, mode) },
	}
}

func (x *transferExtraction) extract(ctx context.Context, r *zip.Reader, destDir string, progress func(int)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dirs := make(extractionDirs)
	destDir, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	if x != nil {
		if err := x.preflight(ctx, r, destDir); err != nil {
			return err
		}
	}
	root, err := dirs.ensureRoot(destDir)
	if err != nil {
		return fmt.Errorf("failed to create destination directory: %w", err)
	}

	out := localOutput(x)
	if x != nil && runtime.GOOS == "windows" {
		handle, err := os.OpenRoot(root)
		if err != nil {
			return err
		}
		defer func() { _ = handle.Close() }()
		out = rootedOutput(x, handle)
		root = "."
		// Only members have modes to restore under the opened Windows root.
		clear(dirs)
	}

	var links []deferredEntry
	for _, f := range r.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		fpath, err := zipEntryPath(root, f)
		if err != nil {
			return err
		}
		if fpath == root {
			// An entry for the root must leave the caller's directory mode alone.
			continue
		}

		if f.FileInfo().IsDir() {
			if err := out.mkdirAllInside(dirs, root, fpath, f.Name); err != nil {
				return err
			}
			if !out.exclusive() || dirs[fpath].created {
				dirs.record(fpath, f)
			}
			continue
		}

		if err := out.mkdirAllInside(dirs, root, filepath.Dir(fpath), f.Name); err != nil {
			return err
		}

		// Links go last: on Windows os.Symlink picks a file or a directory link
		// by what the target is at creation time, and entry order does not
		// promise the target has been extracted yet.
		if f.Mode()&os.ModeSymlink != 0 {
			links = append(links, deferredEntry{file: f, path: fpath})
			continue
		}

		if err := out.extractFile(ctx, f, fpath, progress); err != nil {
			return fmt.Errorf("failed to extract %q: %w", f.Name, err)
		}
	}

	var failed error
	processed := 0
	for _, link := range links {
		if err := ctx.Err(); err != nil {
			failed = err
			break
		}
		if err := out.extractSymlink(link.file, root, link.path, dirs); err != nil {
			if errors.Is(err, errLinkSkipped) {
				continue
			}
			failed = err
			break
		}
		links[processed] = link
		processed++
	}
	// Links already on disk were validated against an archive that was not
	// fully written yet, so sweep them even when a later entry ended the run.
	rejected, left := out.recheckLinks(root, links[:processed])
	switch {
	case left != nil:
		return left
	case failed != nil:
		return failed
	case rejected != nil:
		return rejected
	}

	return out.applyDirModes(ctx, dirs)
}

// applyDirModes commits the final modes deepest first so a parent's mode
// cannot block changes to directories below it.
func (out *extractionOutput) applyDirModes(ctx context.Context, dirs extractionDirs) (err error) {
	paths := make([]string, 0, len(dirs))
	for path := range dirs {
		paths = append(paths, path)
	}
	slices.SortFunc(paths, func(a, b string) int {
		return cmp.Compare(len(b), len(a))
	})

	defaultMode := sync.OnceValues(func() (os.FileMode, error) { return defaultExtractionMode(ctx) })
	var changed []string
	defer func() {
		if err != nil {
			for _, path := range slices.Backward(changed) {
				err = errors.Join(err, out.chmodDir(path, 0700, false))
			}
		}
	}()

	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return err
		}
		dir := dirs[path]
		fi, err := out.lstat(path)
		if err != nil {
			return fmt.Errorf("failed to set mode of %q: %w", dir.name, err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("illegal entry in zip: %q is no longer a directory", dir.name)
		}
		mode := dir.mode
		useDefault := mode == 0 && dir.created
		if useDefault {
			mode, err = defaultMode()
			if err != nil {
				return fmt.Errorf("failed to determine mode of %q: %w", dir.name, err)
			}
		}
		if mode == 0 && !useDefault {
			continue
		}
		if err := out.chmodDir(path, mode, useDefault); err != nil {
			return fmt.Errorf("failed to set mode of %q: %w", dir.name, err)
		}
		if dir.created {
			changed = append(changed, path)
		}
	}

	return ctx.Err()
}

// recheckLinks walks every link the extraction wrote once the archive is fully
// on disk. A target is checked against what exists when the link is written, so
// a link the archive lists later can still turn an earlier one into an escape.
// Every link is swept, since the ones after an offender are just as unchecked
// as it was. rejected is the first offender removed and left the first one
// still on disk. The caller reports left ahead of everything else, since it
// means destDir still holds an escape.
func (out *extractionOutput) recheckLinks(root string, links []deferredEntry) (rejected, left error) {
	for _, link := range links {
		target, err := out.readlink(link.path)
		if err != nil {
			// Never written: dropped on a host that makes no links, or listed
			// after the entry that ended the extraction. Nothing to check.
			continue
		}
		if out.isValidLinkTarget(root, link.path, target) {
			continue
		}
		// Another extraction into the same destination may have swept it first.
		if err := out.remove(link.path); err != nil && !os.IsNotExist(err) {
			if left == nil {
				left = fmt.Errorf("failed to remove link %q: %w", link.file.Name, err)
			}
			continue
		}
		if rejected == nil {
			rejected = fmt.Errorf("illegal link target in zip: %q -> %q", link.file.Name, target)
		}
	}

	return rejected, left
}

// hasControlBytes reports whether s decodes to a C0, DEL, or C1 control rune.
// An undecodable byte is not one; see EscapeControlBytes.
func hasControlBytes(s string) bool {
	return strings.ContainsFunc(s, unicode.IsControl)
}

const hexDigits = "0123456789abcdef"

// EscapeControlBytes renders every C0/C1 control byte and DEL as \xNN and
// leaves the rest alone. A raw byte hasControlBytes lets through is escaped here.
func EscapeControlBytes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			r = rune(s[i])
		}
		if !unicode.IsControl(r) {
			b.WriteString(s[i : i+size])
			i += size
			continue
		}
		// fmt.Fprintf would pass &b as an io.Writer, which moves the Builder to
		// the heap on every call, escaped bytes or not.
		for _, c := range []byte(s[i : i+size]) {
			b.WriteString(`\x`)
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
		i += size
	}

	return b.String()
}

// createFile opens path for writing, made or truncated, and where the host
// has O_NOFOLLOW it fails instead of following a link that another extraction
// into the same destination may have put there since extractFile looked.
func createFile(path string, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|noFollow, mode)
}

func isInside(root, path string) bool {
	rel, err := filepath.Rel(root, filepath.Clean(path))
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// A nil directory map checks existing parents without creating any.
// mkdirAllInside walks dir one component at a time because os.MkdirAll follows a
// symlink, which would put the entries below one outside root.
func (out *extractionOutput) mkdirAllInside(dirs extractionDirs, root, dir, name string) error {
	rel, err := filepath.Rel(root, dir)
	if err != nil {
		return fmt.Errorf("illegal file path in zip: %q", name)
	}
	if rel == "." {
		return nil
	}

	current := root
	for part := range strings.SplitSeq(rel, string(os.PathSeparator)) {
		current = filepath.Join(current, part)
		fi, err := out.lstat(current)
		if os.IsNotExist(err) {
			if dirs == nil {
				return nil
			}
			// Commands run on a worker pool, so another extraction may win
			// the create. Not a failure, but the check below still needs
			// to see what landed.
			if err := dirs.mkdir(current, out.mkdir); err != nil && !os.IsExist(err) {
				return fmt.Errorf("failed to create directory for %q: %w", name, err)
			}
			fi, err = out.lstat(current)
		}
		if err != nil {
			return fmt.Errorf("failed to create directory for %q: %w", name, err)
		}
		// The entry is refused, whatever it is: what is a link here is a
		// component of the path it would be written through, not the entry.
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("illegal entry in zip: %q is written through a symlink", name)
		}
		// A file entry that took this component's name would only surface
		// later as the raw ENOTDIR off whatever tries to write below it.
		if !fi.IsDir() {
			return fmt.Errorf("illegal entry in zip: %q is written through a non-directory", name)
		}
	}

	return nil
}

// extractSymlink is the mirror of addSymlinkToZip.
func (out *extractionOutput) extractSymlink(f *zip.File, root, fpath string, dirs extractionDirs) error {
	// The first pass checked this parent before any link entry was written,
	// and a link entry ahead of this one may have swapped a directory on it
	// for a link since—one to ".." would carry this entry outside root.
	if err := out.mkdirAllInside(dirs, root, filepath.Dir(fpath), f.Name); err != nil {
		return err
	}

	rc, err := f.Open()
	if err != nil {
		return fmt.Errorf("failed to restore link %q: %w", f.Name, err)
	}
	body, err := io.ReadAll(io.LimitReader(out.reader(rc), maxSymlinkTarget+1))
	_ = rc.Close()
	if err != nil {
		return fmt.Errorf("failed to restore link %q: %w", f.Name, err)
	}
	if len(body) > maxSymlinkTarget {
		return fmt.Errorf("illegal link target in zip: %q exceeds %d bytes", f.Name, maxSymlinkTarget)
	}

	target := string(body)
	if hasControlBytes(target) {
		return fmt.Errorf("illegal link target in zip: %q -> %q", f.Name, target)
	}
	if !out.isValidLinkTarget(root, fpath, target) {
		return fmt.Errorf("illegal link target in zip: %q -> %q", f.Name, target)
	}

	if out.exclusive() {
		err = out.symlink(target, fpath)
		if symlinkUnsupported(err) {
			// A host without link privileges may report that before it
			// reports a name occupied since preflight.
			if _, statErr := out.lstat(fpath); statErr == nil {
				err = os.ErrExist
			} else if os.IsNotExist(statErr) {
				return errLinkSkipped
			} else {
				err = statErr
			}
		}
	} else {
		err = out.createSymlink(target, fpath)
	}
	if err != nil {
		return fmt.Errorf("failed to restore link %q: %w", f.Name, err)
	}
	return nil
}

// createSymlink puts a link to target at fpath, over whatever is already there.
// Commands run on a worker pool, so a second extraction can fill
// the path back in between them, and losing that race is not a failure.
func (out *extractionOutput) createSymlink(target, fpath string) error {
	for attempt := 0; ; attempt++ {
		if err := out.remove(fpath); err != nil && !os.IsNotExist(err) {
			return err
		}

		err := out.symlink(target, fpath)
		if err == nil || symlinkUnsupported(err) {
			return nil
		}
		if !os.IsExist(err) {
			return err
		}

		// Whoever won carries the same entry when the target matches, so
		// there is nothing left to write.
		if got, rerr := out.readlink(fpath); rerr == nil && got == target {
			return nil
		}
		if attempt == symlinkAttempts-1 {
			return err
		}
	}
}

// isValidLinkTarget reports whether a link at fpath may carry target. It walks
// the target component by component, following every link already on disk,
// because filepath.Join folds "a/link/.." down to "a" while the kernel follows
// the link first and lands somewhere else entirely. It starts from
// filepath.Dir(fpath), which the caller has just shown to be link-free.
func (out *extractionOutput) isValidLinkTarget(root, fpath, target string) bool {
	if target == "" || isAbsTarget(target) {
		return false
	}

	current := filepath.Dir(fpath)
	parts := strings.Split(filepath.ToSlash(target), "/")
	hops, visited := 0, 0
	for len(parts) > 0 {
		visited++
		if visited > maxLinkWalk {
			return false
		}

		part := parts[0]
		parts = parts[1:]

		switch part {
		case "", ".":
			continue
		case "..":
			current = filepath.Join(current, "..")
		default:
			next := filepath.Join(current, part)
			if fi, err := out.lstat(next); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				hops++
				if hops > maxLinkResolution {
					// Past the kernel's own bound nothing resolves this
					// link—ELOOP for whoever tries—so a cycle or a chain this
					// deep carries nobody anywhere, outside included.
					return true
				}
				link, err := out.readlink(next)
				// An absolute link is refused rather than followed: only a link
				// the extraction did not write can be one, and reasoning about
				// where it lands is not worth the archive.
				if err == nil && !isAbsTarget(link) {
					parts = append(strings.Split(filepath.ToSlash(link), "/"), parts...)
					continue
				}
				// Swept between the two calls by a concurrent extraction:
				// gone, it is no longer a link on the way.
				if !os.IsNotExist(err) {
					return false
				}
			}
			current = next
		}

		if !isInside(root, current) {
			return false
		}
	}

	return true
}

// isAbsTarget reports whether a link target is absolute. Zip entries carry
// slash-separated paths whatever wrote them, so a leading slash counts even
// where filepath.IsAbs alone would miss it.
func isAbsTarget(target string) bool {
	return strings.HasPrefix(filepath.ToSlash(target), "/") || filepath.IsAbs(target)
}

func (out *extractionOutput) openOutput(path string, mode os.FileMode) (*os.File, error) {
	if out.exclusive() {
		return out.openFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, mode)
	}
	// Replacement clears an existing link without writing through it.
	if fi, err := out.lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if err := out.remove(path); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	if out.transferExtraction == nil {
		return createFile(path, mode)
	}
	f, err := out.openFile(path, os.O_WRONLY|os.O_CREATE|noFollow, mode)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && os.SameFile(info, out.source) {
		err = errors.New("ZIP entry names the source archive")
	}
	if err == nil {
		err = f.Truncate(0)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// extractFile is the mirror of addFileToZip.
func (out *extractionOutput) extractFile(ctx context.Context, f *zip.File, fpath string, progress func(int)) error {
	// Perm only: extraction runs as root on a normal install, so setuid, setgid
	// or sticky off an entry would land on a root-owned file. newZipEntry drops
	// the same bits on the way in.
	mode := f.Mode().Perm()
	if mode == 0 {
		// Zero is an entry that carried no mode: a Unix header left empty, or
		// a creator archive/zip does not decode. Use the 0666 it gives a FAT
		// entry; umask still applies.
		mode = 0666
	}
	outFile, err := out.openOutput(fpath, mode)
	if err != nil {
		return err
	}

	rc, err := f.Open()
	if err != nil {
		_ = outFile.Close()
		return err
	}

	_, err = io.Copy(transferio.Writer(ctx, outFile, progress), out.reader(rc))
	_ = rc.Close()
	_ = outFile.Close()

	if progress != nil {
		progress(0)
	}
	return err
}
