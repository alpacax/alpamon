package utils

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

const (
	maxTransferZipEntries = 1_000_000
	maxTransferZipBytes   = 50 << 30
)

var errExpandedSize = errors.New("ZIP expanded size exceeds the extraction limit")

// A transfer shares one budget across all regular files and deferred links.
// Standalone archive readers have no transfer policy.
type transferExtraction struct {
	source    os.FileInfo
	remaining uint64
	overwrite bool
}

type budgetReader struct {
	reader    io.Reader
	remaining *uint64
}

func (r budgetReader) Read(p []byte) (int, error) {
	if uint64(len(p)) > *r.remaining {
		p = p[:*r.remaining+1]
	}
	n, err := r.reader.Read(p)
	if uint64(n) > *r.remaining {
		n = int(*r.remaining)
		err = errExpandedSize
	}
	*r.remaining -= uint64(n)
	return n, err
}

func (x *transferExtraction) exclusive() bool {
	return x != nil && !x.overwrite
}

func (x *transferExtraction) reader(rc io.Reader) io.Reader {
	if x == nil {
		return rc
	}
	return budgetReader{rc, &x.remaining}
}

type zipDirectory struct {
	entries, offset, length, end uint64
}

// archive/zip can read more headers than the end record declares. Check both
// counts before NewReader allocates the directory, then check its result too.
func zipEntriesExceed(r io.ReaderAt, size int64, limit uint64) bool {
	dir := readZipDirectory(r, size)
	if dir.entries > limit {
		return true
	}
	if dir.end == 0 || dir.length > dir.end {
		return false
	}
	// Like archive/zip, account for a prefix before the ZIP. With a positive
	// prefix it may also accept a directory at the unadjusted offset.
	start := dir.end - dir.length
	if dir.offset < start && zipHeadersExceed(r, size, int64(dir.offset), limit) {
		return true
	}
	return zipHeadersExceed(r, size, int64(start), limit)
}

func zipHeadersExceed(r io.ReaderAt, size, start int64, limit uint64) bool {
	// Bound reads by the file, since archive/zip also reads beyond the
	// declared directory length. Leave malformed records to its parser.
	input := bufio.NewReaderSize(io.NewSectionReader(r, start, size-start), 64<<10)
	var header [46]byte
	for {
		if _, err := io.ReadFull(input, header[:]); err != nil || binary.LittleEndian.Uint32(header[:]) != 0x02014b50 {
			return false
		}
		le := binary.LittleEndian
		// File name, extra field and comment lengths are independent uint16s.
		skip := int(le.Uint16(header[28:])) + int(le.Uint16(header[30:])) + int(le.Uint16(header[32:]))
		if _, err := input.Discard(skip); err != nil {
			return false
		}
		if limit == 0 {
			return true
		}
		limit--
	}
}

func readZipDirectory(r io.ReaderAt, size int64) zipDirectory {
	const (
		endLen     = 22
		locatorLen = 20
		zip64Len   = 56
	)
	if size < endLen {
		return zipDirectory{}
	}
	// Match archive/zip's search window, including a full 16-bit comment.
	tail := make([]byte, min(size, 65*1024))
	start := size - int64(len(tail))
	if _, err := r.ReadAt(tail, start); err != nil {
		return zipDirectory{}
	}
	i := bytes.LastIndex(tail[:len(tail)-endLen+4], []byte("PK\x05\x06"))
	if i < 0 {
		return zipDirectory{}
	}
	end := tail[i:]
	le := binary.LittleEndian
	if int(le.Uint16(end[20:])) > len(end)-endLen {
		return zipDirectory{}
	}
	dir := zipDirectory{
		entries: uint64(le.Uint16(end[10:])),
		length:  uint64(le.Uint32(end[12:])),
		offset:  uint64(le.Uint32(end[16:])),
		end:     uint64(start + int64(i)),
	}
	if dir.entries != 0xffff && dir.length != 0xffffffff && dir.offset != 0xffffffff {
		return dir
	}

	// A ZIP64 locator immediately precedes the ordinary end record.
	offset := start + int64(i) - locatorLen
	if offset < 0 {
		return dir
	}
	var loc [locatorLen]byte
	if _, err := r.ReadAt(loc[:], offset); err != nil || string(loc[:4]) != "PK\x06\x07" ||
		le.Uint32(loc[4:]) != 0 || le.Uint32(loc[16:]) != 1 {
		return dir
	}
	// Follow the locator anywhere in the file, just as archive/zip does.
	pos := le.Uint64(loc[8:])
	// archive/zip treats a negative signed locator as absent and can still
	// read an ordinary directory when its length fits before the end record.
	if pos > math.MaxInt64 && dir.length <= dir.end {
		return dir
	}
	if size < zip64Len || pos > uint64(size-zip64Len) {
		return zipDirectory{}
	}
	var record [zip64Len]byte
	if _, err := r.ReadAt(record[:], int64(pos)); err != nil || string(record[:4]) != "PK\x06\x06" {
		return zipDirectory{}
	}
	return zipDirectory{
		entries: le.Uint64(record[32:]),
		length:  le.Uint64(record[40:]),
		offset:  le.Uint64(record[48:]),
		end:     pos,
	}
}

func checkZipLimits(ctx context.Context, files []*zip.File, entries int, size, free uint64) error {
	if len(files) > entries {
		return fmt.Errorf("ZIP exceeds the limit of %d entries", entries)
	}
	remaining := size
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f.UncompressedSize64 > remaining {
			return errExpandedSize
		}
		remaining -= f.UncompressedSize64
	}
	if size-remaining > free {
		return errors.New("insufficient free space for ZIP extraction")
	}
	return nil
}

func validWindowsZipName(name string) bool {
	// Windows ZIP writers use both separators and may prefix entries with
	// "./". Check each component before filepath.Clean can hide a parent.
	name = strings.ReplaceAll(name, `\`, "/")
	return validWindowsComponents(strings.TrimSuffix(name, "/"), true)
}

func prepareWindowsMember(f *zip.File) bool {
	if !validWindowsZipName(f.Name) {
		return false
	}
	// archive/zip recognizes a trailing slash as a directory marker.
	if strings.HasSuffix(f.Name, `\`) {
		if f.UncompressedSize64 != 0 {
			return false
		}
		f.Name = strings.TrimSuffix(f.Name, `\`) + "/"
	}
	return true
}

func (x *transferExtraction) preflight(ctx context.Context, r *zip.Reader, root string) error {
	// The worker normally extracts beside the archive. If the caller supplies
	// a new directory, check its volume before making the directory.
	dir := root
	for {
		_, err := os.Stat(dir)
		if err == nil {
			break
		}
		if !os.IsNotExist(err) || filepath.Dir(dir) == dir {
			return err
		}
		dir = filepath.Dir(dir)
	}
	free, err := transferio.AvailableSpace(dir)
	if err != nil {
		return fmt.Errorf("check free space for ZIP extraction: %w", err)
	}
	if err := checkZipLimits(ctx, r.File, maxTransferZipEntries, x.remaining, free); err != nil {
		return err
	}

	var names zipNamePolicy
	if x.exclusive() {
		names = zipVolumeNames(dir)
	}
	return x.checkMembers(ctx, r, root, names)
}

type zipNamePolicy struct {
	foldCase  bool
	normalize bool
}

var zipCaseFolder = cases.Fold()

// Use the volume's comparison rules only for the index. Keep the original
// spelling for filesystem operations and error messages.
func (p zipNamePolicy) key(name string) string {
	key := filepath.Clean(name)
	if p.normalize {
		key = norm.NFD.String(key)
		if p.foldCase {
			key = norm.NFD.String(zipCaseFolder.String(key))
		}
	} else if p.foldCase {
		key = strings.ToUpper(key)
	}
	return key
}

func (x *transferExtraction) checkMembers(ctx context.Context, r *zip.Reader, root string, names zipNamePolicy) error {
	// Lstat cannot see collisions between entries in the same ZIP.
	var members map[string]int
	if x.exclusive() {
		members = make(map[string]int, len(r.File))
	}
	host := localOutput(x)
	for index, f := range r.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if runtime.GOOS == "windows" && !prepareWindowsMember(f) {
			return fmt.Errorf("illegal file path in zip: %q", f.Name)
		}
		path, err := zipEntryPath(root, f)
		if err != nil {
			return err
		}
		if path == root {
			continue
		}
		if x.exclusive() {
			key := names.key(f.Name)
			if prev, ok := members[key]; ok && (!r.File[prev].FileInfo().IsDir() || !f.FileInfo().IsDir()) {
				return fmt.Errorf("duplicate ZIP entry %q: %w", f.Name, os.ErrExist)
			}
			members[key] = index
		}
		if err := host.mkdirAllInside(nil, root, filepath.Dir(path), f.Name); err != nil {
			return err
		}
		fi, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if os.SameFile(fi, x.source) {
			return fmt.Errorf("ZIP entry %q names the source archive", f.Name)
		}
		if x.exclusive() && (!fi.IsDir() || !f.FileInfo().IsDir()) {
			return fmt.Errorf("ZIP entry %q already exists: %w", f.Name, os.ErrExist)
		}
	}
	// A file can also claim a directory implied by another member. Check
	// after indexing all names so the order of the two entries cannot matter.
	for name := range members {
		if err := ctx.Err(); err != nil {
			return err
		}
		for i := 0; i < len(name); i++ {
			if name[i] == os.PathSeparator {
				if parent, ok := members[name[:i]]; ok && !r.File[parent].FileInfo().IsDir() {
					return fmt.Errorf("duplicate ZIP entry %q: %w", r.File[parent].Name, os.ErrExist)
				}
			}
		}
	}
	return nil
}
