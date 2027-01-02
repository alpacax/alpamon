package utils

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	logName   = "alpamon.log"
	logBackup = logName + ".1"
	logLimit  = 20 << 20
	logGrace  = 1 << 20
	logSDDL   = protectedDirSDDL + "S:(ML;;NW;;;HI)"
)

// ServiceLog keeps a directory open across rotations. SCM can briefly
// overlap two processes, so only Windows decides where to append.
type ServiceLog struct {
	mu        sync.Mutex
	root      *os.Root
	dir, file *os.File
	retry     time.Time
	closed    bool
	rename    func(string, string) error
	write     func(*os.File, []byte) (int, error)
}

// NewServiceLog returns a best-effort writer even when the log is unavailable.
func NewServiceLog() *ServiceLog {
	w := &ServiceLog{write: (*os.File).Write}
	// A separate directory can fail its checks before the walk reaches log.
	// The full startup check still runs before processing upgrade state.
	w.open(SecureConfigDir() == nil)
	return w
}

func (w *ServiceLog) open(aclApplied bool) {
	if w.openDir(aclApplied) == nil && w.checkEntry(logBackup) && w.checkEntry(logName) {
		w.file, _ = w.openFile(logName, windows.GENERIC_READ|windows.FILE_APPEND_DATA, windows.FILE_OPEN_IF)
	}
	if w.file == nil {
		_ = w.release()
	}
}

func (w *ServiceLog) openDir(aclApplied bool) error {
	path := LogDir()
	err := os.Mkdir(path, 0700)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err == nil || !aclApplied {
		_ = restrictTreeACL(path)
	}
	// Root.Lstat records the file ID from a handle. A path-based Lstat
	// can defer that lookup until SameFile, after the open.
	parent, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	before, err := parent.Lstat(filepath.Base(path))
	if err != nil || !before.IsDir() {
		return os.ErrInvalid
	}
	root, err := parent.OpenRoot(filepath.Base(path))
	if err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return errors.Join(err, root.Close())
	}
	info, err := dir.Stat()
	if err != nil || !os.SameFile(before, info) || logAccess(dir, true) != nil {
		return errors.Join(os.ErrPermission, err, dir.Close(), root.Close())
	}
	w.root, w.dir, w.rename = root, dir, root.Rename
	return nil
}

func (w *ServiceLog) checkEntry(name string) bool {
	info, err := w.root.Lstat(name)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	if info.Mode().IsRegular() {
		f, err := w.openFile(name, 0, windows.FILE_OPEN)
		if err == nil {
			return f.Close() == nil
		}
		if !errors.Is(err, errLogAccess) {
			return false
		}
	}
	return w.root.Remove(name) == nil
}

func (w *ServiceLog) openFile(name string, access, disposition uint32) (*os.File, error) {
	text, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attr := windows.OBJECT_ATTRIBUTES{
		RootDirectory: windows.Handle(w.dir.Fd()), ObjectName: text,
		Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	attr.Length = uint32(unsafe.Sizeof(attr))
	if disposition == windows.FILE_OPEN_IF {
		attr.SecurityDescriptor, err = windows.SecurityDescriptorFromString(logSDDL)
		if err != nil {
			return nil, err
		}
	}
	var h windows.Handle
	err = windows.NtCreateFile(&h, access|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		&attr, &windows.IO_STATUS_BLOCK{}, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, disposition,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), name)
	if err := logAccess(f, false); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func (w *ServiceLog) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	if w.closed || w.file == nil && time.Now().Before(w.retry) {
		return n, nil
	}
	if n > logLimit {
		p = append(p[:logLimit-1:logLimit-1], '\n')
	}
	for range 3 { // A replacement can itself need rotation before this write.
		if w.file == nil {
			w.open(false)
			if w.file == nil {
				break
			}
		}
		err := w.prepare(int64(len(p)))
		if err == errReopen {
			_ = w.release()
			continue
		}
		if err == nil {
			_, err = w.write(w.file, p)
		}
		if err != nil {
			_ = w.release()
		}
		break
	}
	return n, nil
}

var errReopen = errors.New("service log changed")

func (w *ServiceLog) prepare(size int64) error {
	info, err := w.file.Stat()
	if err != nil {
		return errReopen
	}
	// Serialize rotation only. The locked byte is 4 GiB from the start,
	// so another process can still append while we rotate.
	if info.Size()+size > logLimit {
		h := windows.Handle(w.file.Fd())
		pos := windows.Overlapped{OffsetHigh: 1}
		err = windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &pos)
		if err == nil {
			defer func() { _ = windows.UnlockFileEx(h, 0, 1, 0, &pos) }()
		} else if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return err
		}
	}
	named, lookupErr := w.root.Lstat(logName)
	if lookupErr != nil || !os.SameFile(info, named) {
		return errReopen
	}
	if err != nil || info.Size()+size <= logLimit || named.Size()+size <= logLimit {
		return nil
	}
	if w.rename(logName, logBackup) == nil {
		return errReopen
	}
	if named.Size()+size < logLimit+logGrace {
		return nil
	}
	f, err := w.openFile(logName, windows.FILE_WRITE_DATA, windows.FILE_OPEN)
	if err != nil {
		return err
	}
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return errors.Join(os.ErrInvalid, err, f.Close())
	}
	return errors.Join(f.Truncate(0), f.Close())
}

func (w *ServiceLog) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return w.release()
}

func (w *ServiceLog) release() error {
	w.retry = time.Now().Add(5 * time.Second)
	var err error
	if w.file != nil {
		err = w.file.Close()
	}
	if w.root != nil {
		err = errors.Join(err, w.dir.Close(), w.root.Close())
	}
	w.file, w.dir, w.root = nil, nil, nil
	return err
}

var errLogAccess = errors.New("unexpected service log permissions or file type")

func logAccess(f *os.File, dir bool) error {
	h := windows.Handle(f.Fd())
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir || (!dir && info.NumberOfLinks != 1) {
		return errLogAccess
	}
	flags := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION)
	if !dir {
		flags |= windows.LABEL_SECURITY_INFORMATION
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, flags)
	if err != nil || sd == nil {
		return os.ErrPermission
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return errLogAccess
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errLogAccess
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 2 {
		return errLogAccess
	}
	const fullControl = 0x1f01ff
	for i, sid := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, uint32(i), &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			ace.Header.AceFlags & ^uint8(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) != 0 ||
			ace.Mask != fullControl || !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).IsWellKnown(sid) {
			return errLogAccess
		}
	}
	if dir {
		return nil
	}
	label, _, err := sd.SACL()
	if err != nil || label == nil || label.AceCount != 1 {
		return errLogAccess
	}
	const mandatoryLabelACE = 0x11
	const noWriteUp = 1
	var ace *windows.ACCESS_ALLOWED_ACE
	if windows.GetAce(label, 0, &ace) != nil || ace.Header.AceType != mandatoryLabelACE || ace.Mask != noWriteUp ||
		!(*windows.SID)(unsafe.Pointer(&ace.SidStart)).IsWellKnown(windows.WinHighLabelSid) {
		return errLogAccess
	}
	return nil
}
