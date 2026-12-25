//go:build windows

package instancelock

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// FileID is a file's Windows identity: the volume serial number plus the
// 64-bit file index. It is comparable, and zero when unset.
type FileID struct {
	vol uint32
	idx uint64
}

// IsZero reports whether id is the unset identity.
func (id FileID) IsZero() bool { return id.vol == 0 && id.idx == 0 }

// SameFileID reports whether two identities name the same file.
func SameFileID(a, b FileID) bool { return a == b }

// IsGone reports whether err is a "the path is not there" error, by raw
// errno: ERROR_FILE_NOT_FOUND or ERROR_PATH_NOT_FOUND.
func IsGone(err error) bool {
	var errno windows.Errno
	return errors.As(err, &errno) && (errno == windows.ERROR_FILE_NOT_FOUND || errno == windows.ERROR_PATH_NOT_FOUND)
}

// PathID reports the identity of the file a path leads to. It opens with
// backup semantics and without following reparse points, so a live socket
// name can be identified too.
func PathID(path string) (FileID, error) {
	h, err := openForIdentity(path)
	if err != nil {
		return FileID{}, err
	}
	defer windows.CloseHandle(h)
	id, _, err := fileInfo(h)
	return id, err
}

// openForIdentity opens an existing path just to read its identity.
func openForIdentity(path string) (windows.Handle, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p16, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// fileInfo reports the identity of an open handle plus its file
// attributes.
func fileInfo(h windows.Handle) (FileID, uint32, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return FileID{}, 0, err
	}
	id := FileID{vol: fi.VolumeSerialNumber, idx: uint64(fi.FileIndexHigh)<<32 | uint64(fi.FileIndexLow)}
	return id, fi.FileAttributes, nil
}

// lockFile is the platform state of a taken lock: the handle plus the
// identity observed when the lock was taken.
type lockFile struct {
	h  windows.Handle
	id FileID
}

// writeAt writes the whole buffer at off through an Overlapped offset (byte
// 0 is never written to: the holder record starts at offset 1).
func (f lockFile) writeAt(b []byte, off int64) error {
	var n uint32
	ov := windows.Overlapped{Offset: uint32(off), OffsetHigh: uint32(off >> 32)}
	if err := windows.WriteFile(f.h, b, &n, &ov); err != nil {
		return err
	}
	if int(n) != len(b) {
		return fmt.Errorf("short write: %d of %d bytes", n, len(b))
	}
	return nil
}

func (f lockFile) unlock() error {
	return windows.UnlockFileEx(f.h, 0, 1, 0, &windows.Overlapped{})
}

func (f lockFile) close() error {
	return windows.CloseHandle(f.h)
}

// readFileRange opens an existing path read-only (never creating it) and
// reads len(b) bytes at off; bytes past a short read stay NUL.
func readFileRange(path string, off int64, n int) ([]byte, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p16, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	b := make([]byte, n)
	var read uint32
	ov := windows.Overlapped{Offset: uint32(off), OffsetHigh: uint32(off >> 32)}
	if err := windows.ReadFile(h, b, &read, &ov); err != nil {
		return nil, err
	}
	return b, nil
}

// openLocked opens the lock file and takes a non-blocking exclusive lock on
// its first byte. create selects the create form; without it a missing file
// is reported as ErrNoLockFile. On success the file has been verified to be
// a regular file; if not, the error says so and nothing is left behind.
func openLocked(path string, create bool) (lockFile, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.IsDir() {
			return lockFile{}, unusableDirectory(path)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return lockFile{}, unusableSymlink(path)
		}
	}
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return lockFile{}, unusableOpen(path, err)
	}
	creation := uint32(windows.OPEN_EXISTING)
	if create {
		creation = windows.OPEN_ALWAYS
	}
	// A nil SecurityAttributes leaves the handle non-inheritable, so a
	// child process cannot keep the lock alive behind our back.
	h, err := windows.CreateFile(p16, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		creation, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		if !create && (err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND) {
			return lockFile{}, fmt.Errorf("%w: %s", ErrNoLockFile, path)
		}
		return lockFile{}, unusableOpen(path, err)
	}
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, &windows.Overlapped{}); err != nil {
		_ = windows.CloseHandle(h)
		if err == windows.ERROR_LOCK_VIOLATION {
			return lockFile{}, fmt.Errorf("%w: %s", ErrHeld, path)
		}
		return lockFile{}, unusableLock(path, err)
	}
	id, attrs, err := fileInfo(h)
	if err != nil {
		_ = windows.CloseHandle(h)
		return lockFile{}, fmt.Errorf("%w: cannot inspect %s: %v", ErrUnusable, path, err)
	}
	fileType, ftErr := windows.GetFileType(h)
	if attrs&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		ftErr != nil || fileType != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return lockFile{}, unusableNotRegular(path)
	}
	return lockFile{h: h, id: id}, nil
}
