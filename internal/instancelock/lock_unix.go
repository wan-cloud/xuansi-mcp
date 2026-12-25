//go:build !windows

package instancelock

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// ownerUID reports the uid a lock file must belong to. Production resolves
// it to the effective uid; the unix-only test file overrides it as a seam.
var ownerUID = os.Geteuid

// FileID is a file's unix identity: device and inode numbers. It is
// comparable, and zero when unset.
type FileID struct {
	dev uint64
	ino uint64
}

// IsZero reports whether id is the unset identity.
func (id FileID) IsZero() bool { return id.dev == 0 && id.ino == 0 }

// SameFileID reports whether two identities name the same file.
func SameFileID(a, b FileID) bool { return a == b }

// IsGone reports whether err is a "the path is not there" error, by raw
// errno: ENOENT or ENOTDIR. ENOTDIR is deliberately not part of the
// fs.ErrNotExist mapping, so errors.Is alone cannot decide this.
func IsGone(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == unix.ENOENT || errno == unix.ENOTDIR)
}

// PathID reports the identity of the file a path leads to (following
// symlinks); it also works for a live unix socket name.
func PathID(path string) (FileID, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return FileID{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return FileID{}, fmt.Errorf("cannot identify %s: unexpected stat type %T", path, fi.Sys())
	}
	return FileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, nil
}

// lockFile is the platform state of a taken lock: the descriptor plus the
// identity observed when the lock was taken.
type lockFile struct {
	fd int
	id FileID
}

// writeAt writes the whole buffer at off (byte 0 is never written to: the
// holder record starts at offset 1).
func (f lockFile) writeAt(b []byte, off int64) error {
	n, err := unix.Pwrite(f.fd, b, off)
	if err != nil {
		return err
	}
	if n != len(b) {
		return fmt.Errorf("short write: %d of %d bytes", n, len(b))
	}
	return nil
}

func (f lockFile) unlock() error {
	return unix.Flock(f.fd, unix.LOCK_UN)
}

func (f lockFile) close() error {
	return unix.Close(f.fd)
}

// readFileRange opens path read-only (never creating it) and reads len(b)
// bytes at off; bytes past a short read stay NUL.
func readFileRange(path string, off int64, n int) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	b := make([]byte, n)
	if _, err := unix.Pread(fd, b, off); err != nil {
		return nil, err
	}
	return b, nil
}

// openLocked opens the lock file and takes a non-blocking exclusive lock on
// it. create selects the create-and-write form; without it the file is
// opened read-only and a missing path is reported as ErrNoLockFile. On
// success the file has been verified to be a regular file owned by
// ownerUID(); if not, the error says so and nothing is left behind.
func openLocked(path string, create bool) (lockFile, error) {
	fd, err := openLockFD(path, create, create)
	if err != nil {
		return lockFile{}, err
	}
	err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	if err != nil && !create && err == unix.EBADF {
		// Some systems may refuse flock on a read-only descriptor; retry
		// on a writable one. The read-only paths never write anything.
		_ = unix.Close(fd)
		if fd, err = openLockFD(path, true, false); err != nil {
			return lockFile{}, err
		}
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		held := err == unix.EWOULDBLOCK
		_ = unix.Close(fd)
		if held {
			return lockFile{}, fmt.Errorf("%w: %s", ErrHeld, path)
		}
		return lockFile{}, unusableLock(path, err)
	}
	return verifyLockFile(path, fd)
}

// openLockFD opens the lock file: write+create, write, or read-only. An
// open failure is classified by what os.Lstat sees at the path.
func openLockFD(path string, write, create bool) (int, error) {
	flags := unix.O_CLOEXEC | unix.O_NOFOLLOW
	if write {
		flags |= unix.O_RDWR
		if create {
			flags |= unix.O_CREAT
		}
	} else {
		flags |= unix.O_RDONLY
	}
	fd, err := unix.Open(path, flags, 0o600)
	if err != nil {
		if !create && (err == unix.ENOENT || err == unix.ENOTDIR) {
			return -1, fmt.Errorf("%w: %s", ErrNoLockFile, path)
		}
		return -1, classifyOpenError(path, err)
	}
	return fd, nil
}

// classifyOpenError turns an open failure into an ErrUnusable error whose
// sentence matches what os.Lstat sees at the path: a directory, a symbolic
// link (O_NOFOLLOW refuses to follow one), someone else's regular file, or
// the plain "cannot open" fallback.
func classifyOpenError(path string, openErr error) error {
	fi, err := os.Lstat(path)
	if err == nil {
		switch {
		case fi.IsDir():
			return unusableDirectory(path)
		case fi.Mode()&os.ModeSymlink != 0:
			return unusableSymlink(path)
		case fi.Mode().IsRegular():
			if uid, ok := lstatUID(fi); ok && uid != ownerUID() {
				return unusableOwner(path, uid)
			}
		}
	}
	return unusableOpen(path, openErr)
}

func lstatUID(fi os.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// verifyLockFile checks the freshly locked file by fstat: it must be a
// regular file owned by ownerUID(). On failure the lock is dropped and the
// descriptor closed, leaving nothing behind.
func verifyLockFile(path string, fd int) (lockFile, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return lockFile{}, fmt.Errorf("%w: cannot inspect %s: %v", ErrUnusable, path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		dropLock(fd)
		return lockFile{}, unusableNotRegular(path)
	}
	if uint32(st.Uid) != uint32(ownerUID()) {
		dropLock(fd)
		return lockFile{}, unusableOwner(path, int(st.Uid))
	}
	return lockFile{fd: fd, id: FileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}}, nil
}

// dropLock unlocks and closes a descriptor whose file failed verification.
func dropLock(fd int) {
	_ = unix.Flock(fd, unix.LOCK_UN)
	_ = unix.Close(fd)
}
