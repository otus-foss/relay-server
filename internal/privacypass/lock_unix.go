//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package privacypass

import (
	"errors"
	"os"
	"syscall"
)

// tryLock takes an exclusive, non-blocking flock(2) on f. It returns errDirLocked when another
// open file description holds a lock on the file: another Issuer, in this process or another.
// The lock goes away when f is closed, also when the process dies.
func tryLock(f *os.File) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var lerr error
	if err := rc.Control(func(fd uintptr) {
		for {
			lerr = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB) //nolint:gosec // a file descriptor fits in int
			if !errors.Is(lerr, syscall.EINTR) {
				return
			}
		}
	}); err != nil {
		return err
	}
	if errors.Is(lerr, syscall.EWOULDBLOCK) {
		return errDirLocked
	}
	return lerr
}
