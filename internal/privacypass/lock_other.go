//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly)

package privacypass

import "os"

// tryLock does nothing on systems without flock(2). There the bbolt file locks of the
// spent-nonce stores are the only guard against two Issuers on one key dir, and they come after
// the startup cleanup. The relay is built for Linux.
func tryLock(*os.File) error { return nil }
