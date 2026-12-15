//go:build !(darwin || linux || freebsd || netbsd || openbsd || dragonfly || windows)

package auth

import "os"

// Platforms without file locks rely on the atomic rename alone.
func tryLockFile(*os.File) (bool, error) {
	return true, nil
}

func unlockFile(*os.File) error {
	return nil
}
