//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package workbench

import (
	"os"
	"syscall"
)

func openRecoverySource(name string) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := lockRecoverySource(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func lockRecoverySource(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
