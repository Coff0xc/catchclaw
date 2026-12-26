package workbench

import (
	"fmt"
	"os"
	"syscall"
)

// Deny sharing for the lifetime of this read-only handle. In particular,
// do not use bbolt's normal read/write open: on Windows it can truncate
// the source to the mmap size even when no writes are requested.
func openRecoverySource(name string) (*os.File, error) {
	path, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	handle, err := syscall.CreateFile(path, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(handle), name)
	if f == nil {
		_ = syscall.CloseHandle(handle)
		return nil, errRecoveryInvalid
	}
	return f, nil
}

func lockRecoverySource(*os.File) error { return nil }

// Match the stable parts of a local file handle. Directory mtimes change
// when the private staging folder is created or removed.
func recoveryFileID(f *os.File) (string, error) {
	var info syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info) != nil {
		return "", errRecoveryInput
	}
	return fmt.Sprintf("%d/%d/%d", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), nil
}
