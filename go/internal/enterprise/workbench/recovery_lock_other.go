//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package workbench

import "os"

// Refuse to weaken the offline lock on unsupported platforms.
func openRecoverySource(string) (*os.File, error) { return nil, errRecoveryInvalid }
func lockRecoverySource(*os.File) error           { return errRecoveryInvalid }
func recoveryFileID(*os.File) (string, error)     { return "", errRecoveryInvalid }
