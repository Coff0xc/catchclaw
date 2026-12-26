package workbench

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
)

const maxRecoveryDB = 128 << 20

func sameRecoveryFile(before, after os.FileInfo) bool {
	return os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

func (s recoverySource) sourceInfo(name string) (os.FileInfo, error) {
	dirInfo, err := os.Lstat(s.Source)
	if err != nil || !dirInfo.IsDir() {
		return nil, errRecoveryInput
	}
	directory, err := os.Open(s.Source)
	if err != nil {
		return nil, errRecoveryInput
	}
	defer directory.Close()
	opened, err := directory.Stat()
	if err != nil || !os.SameFile(dirInfo, opened) {
		return nil, errRecoveryInput
	}
	entries, err := directory.ReadDir(2)
	if err != nil || len(entries) != 1 || entries[0].Name() != name || !entries[0].Type().IsRegular() {
		return nil, errRecoveryInput
	}
	info, err := os.Lstat(filepath.Join(s.Source, name))
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxRecoveryDB || name == recoveryFile && info.Size() > maxRecoveryBytes {
		return nil, errRecoveryInput
	}
	for _, other := range []string{s.Access, s.TokenFile} {
		auth, err := os.Lstat(other)
		if err != nil || os.SameFile(info, auth) {
			return nil, errRecoveryInput
		}
	}
	return info, nil
}

func (r recoveryRequest) freshTarget() bool {
	if _, err := os.Lstat(r.Target); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	parent, err := os.Lstat(filepath.Dir(r.Target))
	if err != nil || !parent.IsDir() || !filepath.IsLocal(filepath.Base(r.Target)) {
		return false
	}
	src, err := os.Lstat(r.Source)
	return err == nil && src.IsDir() && !os.SameFile(src, parent)
}

func readRecoveryFile(path string, before os.FileInfo, maximum int64) ([]byte, error) {
	if !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > maximum {
		return nil, errRecoveryInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errRecoveryInvalid
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !sameRecoveryFile(before, current) {
		return nil, errRecoveryInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, before.Size()+1))
	if err != nil || int64(len(b)) != before.Size() {
		return nil, errRecoveryInvalid
	}
	after, err := os.Lstat(path)
	if err != nil || !sameRecoveryFile(before, after) {
		return nil, errRecoveryInvalid
	}
	return b, nil
}

func writeRecoveryFile(path string, raw []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errRecoveryWrite
	}
	_, err = f.Write(raw)
	if errors.Join(err, f.Sync(), f.Close()) != nil {
		return errRecoveryWrite
	}
	info, err := os.Lstat(path)
	if err != nil {
		return errRecoveryWrite
	}
	check, err := readRecoveryFile(path, info, maxRecoveryBytes)
	if err != nil || !bytes.Equal(raw, check) {
		return errRecoveryWrite
	}
	return nil
}

// Publish one verified file only. Mkdir refuses even an empty existing target.
// Link refuses replacement, and leaves no partially written destination file.
func publishRecovery(stage, target, name string, guard recoveryGuard) error {
	if err := os.Mkdir(target, 0700); err != nil {
		return errRecoveryWrite
	}
	if err := guard.ready(); err != nil {
		_ = os.Remove(target)
		return err
	}
	if err := os.Link(filepath.Join(stage, name), filepath.Join(target, name)); err != nil {
		_ = os.Remove(target)
		return errRecoveryWrite
	}
	return nil
}
