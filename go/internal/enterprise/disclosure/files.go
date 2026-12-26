package disclosure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var errMaterial = errors.New("invalid local material")

const controlLimit = 64 << 10

func document(raw []byte, dst any) bool {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return false
	}
	a, err := evidence.HashJSON(raw)
	b, err2 := evidence.HashValue(dst)
	return err == nil && err2 == nil && a == b
}

func local(name string) (string, error) {
	if name == "" || strings.HasPrefix(name, "//") || strings.HasPrefix(name, `\\`) || strings.Contains(name, "://") {
		return "", errMaterial
	}
	full, err := filepath.Abs(name)
	if err != nil || strings.HasPrefix(full, `\\`) || strings.Contains(strings.TrimPrefix(full, filepath.VolumeName(full)), ":") {
		return "", errMaterial
	}
	return full, nil
}

// The candidate, independent controls and output must be separate.
func inside(parent, path string) bool {
	rel, err := filepath.Rel(parent, path)
	return err == nil && (rel == "." || filepath.IsLocal(rel))
}

func directory(full string) (*os.Root, error) {
	var original os.FileInfo
	for d := full; ; d = filepath.Dir(d) {
		info, err := os.Lstat(d)
		if err != nil || !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil, errMaterial
		}
		if d == full {
			original = info
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	root, err := os.OpenRoot(full)
	if err != nil {
		return nil, errMaterial
	}
	info, err := root.Stat(".")
	if err != nil || !os.SameFile(original, info) {
		_ = root.Close()
		return nil, errMaterial
	}
	return root, nil
}

func member(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil, errMaterial
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, errMaterial
	}
	defer f.Close()
	open, err := f.Stat()
	if err != nil || !os.SameFile(info, open) {
		return nil, errMaterial
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, errMaterial
	}
	last, err := root.Lstat(name)
	if err != nil || !os.SameFile(info, last) || !info.ModTime().Equal(last.ModTime()) {
		return nil, errMaterial
	}
	return data, nil
}

func control(path, archive string, dst any) bool {
	full, err := local(path)
	if err != nil || inside(archive, full) {
		return false
	}
	root, err := directory(filepath.Dir(full))
	if err != nil {
		return false
	}
	defer root.Close()
	raw, err := member(root, filepath.Base(full), controlLimit)
	return err == nil && document(raw, dst)
}

// Files are kept in memory until every byte and the independent grant
// have been checked. The minimum projection never stages an original.
type files map[string][]byte

func readFiles(dir string, names []string) (files, error) {
	root, err := directory(dir)
	if err != nil {
		return nil, errMaterial
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return nil, errMaterial
	}
	defer d.Close()
	entries, err := d.Readdirnames(len(names) + 1)
	if err != nil || len(entries) != len(names) {
		return nil, errMaterial
	}
	allowed := map[string]int64{"manifest.json": controlLimit, "profile.json": 16 << 20, "evidence.json": evidence.MaxBundleBytes, "semantics.json": 256 << 10, "summary.json": controlLimit}
	out := files{}
	for _, name := range names {
		if !slices.Contains(entries, name) {
			return nil, errMaterial
		}
		data, e := member(root, name, allowed[name])
		if e != nil {
			return nil, errMaterial
		}
		out[name] = data
	}
	return out, nil
}

func (f files) digest(ref string) (string, error) {
	hashes := map[string]string{}
	for name, data := range f {
		hashes[name] = evidence.HashBytes(data)
	}
	return evidence.HashValue(struct {
		Scope string            `json:"scope_digest"`
		Files map[string]string `json:"files"`
	}{ref, hashes})
}

func writeMember(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// No staging area holds incoming material. Use only the approved bytes,
// publish the original manifest last, and on a write error remove only
// the members this operation created in its own new private directory.
func publish(ctx context.Context, path string, copyFiles files, write func(io.Writer, []byte) error) (reason string) {
	parent, err := directory(filepath.Dir(path))
	if err != nil {
		return "output_unavailable"
	}
	defer parent.Close()
	name := filepath.Base(path)
	if err = parent.Mkdir(name, 0700); err != nil {
		return "output_unavailable"
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		if parent.Remove(name) != nil {
			return "cleanup_failed"
		}
		return "output_unavailable"
	}
	created := []string{}
	defer func() {
		if reason != "" {
			for _, file := range created {
				if err := root.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
					reason = "cleanup_failed"
				}
			}
		}
		_ = root.Close()
		if reason != "" && parent.Remove(name) != nil {
			reason = "cleanup_failed"
		}
	}()
	for _, file := range []string{"summary.json", "profile.json", "evidence.json", "semantics.json", "manifest.json"} {
		data, exists := copyFiles[file]
		if !exists {
			continue
		}
		if ctx.Err() != nil {
			return "interrupted"
		}
		f, err := root.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return "output_unavailable"
		}
		created = append(created, file)
		err = write(f, data)
		end := f.Close()
		if err != nil || end != nil {
			return "output_unavailable"
		}
		observed, err := member(root, file, int64(len(data)))
		if err != nil || !bytes.Equal(observed, data) {
			return "output_unavailable"
		}
	}
	if ctx.Err() != nil {
		return "interrupted"
	}
	return ""
}
