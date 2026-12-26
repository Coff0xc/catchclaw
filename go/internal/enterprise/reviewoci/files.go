package reviewoci

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var errInvalid = errors.New("invalid local review input")

// Match the exact JSON representation so duplicate, unknown, aliased and
// ambiguous keys cannot be ignored at a trust boundary.
func document(data []byte, v any) bool {
	if !utf8.Valid(data) || !json.Valid(data) || bytes.Count(data, []byte("{"))+bytes.Count(data, []byte("[")) > 8192 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		return false
	}
	raw, err := evidence.HashJSON(data)
	parsed, e := evidence.HashValue(v)
	return err == nil && e == nil && raw == parsed
}

func local(name string) (string, bool) {
	if name == "" || strings.HasPrefix(name, `\\`) || strings.HasPrefix(name, "//") || strings.Contains(name, "://") {
		return "", false
	}
	full, err := filepath.Abs(name)
	return full, err == nil && !strings.HasPrefix(full, `\\`) && !strings.Contains(strings.TrimPrefix(full, filepath.VolumeName(full)), ":")
}

func separate(parent, path string) bool {
	if path == "" {
		return true
	}
	name, ok := local(path)
	if !ok {
		return false
	}
	rel, err := filepath.Rel(parent, name)
	return err == nil && rel != "." && !filepath.IsLocal(rel)
}

func root(path string) (*os.Root, error) {
	var first os.FileInfo
	for d := path; ; d = filepath.Dir(d) {
		info, err := os.Lstat(d)
		if err != nil || !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil, errInvalid
		}
		if d == path {
			first = info
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, errInvalid
	}
	if opened, e := r.Stat("."); e != nil || !os.SameFile(first, opened) {
		_ = r.Close()
		return nil, errInvalid
	}
	return r, nil
}

func subdir(base *os.Root, name string) (*os.Root, error) {
	first, err := base.Lstat(name)
	if err != nil || !first.IsDir() || first.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return nil, errInvalid
	}
	r, err := base.OpenRoot(name)
	if err != nil {
		return nil, errInvalid
	}
	if opened, e := r.Stat("."); e != nil || !os.SameFile(first, opened) {
		_ = r.Close()
		return nil, errInvalid
	}
	return r, nil
}

// Enforce descriptor size before reading, hash the original bytes before
// parsing, and never pass annotations, user paths or URLs to a blob opener.
func regular(r *os.Root, name string, limit, expected int64) ([]byte, error) {
	before, err := r.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > limit || expected > 0 && expected != before.Size() {
		return nil, errInvalid
	}
	f, err := r.Open(name)
	if err != nil {
		return nil, errInvalid
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) || before.Size() != opened.Size() {
		return nil, errInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, before.Size()+1))
	if err != nil || int64(len(data)) != before.Size() {
		return nil, errInvalid
	}
	after, err := r.Lstat(name)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, errInvalid
	}
	return data, nil
}

func approved(req Request) (Binding, string) {
	path, ok := local(req.Binding)
	if !ok || !separate(req.Layout, path) {
		return Binding{}, "binding_invalid"
	}
	parent, err := root(filepath.Dir(path))
	if err != nil {
		return Binding{}, "binding_invalid"
	}
	defer parent.Close()
	data, err := regular(parent, filepath.Base(path), 64<<10, 0)
	var b Binding
	if err != nil || !document(data, &b) {
		return Binding{}, "binding_invalid"
	}
	return b, b.status(req)
}

func blob(blobs *os.Root, d Descriptor, limit int64) ([]byte, error) {
	if !hash(d.Digest) || d.Size < 1 || d.Size > limit {
		return nil, errInvalid
	}
	data, err := regular(blobs, strings.TrimPrefix(d.Digest, evidence.HashPrefix), limit, d.Size)
	if err != nil || evidence.HashBytes(data) != d.Digest {
		return nil, errInvalid
	}
	return data, nil
}
