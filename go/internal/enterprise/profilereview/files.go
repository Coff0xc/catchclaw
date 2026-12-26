package profilereview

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

var errLocal = errors.New("regular local files required")

func localPath(name string) (string, error) {
	if name == "" || strings.HasPrefix(name, `\\`) || strings.HasPrefix(name, "//") || strings.Contains(name, "://") {
		return "", errLocal
	}
	path, err := filepath.Abs(name)
	if err != nil || strings.HasPrefix(path, `\\`) || strings.Contains(strings.TrimPrefix(path, filepath.VolumeName(path)), ":") {
		return "", errLocal
	}
	return path, nil
}

// Reject links in every ancestor, not only at a member's final name.
// All subsequent member opens stay relative to the pinned directory.
func openDirectory(path string) (*os.Root, error) {
	var original os.FileInfo
	for dir := path; ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil, errLocal
		}
		if dir == path {
			original = info
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(original, opened) {
		_ = root.Close()
		return nil, errLocal
	}
	return root, nil
}

func unchanged(before, after os.FileInfo) bool {
	return after != nil && after.Mode().IsRegular() && os.SameFile(before, after) &&
		before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

func member(root *os.Root, name string, limit int64) ([]byte, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > limit {
		return nil, errLocal
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, errLocal
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !unchanged(before, opened) {
		return nil, errLocal
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != before.Size() {
		return nil, errLocal
	}
	after, err := root.Lstat(name)
	if err != nil || !unchanged(before, after) {
		return nil, errLocal
	}
	return data, nil
}

func external(name, dir string, limit int64) ([]byte, error) {
	path, err := localPath(name)
	if err != nil {
		return nil, err
	}
	if dir != "" {
		rel, err := filepath.Rel(dir, path)
		if err == nil && (rel == "." || filepath.IsLocal(rel)) {
			return nil, errLocal
		}
	}
	root, err := openDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return member(root, filepath.Base(path), limit)
}

func contents(root *os.Root) (map[string][]byte, error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names, err := d.Readdirnames(5)
	if (err != nil && !errors.Is(err, io.EOF)) || len(names) > 4 {
		return nil, errLocal
	}
	limits := map[string]int64{manifestName: maxNotes, profileName: maxProfile, bundleName: evidence.MaxBundleBytes, semanticName: maxNotes}
	files := make(map[string][]byte, len(names))
	for _, name := range names {
		size, ok := limits[name]
		if !ok || files[name] != nil {
			return nil, errLocal
		}
		raw, err := member(root, name, size)
		if err != nil {
			return nil, errLocal
		}
		files[name] = raw
	}
	return files, nil
}

// The destination must be new. Publish the manifest last so interruption
// cannot leave a complete-looking partial packet.
func writeDirectory(out string, files map[string][]byte) error {
	path, err := localPath(out)
	if err != nil {
		return err
	}
	parent, err := openDirectory(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(path)
	if err = parent.Mkdir(name, 0700); err != nil {
		return err
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, file := range []string{profileName, bundleName, semanticName, manifestName} {
		data, ok := files[file]
		if !ok {
			continue
		}
		f, err := root.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			return errLocal
		}
	}
	return nil
}

func bounded(raw []byte) bool {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	depth := 0
	for range 1_000_000 {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
			if depth > 64 {
				return false
			}
		case json.Delim('}'), json.Delim(']'):
			depth--
			if depth == 0 {
				return true
			}
		}
	}
	return false
}

// Reject duplicate keys, aliases and fields that would disappear during
// typed decoding. The original bytes are retained for transfer and pins.
func document(raw []byte, dest any) bool {
	if !bounded(raw) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dest) != nil {
		return false
	}
	wire, err := evidence.HashJSON(raw)
	typed, other := evidence.HashValue(dest)
	return err == nil && other == nil && wire == typed
}
