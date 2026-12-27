package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"
)

type member struct {
	data []byte
	mode fs.FileMode
}
type bundle map[string]member

var epoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

func checksum(w *bytes.Buffer, name string, data []byte) {
	fmt.Fprintf(w, "%x  %s\n", sha256.Sum256(data), name)
}

func (files bundle) checksums() []byte {
	var sums bytes.Buffer
	for _, name := range slices.Sorted(maps.Keys(files)) {
		checksum(&sums, name, files[name].data)
	}
	return sums.Bytes()
}

func (t target) archive(files bundle) ([]byte, error) {
	return archiveBundle(t.folder(), files)
}

func archiveBundle(folder string, files bundle) ([]byte, error) {
	if folder == "." || !fs.ValidPath(folder) || strings.ContainsAny(folder, "/\\:\r\n") {
		return nil, fmt.Errorf("invalid archive folder")
	}
	if _, exists := files["SHA256SUMS"]; exists {
		return nil, fmt.Errorf("reserved checksum member")
	}
	entries := maps.Clone(files)
	entries["SHA256SUMS"] = member{files.checksums(), 0o644}
	var data bytes.Buffer
	zw := zip.NewWriter(&data)
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		if name == "." || !fs.ValidPath(name) || strings.ContainsAny(name, "\\:\r\n") {
			return nil, fmt.Errorf("invalid archive member %q", name)
		}
		item := entries[name]
		header := &zip.FileHeader{Name: folder + "/" + name, Method: zip.Deflate, Modified: epoch}
		header.SetMode(item.mode)
		dst, err := zw.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := dst.Write(item.data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}

// Validate all bytes and metadata from the finished archive. Never extract a
// caller-provided path. The smoke test receives the checked executable only.
func (t target) check(raw []byte, files bundle) ([]byte, error) {
	checked, err := checkArchive(raw, t.folder(), files)
	if err != nil {
		return nil, err
	}
	executable := checked[t.executable()].data
	if len(executable) == 0 {
		return nil, fmt.Errorf("incomplete workbench archive")
	}
	return executable, nil
}

func checkArchive(raw []byte, folder string, files bundle) (bundle, error) {
	reader, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	trusted := maps.Clone(files)
	trusted["SHA256SUMS"] = member{files.checksums(), 0o644}
	expected := maps.Clone(trusted)
	for _, file := range reader.File {
		name, ok := strings.CutPrefix(file.Name, folder+"/")
		want, found := expected[name]
		if !ok || !found || file.Method != zip.Deflate || file.Mode() != want.mode || !file.Modified.Equal(epoch) || file.UncompressedSize64 != uint64(len(want.data)) {
			return nil, fmt.Errorf("unexpected archive entry %q", file.Name)
		}
		delete(expected, name)
		stream, err := file.Open()
		if err != nil {
			return nil, err
		}
		data, readErr := io.ReadAll(io.LimitReader(stream, int64(len(want.data))+1))
		if err := errors.Join(readErr, stream.Close()); err != nil {
			return nil, err
		}
		if !bytes.Equal(data, want.data) {
			return nil, fmt.Errorf("content mismatch for %s", name)
		}
	}
	if len(expected) > 0 {
		return nil, fmt.Errorf("incomplete archive")
	}
	// The archive is completely verified. Use only the independently generated
	// names and bytes for the smoke test, including its filesystem writes.
	return trusted, nil
}
