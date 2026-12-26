package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func fixture(tgt target) bundle {
	return bundle{
		tgt.executable(): {[]byte("synthetic executable"), 0o755},
		tgt.launcher():   {tgt.script(), 0o755},
		"README.txt":     {tgt.instructions(), 0o644},
		"LICENSE":        {[]byte("synthetic license"), 0o644},
		"licenses/example.org/dependency/LICENSE": {[]byte("test"), 0o644},
	}
}

func TestSixReproducibleArchives(t *testing.T) {
	names := []string{}
	for _, target := range platforms {
		names = append(names, target.label())
		t.Run(target.label(), func(t *testing.T) {
			files := fixture(target)
			raw, err := target.archive(files)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 5; i++ {
				other, err := target.archive(fixture(target))
				if err != nil || !bytes.Equal(raw, other) {
					t.Fatalf("nondeterministic ZIP on build %d", i)
				}
			}
			payload, err := target.check(raw, files)
			if err != nil || !bytes.Equal(payload, files[target.executable()].data) {
				t.Fatal("payload changed", err)
			}
			reader, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
			if err != nil {
				t.Fatal(err)
			}
			var manifest string
			var sums []string
			var previous string
			for _, entry := range reader.File {
				member := strings.TrimPrefix(entry.Name, target.folder()+"/")
				if member <= previous || member == entry.Name || entry.Method != zip.Deflate || !entry.Modified.Equal(epoch) {
					t.Fatal("archive metadata", entry.Name)
				}
				previous = member
				stream, err := entry.Open()
				if err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(stream)
				if err != nil {
					t.Fatal(err)
				}
				if err := stream.Close(); err != nil {
					t.Fatal(err)
				}
				if member == "SHA256SUMS" {
					manifest = string(data)
					continue
				}
				sums = append(sums, fmt.Sprintf("%x  %s\n", sha256.Sum256(data), member))
				executable := member == target.executable() || member == target.launcher()
				if executable != (entry.Mode().Perm()&0o111 != 0) {
					t.Fatal("executable mode", member)
				}
			}
			if len(sums) != len(files) || manifest != strings.Join(sums, "") {
				t.Fatal("checksum mismatch")
			}
			text := string(target.instructions())
			if !utf8.ValidString(text) || !strings.Contains(text, "合成演练") || !strings.Contains(text, target.launcher()) ||
				!strings.Contains(text, target.localCommand()+" --open") || !strings.Contains(text, "Ctrl+C") {
				t.Fatal("incomplete quick start")
			}
			script := string(target.script())
			if strings.Count(script, "--open") != 1 || strings.Contains(script, "--state") || strings.Contains(script, "bash") {
				t.Fatal("unsafe launcher", script)
			}
			if target.system == "windows" {
				if strings.Contains(strings.ReplaceAll(script, "\r\n", ""), "\n") || !strings.Contains(script, `"%~dp0catchclaw-workbench.exe" --open`) ||
					!strings.Contains(script, "DisableDelayedExpansion") || !strings.Contains(script, "pause") {
					t.Fatal("Windows launcher", script)
				}
			} else if !strings.HasPrefix(script, "#!/bin/sh\n") || !strings.Contains(script, `exec "$here/catchclaw-workbench" --open`) || strings.Contains(script, "\r") {
				t.Fatal("POSIX launcher", script)
			}
		})
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64", "windows-arm64"}) {
		t.Fatal(names)
	}
}

func TestArchiveRejectsChangedContentAndInvalidPaths(t *testing.T) {
	platform := platforms[0]
	files := fixture(platform)
	raw, err := platform.archive(files)
	if err != nil {
		t.Fatal(err)
	}
	files["LICENSE"] = member{[]byte("synthetic liceNse"), 0o644}
	if _, err := platform.check(raw, files); err == nil {
		t.Fatal("changed license accepted")
	}
	if _, err := platform.check(raw[:len(raw)/2], files); err == nil {
		t.Fatal("partial ZIP accepted")
	}
	if _, err := platforms[1].check(raw, files); err == nil {
		t.Fatal("different target accepted")
	}
	for _, name := range []string{"SHA256SUMS", ".", "../binary", "/root", "unsafe\nname", `windows\path`, "C:binary"} {
		files := fixture(platform)
		files[name] = member{[]byte("additional"), 0o644}
		if _, err := platform.archive(files); err == nil {
			t.Fatalf("unsafe member %s", name)
		}
	}
	files = fixture(platform)
	delete(files, platform.executable())
	raw, err = platform.archive(files)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := platform.check(raw, files); err == nil {
		t.Fatal("missing executable accepted")
	}
}
