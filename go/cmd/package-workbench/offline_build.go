package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type sourceSet struct {
	engine string
	assets map[string][]byte
}

// Only the local builder reads sources. The rule version binds the local Go
// dependency closure and embedded replay material. The language version binds
// the UI actually linked into this standalone workbench, not CLI catalogs.
func (t target) localSources() (sourceSet, error) {
	list, err := t.goTool("list", "-mod=readonly", "-deps", "-f", `{{if and .Module .Module.Main}}{{.ImportPath}}|{{.Dir}}|{{join .GoFiles ","}}|{{join .EmbedFiles ","}}{{end}}`, "./cmd/"+program)
	if err != nil {
		return sourceSet{}, err
	}
	input := sourceSet{assets: make(map[string][]byte)}
	var code []content
	for _, line := range strings.Split(list, "\n") {
		fields := strings.Split(strings.TrimSuffix(line, "\r"), "|")
		if len(fields) != 4 || !strings.HasPrefix(fields[0], module+"/") || !filepath.IsAbs(fields[1]) {
			return sourceSet{}, errors.New("invalid local build registry")
		}
		for _, name := range strings.Split(fields[2], ",") {
			if !fs.ValidPath(name) || !strings.HasSuffix(name, ".go") {
				return sourceSet{}, errors.New("invalid local source name")
			}
			raw, err := readOffline(filepath.Join(fields[1], name), maxDocument)
			if err != nil {
				return sourceSet{}, err
			}
			code = append(code, fingerprint(fields[0]+"/"+name, raw))
		}
		if fields[0] != module+"/internal/enterprise/workbench" {
			continue
		}
		for _, name := range strings.Split(fields[3], ",") {
			if !fs.ValidPath(name) || strings.ContainsAny(name, "\\:") {
				return sourceSet{}, errors.New("invalid local embedded asset name")
			}
			raw, err := readOffline(filepath.Join(fields[1], name), maxDocument)
			if err != nil {
				return sourceSet{}, err
			}
			input.assets[name] = raw
		}
	}
	if len(code) == 0 || len(input.assets) == 0 || len(input.assets) > maxAssets {
		return sourceSet{}, errors.New("empty or excessive local source registry")
	}
	slices.SortFunc(code, func(a, b content) int { return strings.Compare(a.Name, b.Name) })
	input.engine, err = evidence.HashValue(code)
	return input, err
}

func (t target) describe(raw []byte, src sourceSet, version uint64, publisherID string) (release, error) {
	files, members, err := t.inspect(raw, len(src.assets[shiftAsset]) != 0)
	if err != nil {
		return release{}, err
	}
	toolchain, err := t.binaryMetadata(files)
	if err != nil {
		return release{}, err
	}
	binary := files[t.executable()].data
	r := release{Schema: releaseSchema, Mode: demoMode, Program: program, PublisherID: publisherID, Target: t.label(), Version: version,
		Archive: fingerprint(t.folder()+".zip", raw), Binary: fingerprint(t.executable(), binary), Members: members,
		Toolchain: toolchain, EngineSources: src.engine}
	for name, data := range src.assets {
		offset := bytes.Index(binary, data)
		if offset < 0 {
			return release{}, fmt.Errorf("local build omitted embedded resource %s", name)
		}
		r.Assets = append(r.Assets, embeddedAsset{fingerprint(name, data), int64(offset)})
	}
	slices.SortFunc(r.Assets, func(a, b embeddedAsset) int { return strings.Compare(a.Name, b.Name) })
	r.Rules, r.Language, err = resourceVersions(binary, r.EngineSources, r.Assets)
	return r, err
}

// The portable exercise uses two independently compiled local binaries.
// Only the synthetic prior build sets a distinct build ID. The normal
// packaging path and its six reproducible ZIPs stay byte-for-byte unchanged.
func (t target) priorDemo(out string, guided bool) ([]byte, error) {
	files, err := t.notices()
	if err != nil {
		return nil, err
	}
	scratch, err := os.MkdirTemp(out, ".previous-")
	if err != nil {
		return nil, err
	}
	defer os.Remove(scratch)
	binary := filepath.Join(scratch, t.executable())
	defer os.Remove(binary)
	if _, err := t.goTool("build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=workbench-synthetic-prior-1", "-o", binary, "./cmd/"+program); err != nil {
		return nil, err
	}
	raw, err := readOffline(binary, maxMember)
	if err != nil {
		return nil, err
	}
	if err := t.verifyBinary(raw, files); err != nil {
		return nil, err
	}
	files[t.executable()] = member{raw, 0o755}
	files[t.launcher()] = member{t.script(), 0o755}
	files["README.txt"] = member{t.guide(guided), 0o644}
	return t.archive(files)
}

func (t target) localRelease(out string, version uint64, publisher string, demoPrior bool) (release, error) {
	src, err := t.localSources()
	if err != nil {
		return release{}, err
	}
	var raw []byte
	guided := len(src.assets[shiftAsset]) != 0
	if demoPrior {
		raw, err = t.priorDemo(out, guided)
	} else {
		raw, err = assembleWithGuide(t, out, false, guided)
	}
	if err != nil {
		return release{}, err
	}
	after, err := t.localSources()
	if err != nil || src.engine != after.engine || len(src.assets) != len(after.assets) {
		return release{}, errors.New("local workbench changed during package construction")
	}
	for name, b := range src.assets {
		if !bytes.Equal(b, after.assets[name]) {
			return release{}, errors.New("embedded resources changed during build")
		}
	}
	r, err := t.describe(raw, src, version, publisher)
	if err != nil {
		return release{}, err
	}
	root, err := os.OpenRoot(out)
	if err != nil {
		return release{}, err
	}
	defer root.Close()
	return r, privateWrite(root, r.Archive.Name, raw)
}
