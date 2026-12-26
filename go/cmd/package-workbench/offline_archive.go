package main

import (
	"archive/zip"
	"bytes"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const shiftAsset = "web/shift.js"

// Reconstruct the original packager's flat member map in memory. No name
// from this archive is ever used as a filesystem path.
func (t target) inspect(raw []byte, guided bool) (bundle, []component, error) {
	if len(raw) == 0 || len(raw) > maxArchive {
		return nil, nil, errors.New("invalid workbench archive size")
	}
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(z.File) > maxAssets || z.Comment != "" {
		return nil, nil, errors.New("invalid workbench ZIP")
	}
	files := bundle{}
	var parts []component
	var previous string
	var total uint64
	for _, file := range z.File {
		name, ok := strings.CutPrefix(file.Name, t.folder()+"/")
		mode := fs.FileMode(0o644)
		if name == t.executable() || name == t.launcher() {
			mode = 0o755
		}
		if !ok || name <= previous || !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\:\r\n") ||
			file.Comment != "" || file.Method != zip.Deflate || file.Mode() != mode || !file.Modified.Equal(epoch) ||
			file.UncompressedSize64 == 0 || file.UncompressedSize64 > maxMember || total+file.UncompressedSize64 > maxUnpacked {
			return nil, nil, errors.New("invalid workbench member name, order, mode, time or size")
		}
		previous = name
		total += file.UncompressedSize64
		part, err := file.Open()
		if err != nil {
			return nil, nil, err
		}
		data, readErr := io.ReadAll(io.LimitReader(part, int64(file.UncompressedSize64)+1))
		if err := errors.Join(readErr, part.Close()); err != nil {
			return nil, nil, err
		}
		if uint64(len(data)) != file.UncompressedSize64 {
			return nil, nil, errors.New("member size mismatch")
		}
		files[name] = member{data: data, mode: mode}
		parts = append(parts, component{fingerprint(name, data), uint32(mode)})
	}
	sums := files["SHA256SUMS"].data
	delete(files, "SHA256SUMS")
	if !bytes.Equal(sums, files.checksums()) || !bytes.Equal(files[t.launcher()].data, t.script()) ||
		!bytes.Equal(files["README.txt"].data, t.guide(guided)) {
		return nil, nil, errors.New("invalid package manifest, launcher or instructions")
	}
	for _, name := range []string{t.executable(), "LICENSE", "LEGAL.md", "licenses/go/LICENSE"} {
		if len(files[name].data) == 0 {
			return nil, nil, fmt.Errorf("missing package member %s", name)
		}
	}
	return files, parts, nil
}

// Only call this on locally built bytes or after both package and executable
// digests have matched an independently authorized signed release.
func (t target) binaryMetadata(files bundle) (string, error) {
	raw := files[t.executable()].data
	if err := t.verifyBinary(raw, files); err != nil {
		return "", err
	}
	info, err := buildinfo.Read(bytes.NewReader(raw))
	if err != nil || info.Main.Path != module || !strings.HasPrefix(info.GoVersion, "go1.") {
		return "", errors.New("invalid Go workbench identity")
	}
	allowed := map[string]bool{t.executable(): true, t.launcher(): true, "README.txt": true, "LICENSE": true, "LEGAL.md": true,
		"licenses/go/LICENSE": true, "licenses/go/NOTICE": true}
	for _, dep := range info.Deps {
		prefix := "licenses/" + dep.Path + "/"
		allowed[prefix+"LICENSE"], allowed[prefix+"NOTICE"] = true, true
	}
	for name := range files {
		if !allowed[name] {
			return "", errors.New("unregistered package member")
		}
	}
	return info.GoVersion, nil
}

// Resource offsets are target-specific. Versions depend on the sorted name,
// size and digest of each resource, independent of its location in the binary.
func resourceVersions(binary []byte, engine string, assets []embeddedAsset) (string, string, error) {
	if len(assets) > maxAssets || !evidence.IsHash(engine) {
		return "", "", errors.New("invalid embedded content inventory")
	}
	var material, web []content
	var guided bool
	seen := map[string]bool{}
	var previous string
	for _, a := range assets {
		if a.Name <= previous || !fs.ValidPath(a.Name) || strings.ContainsAny(a.Name, "\\:\r\n") ||
			!a.valid(maxDocument) || a.Offset < 0 || a.Offset > int64(len(binary))-a.Size ||
			fingerprint(a.Name, binary[a.Offset:a.Offset+a.Size]) != a.content {
			return "", "", errors.New("embedded resource lost, changed or misplaced")
		}
		previous = a.Name
		seen[a.Name] = true
		if a.Name == "web/index.html" {
			guided = bytes.Contains(binary[a.Offset:a.Offset+a.Size], []byte("/assets/shift.js"))
		}
		switch {
		case strings.HasPrefix(a.Name, "web/") && (strings.HasSuffix(a.Name, ".js") || strings.HasSuffix(a.Name, ".html") || strings.HasSuffix(a.Name, ".css")):
			web = append(web, a.content)
		case (strings.HasPrefix(a.Name, "material/") || strings.HasPrefix(a.Name, "sample/")) && strings.HasSuffix(a.Name, ".json"):
			material = append(material, a.content)
		default:
			return "", "", errors.New("unregistered embedded content type")
		}
	}
	for _, name := range []string{"web/app.js", "web/preferences.js", "web/index.html", "sample/workspace.json", "material/perimeter.json", "material/supply.json"} {
		if !seen[name] {
			return "", "", fmt.Errorf("missing required embedded resource %s", name)
		}
	}
	if seen[shiftAsset] != guided {
		return "", "", errors.New("walkthrough resources disagree with the index")
	}
	rules, err := evidence.HashValue(struct {
		Engine   string
		Material []content
	}{engine, material})
	if err != nil {
		return "", "", err
	}
	lang, err := evidence.HashValue(web)
	return rules, lang, err
}

// Match the original packager's complete checksum list. A signed list
// with duplicate names, unknown targets or omitted lines is still invalid.
func (t target) checkList(sums []byte, archive content) bool {
	text, ok := strings.CutSuffix(string(sums), "\n")
	if !ok {
		return false
	}
	lines := strings.Split(text, "\n")
	targets := platforms
	if len(lines) == 1 {
		targets = []target{t}
	}
	if len(lines) != len(targets) {
		return false
	}
	for i, p := range targets {
		hash, name, ok := strings.Cut(lines[i], "  ")
		if !ok || name != p.folder()+".zip" || !evidence.IsHash(evidence.HashPrefix+hash) {
			return false
		}
		if p == t && (name != archive.Name || evidence.HashPrefix+hash != archive.SHA256) {
			return false
		}
	}
	return true
}

func (t target) verifyRelease(r release, raw, sums []byte) error {
	if r.Schema != releaseSchema || r.Mode != demoMode || r.Program != program || r.Target != t.label() ||
		r.Version == 0 || r.Archive != fingerprint(t.folder()+".zip", raw) ||
		r.Checksums != evidence.HashBytes(sums) || len(sums) > maxDocument {
		return errors.New("package identity, target, size or checksum differs from release")
	}
	if !t.checkList(sums, r.Archive) {
		return errors.New("invalid external package checksum list")
	}
	guided := slices.ContainsFunc(r.Assets, func(a embeddedAsset) bool { return a.Name == shiftAsset })
	files, parts, err := t.inspect(raw, guided)
	if err != nil {
		return err
	}
	binary := files[t.executable()].data
	if !slices.Equal(parts, r.Members) || fingerprint(t.executable(), binary) != r.Binary {
		return errors.New("member inventory or binary differs from release")
	}
	toolchain, err := t.binaryMetadata(files)
	if err != nil || toolchain != r.Toolchain {
		return errors.New("binary target, dependency or toolchain mismatch")
	}
	rules, lang, err := resourceVersions(binary, r.EngineSources, r.Assets)
	if err != nil {
		return err
	}
	if rules != r.Rules || lang != r.Language {
		return errors.New("embedded rule or language version changed")
	}
	return nil
}
