package review

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type Material struct {
	Data     []byte
	SourceID string
	RunRef   string
}

type Archive struct {
	Manifest Manifest
	Ref      string
	Members  map[string][]byte
	Verified []string
	Missing  []string
}

func CurrentBuild(version string) (Build, error) {
	build := Build{Version: version, GoVersion: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				build.Commit = setting.Value
			case "vcs.modified":
				build.Modified = setting.Value == "true"
			}
		}
	}
	path, err := os.Executable()
	if err != nil {
		return build, err
	}
	file, err := os.Open(path)
	if err != nil {
		return build, err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return build, err
	}
	build.Executable = evidence.HashPrefix + hex.EncodeToString(hash.Sum(nil))
	return build, nil
}

// Write publishes a new archive only after all bytes are durable. The original
// source packets and ledger are kept in the operator's workspace.
func Write(path string, manifest Manifest, members map[string]Material) (Manifest, error) {
	manifest.Sources = sortedSources(manifest.Sources)
	manifest.Disclosure.RunRefs = slices.Clone(manifest.Disclosure.RunRefs)
	slices.Sort(manifest.Disclosure.RunRefs)
	manifest.Entries = make([]Entry, 0, len(members))
	names := make([]string, 0, len(members))
	for name := range members {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		member := members[name]
		manifest.Entries = append(manifest.Entries, Entry{Name: name, Digest: evidence.HashBytes(member.Data), Size: int64(len(member.Data)), SourceID: member.SourceID, RunRef: member.RunRef})
	}
	if err := manifest.validate(); err != nil {
		return manifest, err
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		return manifest, err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".catchclaw-review-*")
	if err != nil {
		return manifest, err
	}
	defer os.Remove(file.Name())
	writer := zip.NewWriter(file)
	if err := writeMember(writer, ManifestFile, data); err != nil {
		_ = file.Close()
		return manifest, err
	}
	for _, name := range names {
		if err := writeMember(writer, name, members[name].Data); err != nil {
			_ = file.Close()
			return manifest, err
		}
	}
	if err := errors.Join(writer.Close(), file.Sync(), file.Close()); err != nil {
		return manifest, err
	}
	return manifest, os.Link(file.Name(), path)
}

func writeMember(writer *zip.Writer, name string, data []byte) error {
	member, err := writer.Create(name)
	if err != nil {
		return err
	}
	_, err = member.Write(data)
	return err
}

// Open authenticates the disclosure scope against operator policy and checks
// member integrity without extracting paths from the archive.
func Open(path string, policy ingest.Policy, now time.Time) (Archive, error) {
	archive := Archive{Members: map[string][]byte{}, Verified: []string{}, Missing: []string{}}
	file, err := os.Open(path)
	if err != nil {
		return archive, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return archive, err
	}
	if !stat.Mode().IsRegular() || stat.Size() > maxArchiveBytes+(1<<20) {
		return archive, fmt.Errorf("review archive exceeds the local size or type limit")
	}
	reader, err := zip.NewReader(file, stat.Size())
	if err != nil {
		return archive, err
	}
	if len(reader.File) > maxEntries {
		return archive, fmt.Errorf("review archive has too many members")
	}
	files := make(map[string]*zip.File, len(reader.File))
	for _, member := range reader.File {
		if !member.Mode().IsRegular() || files[member.Name] != nil {
			return archive, fmt.Errorf("review archive has duplicate or invalid members")
		}
		files[member.Name] = member
	}
	manifest := files[ManifestFile]
	if manifest == nil {
		return archive, fmt.Errorf("review archive is missing its manifest")
	}
	data, err := readMember(manifest, ingest.MaxInputBytes)
	if err != nil {
		return archive, err
	}
	if err := ingest.DecodeDocument(data, &archive.Manifest); err != nil {
		return archive, err
	}
	if err := archive.Manifest.Authorize(policy, now); err != nil {
		return archive, err
	}
	archive.Ref, err = evidence.HashValue(archive.Manifest)
	if err != nil {
		return archive, err
	}
	delete(files, ManifestFile)
	for _, entry := range archive.Manifest.Entries {
		member := files[entry.Name]
		if member == nil {
			archive.Missing = append(archive.Missing, entry.Name)
			continue
		}
		data, err := readMember(member, entry.Size)
		if err != nil || int64(len(data)) != entry.Size || evidence.HashBytes(data) != entry.Digest {
			return archive, fmt.Errorf("review member %q does not match its declared size or digest", entry.Name)
		}
		archive.Members[entry.Name] = data
		archive.Verified = append(archive.Verified, entry.Name)
		delete(files, entry.Name)
	}
	if len(files) != 0 {
		return archive, fmt.Errorf("review archive has undeclared members")
	}
	return archive, nil
}

func readMember(file *zip.File, size int64) ([]byte, error) {
	if file.UncompressedSize64 > uint64(size) {
		return nil, fmt.Errorf("review member exceeds its size limit")
	}
	reader, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, size+1))
	if err != nil || int64(len(data)) > size {
		return nil, fmt.Errorf("invalid or oversized review member")
	}
	return data, nil
}
