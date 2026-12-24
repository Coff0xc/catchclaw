package ingest

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	packetIndexDir     = ".packet-index-v1"
	packetIndexSchema  = "catchclaw.packet-index/v1"
	maxIndexEntryBytes = 256 << 10
)

var errPacketStampChanged = errors.New("source packet metadata changed")

type packetIndexEntry struct {
	Schema      string    `json:"schema"`
	EntryDigest string    `json:"entry_digest,omitempty"`
	Name        string    `json:"name"`
	Size        int64     `json:"size"`
	Modified    time.Time `json:"modified"`
	Digest      string    `json:"packet_digest"`
	Run         SourceRun `json:"source_run"`
	Revisions   []string  `json:"observation_revisions"`
}

type PacketSelection struct {
	Mode       string `json:"mode"`
	Reason     string `json:"reason,omitempty"`
	Generation string `json:"generation,omitempty"`
	Packets    int    `json:"packets"`
	Candidates int    `json:"candidates"`
}

// LoadPacketsAt reads the source packets relevant at a cutoff. It authorizes
// the entire present packet set with the active policy. Incomplete derived
// metadata falls back to the standalone full replay path.
func LoadPacketsAt(root *os.Root, policy Policy, region string, scope Scope, at time.Time, indexed bool) ([]Batch, PacketSelection, error) {
	if region != policy.Region || !scope.valid() {
		return nil, PacketSelection{}, failure("region_denied", "the configured region and a valid scope are required")
	}
	entries, err := packetEntries(root)
	if err != nil {
		return nil, PacketSelection{}, err
	}
	full := func(reason string) ([]Batch, PacketSelection, error) {
		batches, err := loadPacketEntries(root, policy, region, scope, entries)
		return batches, PacketSelection{Mode: "full", Reason: reason, Packets: len(entries), Candidates: len(entries)}, err
	}
	if !indexed || at.IsZero() {
		return full("index_disabled_or_no_cutoff")
	}
	quarantined, err := indexQuarantined(root, policy, scope)
	if err != nil {
		return full("index_state_unavailable")
	}
	if quarantined {
		return full("index_quarantined")
	}

	indexSize, err := countIndexedPackets(root)
	if err != nil {
		return full("index_unavailable")
	}
	if indexSize != len(entries) {
		return full("packet_set_changed")
	}
	var candidates []packetIndexEntry
	generationEntries := make([]string, 0, len(entries))
	for _, file := range entries {
		meta, err := readPacketIndex(root, file)
		if err != nil {
			if errors.Is(err, errPacketStampChanged) {
				if err := checkPacketPayload(root, file.Name(), meta.Digest, policy, region); err != nil {
					return nil, PacketSelection{}, err
				}
			}
			return full("index_incomplete")
		}
		if err := validatePacketRun(meta.Name, meta.Run, policy, region); err != nil {
			// Full replay can distinguish a changed policy from stale metadata.
			return full("index_authorization_changed")
		}
		generationEntries = append(generationEntries, meta.EntryDigest)
		if meta.Run.Scope == scope && VisibleAt(meta.Run, at) {
			candidates = append(candidates, meta)
		}
	}
	slices.Sort(generationEntries)
	generation, err := evidence.HashValue(generationEntries)
	if err != nil {
		return full("index_generation_unavailable")
	}
	batches := make([]Batch, 0, len(candidates))
	stats := PacketSelection{Mode: "indexed", Generation: generation, Packets: len(entries), Candidates: len(candidates)}
	for _, meta := range candidates {
		batch, data, info, err := readPacketFile(root, meta.Name, policy, region)
		if err != nil {
			return nil, stats, fmt.Errorf("read packet %s: %w", meta.Name, err)
		}
		if evidence.HashBytes(data) != meta.Digest {
			return nil, stats, failure("invalid_packet", "packet differs from its immutable payload digest: "+meta.Name)
		}
		if !meta.matches(info) || !sameRun(meta.Run, batch.Run) {
			return full("index_packet_changed")
		}
		batches = append(batches, batch)
	}
	return batches, stats, nil
}

func checkPacketPayload(root *os.Root, name, digest string, policy Policy, region string) error {
	_, data, _, err := readPacketFile(root, name, policy, region)
	if err != nil {
		return fmt.Errorf("read changed packet %s: %w", name, err)
	}
	if evidence.HashBytes(data) != digest {
		return failure("invalid_packet", "packet differs from its immutable payload digest: "+name)
	}
	return nil
}

// LoadPacketsAudited performs full replay and checks intact prior payload
// digests even for packets outside the query scope or cutoff.
func LoadPacketsAudited(root *os.Root, policy Policy, region string, scope Scope) ([]Batch, error) {
	if region != policy.Region || !scope.valid() {
		return nil, failure("region_denied", "the configured region and a valid scope are required")
	}
	entries, err := packetEntries(root)
	if err != nil {
		return nil, err
	}
	batches := make([]Batch, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		batch, data, _, err := readPacketFile(root, name, policy, region)
		if err != nil {
			return nil, fmt.Errorf("read audited packet %s: %w", name, err)
		}
		prior, indexErr := readPacketIndex(root, entry)
		if (indexErr == nil || errors.Is(indexErr, errPacketStampChanged)) && evidence.HashBytes(data) != prior.Digest {
			return nil, failure("invalid_packet", "packet differs from its immutable payload digest: "+name)
		}
		if batch.Run.Scope == scope {
			batches = append(batches, batch)
		}
	}
	return batches, nil
}

// RebuildPacketIndex derives an index from authorized source packets. Missing
// and malformed entries never affect packet replay, and a corrupt source
// prevents the affected entry from being regenerated.
func RebuildPacketIndex(root *os.Root, policy Policy, region string) (int, error) {
	if region != policy.Region {
		return 0, failure("region_denied", "the configured region is required")
	}
	entries, err := packetEntries(root)
	if err != nil {
		return 0, err
	}
	present := make(map[string]bool, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		batch, data, info, err := readPacketFile(root, name, policy, region)
		if err != nil {
			return 0, fmt.Errorf("read packet %s: %w", name, err)
		}
		previous, indexErr := readPacketIndex(root, entry)
		if (indexErr == nil || errors.Is(indexErr, errPacketStampChanged)) && evidence.HashBytes(data) != previous.Digest {
			return 0, failure("invalid_packet", "packet differs from its immutable payload digest: "+name)
		}
		if err := writePacketIndex(root, name, batch, data, info); err != nil {
			return 0, err
		}
		present[name] = true
	}
	if err := trimIndex(root, present); err != nil {
		return 0, err
	}
	if err := clearIndexQuarantine(root, policy); err != nil {
		return 0, err
	}
	return len(entries), nil
}

func indexFilename(name string) string { return filepath.Join(packetIndexDir, name) }

func (entry packetIndexEntry) matches(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && entry.Size == info.Size() && entry.Modified.Equal(info.ModTime())
}

func sameRun(a, b SourceRun) bool {
	first, err := json.Marshal(a)
	if err != nil {
		return false
	}
	second, err := json.Marshal(b)
	return err == nil && bytes.Equal(first, second)
}

func countIndexedPackets(root *os.Root) (int, error) {
	files, err := indexEntries(root)
	return len(files), err
}

func indexEntries(root *os.Root) ([]os.DirEntry, error) {
	f, err := root.Open(packetIndexDir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	files, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	entries := files[:0]
	for _, file := range files {
		if isPacketName(file.Name()) {
			entries = append(entries, file)
		}
	}
	return entries, nil
}

func trimIndex(root *os.Root, present map[string]bool) error {
	files, err := indexEntries(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range files {
		name := entry.Name()
		if !present[name] {
			if _, err := root.Stat(name); errors.Is(err, os.ErrNotExist) {
				if err := root.Remove(indexFilename(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
		}
	}
	return nil
}

func readPacketIndex(root *os.Root, file os.DirEntry) (packetIndexEntry, error) {
	name := file.Name()
	var entry packetIndexEntry
	f, err := root.Open(indexFilename(name))
	if err != nil {
		return entry, err
	}
	defer f.Close()
	indexInfo, err := f.Stat()
	if err != nil || !indexInfo.Mode().IsRegular() || indexInfo.Size() > maxIndexEntryBytes {
		return entry, failure("index_corrupt", "packet index entry is not a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxIndexEntryBytes+1))
	if err != nil {
		return entry, err
	}
	if len(data) > maxIndexEntryBytes || DecodeDocument(data, &entry) != nil || entry.Schema != packetIndexSchema ||
		entry.Name != name || !evidence.IsHash(entry.Digest) || entry.Modified.IsZero() || entry.Size <= 0 ||
		entry.Size > maxPacketBytes || entry.Revisions == nil {
		return entry, failure("index_corrupt", "invalid packet index entry")
	}
	digest, err := entryDigest(entry)
	if err != nil || entry.EntryDigest != digest {
		return entry, failure("index_corrupt", "packet index entry digest does not match")
	}
	info, err := file.Info()
	if err != nil {
		return entry, err
	}
	if !entry.matches(info) {
		return entry, errPacketStampChanged
	}
	return entry, nil
}

func entryDigest(entry packetIndexEntry) (string, error) {
	entry.EntryDigest = ""
	data, err := json.Marshal(entry)
	if err != nil {
		return "", err
	}
	return evidence.HashBytes(data), nil
}

func writePacketIndex(root *os.Root, name string, batch Batch, data []byte, info os.FileInfo) error {
	if err := root.Mkdir(packetIndexDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	revisions := make([]string, 0, len(batch.Observations))
	for _, observation := range batch.Observations {
		revisions = append(revisions, observation.Revision)
	}
	slices.Sort(revisions)
	revisions = slices.Compact(revisions)
	entry := packetIndexEntry{Schema: packetIndexSchema, Name: name, Size: info.Size(), Modified: info.ModTime(),
		Digest: evidence.HashBytes(data), Run: batch.Run, Revisions: revisions}
	if current, err := root.Stat(name); err != nil || !entry.matches(current) || !os.SameFile(info, current) {
		return failure("index_stale", "source packet changed during indexing")
	}
	var err error
	entry.EntryDigest, err = entryDigest(entry)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if len(payload) >= maxIndexEntryBytes {
		return failure("index_size", "packet index entry exceeds its size limit")
	}
	target := indexFilename(name)
	// The source is already durable. A concurrent query during replacement
	// can only see the prior entry or fall back to replay.
	stage := filepath.Join(packetIndexDir, ".index-"+rand.Text())
	f, err := root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer root.Remove(stage)
	_, writeErr := f.Write(append(payload, '\n'))
	syncErr, closeErr := f.Sync(), f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := root.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := root.Link(stage, target); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

// indexPublishedPacket keeps index maintenance out of the immutable import
// contract: a failed sidecar write leaves the authorized packet usable.
func indexPublishedPacket(root *os.Root, name string, batch Batch) {
	f, err := root.Open(name)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPacketBytes {
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPacketBytes+1))
	if err != nil || int64(len(data)) != info.Size() {
		return
	}
	_ = writePacketIndex(root, name, batch, data, info)
}
