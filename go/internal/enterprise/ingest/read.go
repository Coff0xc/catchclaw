package ingest

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// LoadPackets is the full replay reference path. The current policy must
// authorize each packet before it can supply facts.
func LoadPackets(root *os.Root, policy Policy, region string, scope Scope) ([]Batch, error) {
	if region != policy.Region || !scope.valid() {
		return nil, failure("region_denied", "the configured region and a valid scope are required")
	}
	entries, err := packetEntries(root)
	if err != nil {
		return nil, err
	}
	return loadPacketEntries(root, policy, region, scope, entries)
}

func packetEntries(root *os.Root) ([]os.DirEntry, error) {
	files, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer files.Close()
	entries, err := files.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	packets := entries[:0]
	for _, entry := range entries {
		if isPacketName(entry.Name()) {
			if !entry.Type().IsRegular() {
				return nil, failure("invalid_packet", "the packet is not a regular file")
			}
			packets = append(packets, entry)
		}
	}
	return packets, nil
}

func isPacketName(name string) bool {
	return strings.HasPrefix(name, "run-") && strings.HasSuffix(name, ".json")
}

func loadPacketEntries(root *os.Root, policy Policy, region string, scope Scope, entries []os.DirEntry) ([]Batch, error) {
	batches := make([]Batch, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		batch, err := readPacket(root, name, policy, region)
		if err != nil {
			return nil, fmt.Errorf("read packet %s: %w", name, err)
		}
		if batch.Run.Scope == scope {
			batches = append(batches, batch)
		}
	}
	return batches, nil
}

func readPacket(root *os.Root, name string, policy Policy, region string) (Batch, error) {
	batch, _, _, err := readPacketFile(root, name, policy, region)
	return batch, err
}

func readPacketFile(root *os.Root, name string, policy Policy, region string) (Batch, []byte, os.FileInfo, error) {
	var batch Batch
	f, err := root.Open(name)
	if err != nil {
		return batch, nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return batch, nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return batch, nil, nil, failure("invalid_packet", "the packet is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPacketBytes+1))
	if err != nil {
		return batch, nil, nil, err
	}
	if len(data) > maxPacketBytes {
		return batch, nil, nil, failure("invalid_packet", "packet exceeds the local limit")
	}
	canonical, err := evidence.Canonical(data)
	if err != nil || decodeCanonical(canonical, &batch) != nil {
		return batch, nil, nil, failure("invalid_packet", "normalized packet is malformed")
	}
	run := batch.Run
	if err := validatePacketRun(name, run, policy, region); err != nil {
		return batch, nil, nil, err
	}
	if batch.Observations == nil {
		return batch, nil, nil, failure("invalid_packet", "packet has no observations array")
	}
	seen := make(map[string]bool, len(batch.Observations))
	for _, item := range batch.Observations {
		if item.Schema != ObservationSchema || item.SourceRunID != run.RunID || item.Scope != run.Scope ||
			item.Lineage.Format != run.Format || item.Lineage.Trust != "reported" || !present(item.Revision) ||
			!evidence.IsHash(item.ID) || seen[item.ID] || item.IngestedAt.IsZero() {
			return batch, nil, nil, failure("invalid_packet", "observation does not match its source run")
		}
		seen[item.ID] = true
	}
	return batch, data, info, nil
}

func validatePacketRun(name string, run SourceRun, policy Policy, region string) error {
	route, err := policy.Authorize(run.SourceID, region)
	if err != nil {
		return err
	}
	if run.Schema != SourceRunSchema || run.TenantID != route.tenantID || run.Region != route.region ||
		run.Scope != route.source.Scope || run.Purpose != route.purpose || run.DataClass != route.dataClass ||
		run.Format != route.source.Schema {
		return failure("invalid_packet", "packet scope does not match the current source registration")
	}
	if !evidence.IsHash(run.RunID) || !evidence.IsHash(run.InputDigest) || name != "run-"+strings.TrimPrefix(run.RunID, evidence.HashPrefix)+".json" ||
		!present(run.BatchID) || (run.Mode != "full" && run.Mode != "delta") || !validSampling(run.Format, run.Sampling) {
		return failure("invalid_packet", "packet header is invalid")
	}
	switch run.Completeness {
	case "complete":
		if run.Page == nil || run.Page.Number != 1 || run.Page.Total != 1 {
			return failure("invalid_packet", "complete packets require one declared page")
		}
	case "partial", "failed", "unknown":
		if run.Cursor != "" {
			return failure("invalid_packet", "incomplete packets cannot commit a cursor")
		}
	default:
		return failure("invalid_packet", "packet completeness is invalid")
	}
	return nil
}

// ReauthorizePackets checks a fixed input set against a second operator policy
// before any of its facts are used under that policy.
func ReauthorizePackets(batches []Batch, policy Policy, region string) error {
	for _, batch := range batches {
		name := "run-" + strings.TrimPrefix(batch.Run.RunID, evidence.HashPrefix) + ".json"
		if err := validatePacketRun(name, batch.Run, policy, region); err != nil {
			return err
		}
	}
	return nil
}

// VisibleAt keeps later collection runs out of historical queries. A run
// without collection timestamps may supply observations with their own times,
// but cannot establish a complete denominator.
func VisibleAt(run SourceRun, at time.Time) bool {
	if run.EndedAt != nil {
		return !run.EndedAt.After(at)
	}
	if run.StartedAt != nil {
		return !run.StartedAt.After(at)
	}
	return true
}

// CompareRunTime orders runs by collection end, or start if the end is unknown.
// Matching times are left tied so callers can flag ambiguous snapshots.
func CompareRunTime(a, b SourceRun) int {
	return runTime(a).Compare(runTime(b))
}

func runTime(run SourceRun) time.Time {
	if run.EndedAt != nil {
		return *run.EndedAt
	}
	if run.StartedAt != nil {
		return *run.StartedAt
	}
	return time.Time{}
}
