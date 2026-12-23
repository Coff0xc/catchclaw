package ingest

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// LoadPackets loads packets from the registered local directory. The current
// policy must still authorize each packet before it can supply facts.
func LoadPackets(root *os.Root, policy Policy, region string, scope Scope) ([]Batch, error) {
	if region != policy.Region || !scope.valid() {
		return nil, failure("region_denied", "the configured region and a valid scope are required")
	}
	files, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := files.ReadDir(-1)
	_ = files.Close()
	if err != nil {
		return nil, err
	}
	batches := make([]Batch, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "run-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		if !entry.Type().IsRegular() {
			return nil, failure("invalid_packet", "the packet is not a regular file")
		}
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
	var batch Batch
	f, err := root.Open(name)
	if err != nil {
		return batch, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return batch, err
	}
	if !info.Mode().IsRegular() {
		return batch, failure("invalid_packet", "the packet is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPacketBytes+1))
	if err != nil {
		return batch, err
	}
	if len(data) > maxPacketBytes {
		return batch, failure("invalid_packet", "packet exceeds the local limit")
	}
	canonical, err := evidence.Canonical(data)
	if err != nil || decodeCanonical(canonical, &batch) != nil {
		return batch, failure("invalid_packet", "normalized packet is malformed")
	}
	run := batch.Run
	route, err := policy.Authorize(run.SourceID, region)
	if err != nil {
		return batch, err
	}
	if run.Schema != SourceRunSchema || run.TenantID != route.tenantID || run.Region != route.region ||
		run.Scope != route.source.Scope || run.Purpose != route.purpose || run.DataClass != route.dataClass ||
		run.Format != route.source.Schema {
		return batch, failure("invalid_packet", "packet scope does not match the current source registration")
	}
	if !evidence.IsHash(run.RunID) || !evidence.IsHash(run.InputDigest) || name != "run-"+strings.TrimPrefix(run.RunID, evidence.HashPrefix)+".json" ||
		!present(run.BatchID) || (run.Mode != "full" && run.Mode != "delta") || batch.Observations == nil || !validSampling(run.Format, run.Sampling) {
		return batch, failure("invalid_packet", "packet header is invalid")
	}
	switch run.Completeness {
	case "complete":
		if run.Page == nil || run.Page.Number != 1 || run.Page.Total != 1 {
			return batch, failure("invalid_packet", "complete packets require one declared page")
		}
	case "partial", "failed", "unknown":
		if run.Cursor != "" {
			return batch, failure("invalid_packet", "incomplete packets cannot commit a cursor")
		}
	default:
		return batch, failure("invalid_packet", "packet completeness is invalid")
	}
	seen := make(map[string]bool, len(batch.Observations))
	for _, item := range batch.Observations {
		if item.Schema != ObservationSchema || item.SourceRunID != run.RunID || item.Scope != run.Scope ||
			item.Lineage.Format != run.Format || item.Lineage.Trust != "reported" || !present(item.Revision) ||
			!evidence.IsHash(item.ID) || seen[item.ID] || item.IngestedAt.IsZero() {
			return batch, failure("invalid_packet", "observation does not match its source run")
		}
		seen[item.ID] = true
	}
	return batch, nil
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
