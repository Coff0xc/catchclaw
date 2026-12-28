package runtimeapi

import (
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
)

// sourceProvenance describes the operator's registration, not the truth or
// independence of any evidence received from that registered source.
type sourceProvenance struct {
	AuthorityRef                  string `json:"authority_ref,omitempty"`
	AuthorityState                string `json:"authority_state"`
	VisibleAuthorityRegistrations int    `json:"visible_authority_registrations"`
	IndependenceVerified          bool   `json:"independence_verified"`
}

func receiptState(source runtimeview.SourceState, at time.Time, maxAge time.Duration) string {
	switch {
	case !source.Active:
		return "inactive"
	case source.Gap:
		return "gap"
	case source.LastReceivedAt.IsZero():
		return "waiting"
	case source.LastReceivedAt.After(at) || at.Sub(source.LastReceivedAt) > maxAge:
		return "stale"
	default:
		return "fresh"
	}
}

// Group only the registration metadata from sources visible in this status
// response. Counting another scope's registrations could disclose otherwise
// inaccessible source identities and topology.
func scopedSourceStatuses(snapshot runtimeview.Snapshot, policy ingest.Policy, grant ConsumerGrant, maxAge time.Duration) []sourceStatus {
	registered := make(map[string]ingest.Source, len(policy.Sources))
	for _, source := range policy.Sources {
		if grant.permits(CapabilityStatus, source.Scope) {
			registered[source.ID] = source
		}
	}
	statuses := make([]sourceStatus, 0, len(snapshot.Sources))
	authorities := make(map[string]int)
	for _, state := range snapshot.Sources {
		source, ok := registered[state.SourceID]
		if !ok || state.Scope != source.Scope {
			continue
		}
		provenance := sourceProvenance{AuthorityState: "unknown"}
		if ingest.EvidenceReference(source.AuthorityRef) {
			provenance.AuthorityRef = source.AuthorityRef
			authorities[strings.ToLower(source.AuthorityRef)]++
		}
		receipts := receiptState(state, snapshot.CapturedAt, maxAge)
		statuses = append(statuses, sourceStatus{
			SourceState: state, Format: source.Schema, Fresh: receipts == "fresh",
			ReceiptState: receipts, Provenance: provenance,
		})
	}
	for i := range statuses {
		provenance := &statuses[i].Provenance
		if provenance.AuthorityRef == "" {
			continue
		}
		provenance.VisibleAuthorityRegistrations = authorities[strings.ToLower(provenance.AuthorityRef)]
		provenance.AuthorityState = "registered_single_in_view"
		if provenance.VisibleAuthorityRegistrations > 1 {
			provenance.AuthorityState = "registered_shared_in_view"
		}
	}
	return statuses
}
