package ticket

import (
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// MaxHandoffBytes bounds a reference file. It contains no reports, grants,
// recipients, paths, commands or timestamps.
const MaxHandoffBytes = 4096

var errHandoff = errors.New("handoff does not match the independent local exercise")

// WorkspaceHandoff selects a queue and the three deployment reviews by
// reference. It is not an approval or proof of a delivery.
type WorkspaceHandoff struct {
	Schema      string   `json:"schema"`
	Mode        string   `json:"mode"`
	QueueRef    string   `json:"queue_ref"`
	ExchangeRef string   `json:"exchange_ref"`
	Items       []string `json:"item_refs"`
}

func (d Directory) matches(other Directory) bool {
	return d.Scope == other.Scope && d.Requester == other.Requester && d.Approver == other.Approver &&
		slices.Equal(d.Routes, other.Routes) && maps.Equal(d.Approvals, other.Approvals)
}

func (s *queueData) workspaceHandoff(exchange []byte, input QueueInput) (*WorkspaceHandoff, string, error) {
	if len(input.items) != 3 || input.summary.External.State != "done" || s.Instance == "" ||
		!s.Directory.matches(SyntheticDirectory(false)) && !s.Directory.matches(SyntheticDirectory(true)) {
		return nil, "", errHandoff
	}
	queue, err := evidence.HashValue(struct {
		Instance     string
		Registration Directory
	}{s.Instance, s.Directory})
	if err != nil {
		return nil, "", errHandoff
	}
	original, err := evidence.HashJSON(exchange)
	if err != nil {
		return nil, "", errHandoff
	}
	result := &WorkspaceHandoff{Schema: "catchclaw.synthetic-ticket-handoff/v1", Mode: "synthetic", QueueRef: queue, ExchangeRef: original}
	for _, item := range input.items {
		result.Items = append(result.Items, item.Assignment.ItemID)
	}
	digest, err := evidence.HashValue(result)
	return result, digest, err
}

// PrepareWorkspace compares every reference with the operator's independent
// replay inside the same transaction as staging. Approval is always separate.
func (q *Queue) PrepareWorkspace(now time.Time, exchange []byte, report Report, limit int, raw []byte) error {
	var h WorkspaceHandoff
	if len(raw) > MaxHandoffBytes || ingest.DecodeDocument(raw, &h) != nil {
		return errHandoff
	}
	digest, err := evidence.HashJSON(raw)
	if err != nil || digest == "" {
		return errHandoff
	}
	return q.prepare(now, exchange, report, limit, digest)
}
