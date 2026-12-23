package verification

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Bump activityRuleVersion when correlation or authorization rules change in
// a way that would affect the output for unchanged operation inputs.
const (
	activityRuleVersion = "w12-activity-rules/v1"
	reuseSchema         = "catchclaw.activity-reuse/v1"
	maxReuseBytes       = 64 << 20
)

type reuseState struct {
	Schema string                    `json:"schema"`
	Policy string                    `json:"policy_ref"`
	Rules  string                    `json:"rule_version"`
	Rows   map[string]ActivityResult `json:"rows"`
}

type reuseEnvelope struct {
	Digest string          `json:"digest"`
	Body   json.RawMessage `json:"body"`
}

type ReuseStats struct {
	Hits   int    `json:"hits"`
	Misses int    `json:"misses"`
	Input  string `json:"input"`
}

// ActivityReuse stores derived rows for one authorized local scope. Loading
// and evidence collecting still run before any row can be reused.
type ActivityReuse struct {
	root  *os.Root
	name  string
	prior map[string]ActivityResult
	next  reuseState
	stats ReuseStats
}

func OpenActivityReuse(root *os.Root, policy ingest.Policy, query inventory.Query) (*ActivityReuse, error) {
	id, err := evidence.HashValue(struct {
		Tenant string
		Region string
		Scope  ingest.Scope
	}{query.TenantID, query.Region, query.Scope})
	if err != nil {
		return nil, err
	}
	policyRef, err := evidence.HashValue(policy)
	if err != nil {
		return nil, err
	}
	name := ".activity-reuse-" + strings.TrimPrefix(id, evidence.HashPrefix) + ".json"
	start := reuseState{Schema: reuseSchema, Policy: policyRef, Rules: activityRuleVersion, Rows: map[string]ActivityResult{}}
	reuse := &ActivityReuse{root: root, name: name, next: start, stats: ReuseStats{Input: "empty"}}
	prior, err := readReuseState(root, name)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		reuse.stats.Input = "discarded"
	case prior.Schema != start.Schema || prior.Policy != start.Policy || prior.Rules != start.Rules:
		reuse.stats.Input = "identity_changed"
	default:
		reuse.stats.Input = "available"
		reuse.prior = prior.Rows
	}
	return reuse, nil
}

func (r *ActivityReuse) Stats() ReuseStats { return r.stats }

func readReuseState(root *os.Root, name string) (reuseState, error) {
	var state reuseState
	f, err := root.Open(name)
	if err != nil {
		return state, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxReuseBytes {
		return state, fmt.Errorf("derived rows are not a bounded regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxReuseBytes+1))
	if err != nil {
		return state, err
	}
	var packet reuseEnvelope
	if len(raw) > maxReuseBytes || json.Unmarshal(raw, &packet) != nil || evidence.HashBytes(packet.Body) != packet.Digest ||
		json.Unmarshal(packet.Body, &state) != nil || state.Rows == nil {
		return state, fmt.Errorf("derived rows failed validation")
	}
	return state, nil
}

// Save publishes a rebuildable snapshot. An interrupted replacement or
// concurrent reader may recompute rows from the current source packets.
func (r *ActivityReuse) Save() error {
	body, err := json.Marshal(r.next)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(reuseEnvelope{Digest: evidence.HashBytes(body), Body: body})
	if err != nil {
		return err
	}
	if len(payload) >= maxReuseBytes {
		return fmt.Errorf("derived rows exceed the local size limit")
	}
	stage := ".activity-reuse-stage-" + rand.Text()
	f, err := r.root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer r.root.Remove(stage)
	_, writeErr := io.Copy(f, bytes.NewReader(payload))
	syncErr, closeErr := f.Sync(), f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := r.root.Remove(r.name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := r.root.Link(stage, r.name); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

// Discard removes only the derived snapshot after differential replay fails.
func (r *ActivityReuse) Discard() error {
	err := r.root.Remove(r.name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

type observedFact struct {
	At   *time.Time      `json:"at,omitempty"`
	Raw  json.RawMessage `json:"facts"`
	Refs []string        `json:"observation_refs"`
}

func observedFacts[T any](items []observation[T]) []observedFact {
	facts := make([]observedFact, 0, len(items))
	for _, item := range items {
		facts = append(facts, observedFact{At: item.at, Raw: item.facts, Refs: item.refs})
	}
	return facts
}

func (r *ActivityReuse) correlate(id string, group *correlation, settings func(ingest.Activity) Claim) ActivityResult {
	if r == nil {
		return correlateOne(id, group, settings)
	}
	var config Claim
	if len(group.calls) == 1 {
		config = settings(group.calls[0].value.Activity)
	}
	input, err := json.Marshal(struct {
		CorrelationID string
		Configuration Claim
		Calls         []observedFact
		Approvals     []observedFact
		Outcomes      []observedFact
	}{id, config, observedFacts(group.calls), observedFacts(group.approvals), observedFacts(group.outcomes)})
	if err != nil {
		r.stats.Misses++
		return correlateOne(id, group, settings)
	}
	key := evidence.HashBytes(input)
	if row, ok := r.prior[key]; ok {
		r.stats.Hits++
		row.businessProbe = commonBusinessProbe(group.outcomes)
		r.next.Rows[key] = row
		return row
	}
	r.stats.Misses++
	row := correlateOne(id, group, settings)
	r.next.Rows[key] = row
	return row
}
