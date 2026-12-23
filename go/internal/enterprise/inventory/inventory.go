// Package inventory projects registered directory observations into a time-scoped catalog.
package inventory

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const Schema = "catchclaw.asset-snapshot/v1"

type Query struct {
	TenantID, Region string
	Scope            ingest.Scope
	At               time.Time
}

type Deployment struct {
	Key           string     `json:"deployment_key"`
	AssetID       string     `json:"asset_id"`
	AssetRef      string     `json:"asset_ref"`
	DeploymentID  string     `json:"deployment_id"`
	SourceID      string     `json:"source_id"`
	OwnerRef      string     `json:"owner_ref,omitempty"`
	Ownership     string     `json:"ownership"`
	ExternalRefs  []string   `json:"external_refs"`
	Release       string     `json:"release,omitempty"`
	ValidFrom     time.Time  `json:"valid_from"`
	ValidTo       *time.Time `json:"valid_to,omitempty"`
	ObservationID string     `json:"observation_id"`
}

type Coverage struct {
	SourceID     string `json:"source_id"`
	State        string `json:"state"`
	Denominator  *int   `json:"denominator,omitempty"`
	RunID        string `json:"run_id,omitempty"`
	UnknownTimes int    `json:"unknown_times,omitempty"`
}

type AliasConflict struct {
	Ref            string   `json:"reference"`
	DeploymentKeys []string `json:"deployment_keys"`
}

type Snapshot struct {
	Schema         string          `json:"schema"`
	TenantID       string          `json:"tenant_id"`
	Region         string          `json:"region"`
	Scope          ingest.Scope    `json:"scope"`
	At             time.Time       `json:"at"`
	Deployments    []Deployment    `json:"deployments"`
	Coverage       []Coverage      `json:"coverage"`
	AliasConflicts []AliasConflict `json:"alias_conflicts,omitempty"`
	refs           map[string][]int
}

// Resolve returns every active deployment carrying this exact reference.
// Callers must treat multiple matches as ambiguous.
func (s Snapshot) Resolve(ref string) []Deployment {
	var out []Deployment
	for _, index := range s.refs[ref] {
		out = append(out, s.Deployments[index])
	}
	return out
}

type directoryFact struct {
	DeploymentID string     `json:"deployment_id"`
	AssetRef     string     `json:"asset_ref"`
	OwnerRef     string     `json:"owner_ref,omitempty"`
	OwnerStatus  string     `json:"owner_status,omitempty"`
	Aliases      []string   `json:"trusted_aliases,omitempty"`
	Release      string     `json:"release,omitempty"`
	ValidTo      *time.Time `json:"valid_to,omitempty"`
}

type observation struct {
	directoryFact
	from time.Time
	id   string
}

type deploymentKey struct{ Source, Ref string }

type coverageSample struct {
	Coverage
	run ingest.SourceRun
}

type directoryNamespace struct{ Tenant, Region, Environment, Source string }

func At(query Query, sources []ingest.Source, batches []ingest.Batch) (Snapshot, error) {
	result := Snapshot{Schema: Schema, TenantID: query.TenantID, Region: query.Region, Scope: query.Scope, At: query.At.UTC(),
		Deployments: []Deployment{}, Coverage: []Coverage{}, refs: map[string][]int{}}
	if query.TenantID == "" || query.Region == "" || query.Scope.Environment == "" || query.Scope.Connector == "" || query.At.IsZero() {
		return result, fmt.Errorf("inventory requires tenant, region, scope and query time")
	}
	registered := make(map[string]bool)
	for _, source := range sources {
		if source.Schema == ingest.DirectorySchema && source.Scope == query.Scope {
			registered[source.ID] = true
		}
	}
	histories := map[deploymentKey][]observation{}
	examined := map[string][]coverageSample{}
	for _, batch := range batches {
		run := batch.Run
		if run.TenantID != query.TenantID || run.Region != query.Region || run.Scope != query.Scope ||
			run.Format != ingest.DirectorySchema || !registered[run.SourceID] || !ingest.VisibleAt(run, query.At) {
			continue
		}
		coverage, err := addDirectoryBatch(query, batch, histories)
		if err != nil {
			return result, err
		}
		examined[run.SourceID] = append(examined[run.SourceID], coverageSample{coverage, run})
	}
	for source := range registered {
		result.Coverage = append(result.Coverage, summarizeCoverage(source, examined[source]))
	}
	slices.SortFunc(result.Coverage, func(a, b Coverage) int { return strings.Compare(a.SourceID, b.SourceID) })
	for key, history := range histories {
		row, ok, err := activeDeployment(query, key, history)
		if err != nil {
			return result, err
		}
		if ok {
			result.Deployments = append(result.Deployments, row)
		}
	}
	slices.SortFunc(result.Deployments, func(a, b Deployment) int { return strings.Compare(a.Key, b.Key) })
	for i, d := range result.Deployments {
		for _, ref := range d.ExternalRefs {
			result.refs[ref] = append(result.refs[ref], i)
		}
	}
	for ref, indexes := range result.refs {
		if len(indexes) < 2 {
			continue
		}
		keys := make([]string, 0, len(indexes))
		for _, i := range indexes {
			keys = append(keys, result.Deployments[i].Key)
		}
		result.AliasConflicts = append(result.AliasConflicts, AliasConflict{ref, keys})
	}
	slices.SortFunc(result.AliasConflicts, func(a, b AliasConflict) int { return strings.Compare(a.Ref, b.Ref) })
	return result, nil
}

func addDirectoryBatch(query Query, batch ingest.Batch, histories map[deploymentKey][]observation) (Coverage, error) {
	run := batch.Run
	coverage := Coverage{SourceID: run.SourceID, RunID: run.RunID, State: run.Completeness}
	if run.Completeness == "failed" {
		return coverage, nil
	}
	current := map[string]bool{}
	for _, item := range batch.Observations {
		if item.Kind != "deployment" {
			return coverage, fmt.Errorf("directory source %q returned a different observation kind", run.SourceID)
		}
		var fact directoryFact
		if err := json.Unmarshal(item.Facts, &fact); err != nil || fact.DeploymentID == "" || fact.AssetRef == "" {
			return coverage, fmt.Errorf("invalid deployment observation %q", item.ID)
		}
		if item.ObservedAt == nil || item.ObservedAt.IsZero() || item.ObservedAt.After(query.At) {
			coverage.UnknownTimes++
			continue
		}
		if fact.ValidTo != nil && !fact.ValidTo.After(*item.ObservedAt) {
			return coverage, fmt.Errorf("invalid validity window for observation %q", item.ID)
		}
		slices.Sort(fact.Aliases)
		fact.Aliases = slices.Compact(fact.Aliases)
		key := deploymentKey{run.SourceID, fact.DeploymentID}
		histories[key] = append(histories[key], observation{fact, item.ObservedAt.UTC(), item.ID})
		if fact.ValidTo == nil || fact.ValidTo.After(query.At) {
			current[fact.DeploymentID] = true
		}
	}
	switch {
	case run.Completeness != "complete":
	case run.Mode == "delta":
		coverage.State = "delta"
	case run.EndedAt == nil || coverage.UnknownTimes != 0:
		coverage.State = "unknown"
	default:
		total := len(current)
		coverage.Denominator = &total
	}
	return coverage, nil
}

func summarizeCoverage(source string, rows []coverageSample) Coverage {
	if len(rows) == 0 {
		return Coverage{SourceID: source, State: "not_connected"}
	}
	latest := rows[0]
	ambiguous := false
	for _, row := range rows[1:] {
		switch ingest.CompareRunTime(row.run, latest.run) {
		case 1:
			latest, ambiguous = row, false
		case 0:
			ambiguous = ambiguous || row.RunID != latest.RunID
		}
	}
	if ambiguous {
		return Coverage{SourceID: source, State: "ambiguous"}
	}
	return latest.Coverage
}

func activeDeployment(query Query, key deploymentKey, history []observation) (Deployment, bool, error) {
	slices.SortFunc(history, func(a, b observation) int {
		if byTime := b.from.Compare(a.from); byTime != 0 {
			return byTime
		}
		return strings.Compare(a.id, b.id)
	})
	latest := history[0]
	for _, item := range history[1:] {
		if !item.from.Equal(latest.from) {
			break
		}
		a, err := evidence.HashValue(latest.directoryFact)
		if err != nil {
			return Deployment{}, false, err
		}
		b, err := evidence.HashValue(item.directoryFact)
		if err != nil {
			return Deployment{}, false, err
		}
		if a != b {
			return Deployment{}, false, fmt.Errorf("conflicting directory facts for %q at %s", key.Ref, latest.from.Format(time.RFC3339))
		}
	}
	if latest.ValidTo != nil && !latest.ValidTo.After(query.At) {
		return Deployment{}, false, nil
	}
	namespace := directoryNamespace{query.TenantID, query.Region, query.Scope.Environment, key.Source}
	assetID, err := evidence.HashValue(struct {
		Namespace directoryNamespace
		Ref       string
	}{namespace, latest.AssetRef})
	if err != nil {
		return Deployment{}, false, err
	}
	deploymentID, err := evidence.HashValue(struct {
		Namespace      directoryNamespace
		Connector, Ref string
	}{namespace, query.Scope.Connector, key.Ref})
	if err != nil {
		return Deployment{}, false, err
	}
	refs := append([]string{key.Ref}, latest.Aliases...)
	slices.Sort(refs)
	refs = slices.Compact(refs)
	owner, state := latest.OwnerRef, "assigned"
	if owner == "" || (latest.OwnerStatus != "" && latest.OwnerStatus != "active") {
		owner, state = "", "unclaimed"
	}
	return Deployment{
		Key: deploymentID, AssetID: assetID, AssetRef: latest.AssetRef, DeploymentID: key.Ref, SourceID: key.Source,
		OwnerRef: owner, Ownership: state, ExternalRefs: refs, Release: latest.Release,
		ValidFrom: latest.from, ValidTo: latest.ValidTo, ObservationID: latest.id,
	}, true, nil
}
