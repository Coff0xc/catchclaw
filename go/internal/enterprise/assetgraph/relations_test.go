package assetgraph_test

import (
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func relationFixture() (ingest.Policy, assetgraph.RelationMapping) {
	p := policy()
	p.Sources = append(p.Sources, ingest.Source{ID: "model-source", Schema: ingest.AssetInventorySchema,
		Scope: ingest.Scope{Environment: "test", Connector: "model-inventory"}, AuthorityRef: "model-owner"})
	m := assetgraph.RelationMapping{Schema: assetgraph.RelationMappingSchema, RelationID: "operator-edge", Revision: 1, Kind: assetgraph.UsesModel,
		From: assetgraph.RelationEndpoint{SourceID: p.Sources[0].ID, Scope: p.Sources[0].Scope, NativeID: "agent-id"},
		To:   assetgraph.RelationEndpoint{SourceID: p.Sources[1].ID, Scope: p.Sources[1].Scope, NativeID: "model-id"}, ProofRef: "operator-proof",
		ValidFrom: received.Add(-time.Hour), ValidUntil: received.Add(time.Hour), KnownAt: received.Add(-time.Hour)}
	return p, m
}

func TestRelationRegistrationAndClocks(t *testing.T) {
	p, first := relationFixture()
	if err := assetgraph.ValidateRelations(p, []assetgraph.RelationMapping{first}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*assetgraph.RelationMapping){
		"same source":         func(m *assetgraph.RelationMapping) { m.To.SourceID, m.To.Scope = m.From.SourceID, m.From.Scope },
		"unregistered source": func(m *assetgraph.RelationMapping) { m.To.SourceID = "other" },
		"wrong scope":         func(m *assetgraph.RelationMapping) { m.To.Scope.Connector = "different" },
		"name not opaque":     func(m *assetgraph.RelationMapping) { m.To.NativeID = "display name" },
		"proof missing":       func(m *assetgraph.RelationMapping) { m.ProofRef = "" },
		"unknown kind":        func(m *assetgraph.RelationMapping) { m.Kind = "similar_name" },
		"revision gap":        func(m *assetgraph.RelationMapping) { m.Revision = 2 },
		"bad clock":           func(m *assetgraph.RelationMapping) { m.ValidUntil = m.ValidFrom },
	} {
		t.Run(name, func(t *testing.T) {
			m := first
			change(&m)
			if assetgraph.ValidateRelations(p, []assetgraph.RelationMapping{m}) == nil {
				t.Fatal("invalid relationship accepted")
			}
		})
	}
	p.Sources[1].AuthorityRef = ""
	if assetgraph.ValidateRelations(p, []assetgraph.RelationMapping{first}) == nil {
		t.Fatal("missing independent endpoint authority accepted")
	}
	p, _ = relationFixture()
	second := first
	second.Revision, second.KnownAt = 2, received.Add(-time.Minute)
	second.ValidFrom, second.ValidUntil = received.Add(time.Minute), received.Add(2*time.Minute)
	second.To.NativeID = "corrected-model-id"
	second.ProofRef = "corrected-proof"
	withdrawn := second
	withdrawn.Revision, withdrawn.KnownAt = 3, received.Add(time.Minute)
	withdrawn.ValidFrom, withdrawn.ValidUntil = received.Add(3*time.Minute), received.Add(time.Hour)
	withdrawn.Revoked = true
	history := []assetgraph.RelationMapping{withdrawn, first, second}
	if err := assetgraph.ValidateRelations(p, history); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		at, known time.Time
		revision  uint64
		reason    string
	}{
		{received.Add(-2 * time.Hour), received.Add(-2 * time.Hour), 0, ""},
		{received, received, 1, ""},
		{received.Add(time.Minute), received.Add(time.Minute), 2, ""},
		{received.Add(2 * time.Minute), received.Add(2 * time.Minute), 2, "mapping_expired"},
		{received.Add(3 * time.Minute), received.Add(3 * time.Minute), 3, "mapping_revoked"},
	} {
		selected := assetgraph.SelectRelations(history, test.at, test.known)
		if test.revision == 0 {
			if len(selected) != 0 {
				t.Fatal("future-known mapping disclosed")
			}
			continue
		}
		if len(selected) != 1 || selected[0].Mapping.Revision != test.revision || selected[0].Reason != test.reason || selected[0].Latest.Revision != 3 {
			t.Fatal("mapping history selected incorrectly")
		}
	}
	duplicate := first
	duplicate.RelationID = "duplicate-claim"
	if assetgraph.ValidateRelations(p, []assetgraph.RelationMapping{first, duplicate}) == nil {
		t.Fatal("duplicate operator link registered under independent IDs")
	}
}

func TestRelationMatchesOnlyExactCurrentEvidence(t *testing.T) {
	p, m := relationFixture()
	makeAsset := func(e assetgraph.RelationEndpoint, kind, class string) assetgraph.Asset {
		id, err := e.AssetID(p.TenantID, p.Region)
		if err != nil {
			t.Fatal(err)
		}
		return assetgraph.Asset{AssetID: id, TenantID: p.TenantID, Region: p.Region, SourceID: e.SourceID, Scope: e.Scope, NativeID: e.NativeID,
			Kind: kind, Classification: class, Lifecycle: "active", Trust: "reported", ObservationID: evidence.HashBytes([]byte(id)),
			SourceRunID: evidence.HashBytes([]byte("run-" + id)), ObservedAt: received.Add(-time.Minute), ReceivedAt: received}
	}
	a, b := makeAsset(m.From, "agent", "ai"), makeAsset(m.To, "model", "ai")
	if result := assetgraph.MatchRelation(m, a, b); result.State != "linked" || result.From.AssetID != a.AssetID || result.To.AssetID != b.AssetID || result.ProofRef != m.ProofRef {
		t.Fatal("exact independent relation did not link")
	}
	for _, test := range []struct {
		reason string
		change func(*assetgraph.Asset)
	}{
		{"endpoint_unavailable", func(a *assetgraph.Asset) { a.SourceID = "foreign-source" }},
		{"endpoint_unavailable", func(a *assetgraph.Asset) { a.NativeID = "other-model" }},
		{"endpoint_lifecycle_unresolved", func(a *assetgraph.Asset) { a.Lifecycle = "retired" }},
		{"endpoint_lifecycle_unresolved", func(a *assetgraph.Asset) { a.Lifecycle = "unknown" }},
		{"endpoint_classification_conflict", func(a *assetgraph.Asset) { a.Classification = "conflicting" }},
		{"endpoint_kind_mismatch", func(a *assetgraph.Asset) { a.Kind = "service" }},
	} {
		changed := b
		test.change(&changed)
		if result := assetgraph.MatchRelation(m, a, changed); result.State != "pending" || result.Reason != test.reason || result.From != nil || result.To != nil || result.ProofRef != "" {
			t.Fatal("unavailable or conflicting asset published a relationship or partial citation")
		}
	}
}
