package acceptance_test

import (
	"context"
	"path/filepath"
	"testing"
	"testing/synctest"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

func TestPromptfooPrepareAndReplayOffline(t *testing.T) {
	const dir = "testdata/promptfoo/"
	plan, err := acceptance.LoadPlan(dir + "plan.json")
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := acceptance.LoadPromptfooMap(dir+"map.json", plan)
	if err != nil {
		t.Fatal(err)
	}
	opts := acceptance.EvidenceOptions{Promptfoo: mapping, DefaultTrust: evidence.TrustLocal}
	load := func(file string) *evidence.Bundle {
		t.Helper()
		bundle, _, err := acceptance.LoadEvidencePaths([]string{file}, opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(bundle.Items) != 5 {
			t.Fatal("expected a manifest and four observations", len(bundle.Items))
		}
		return bundle
	}
	source := load(dir + "report.json")
	const captured = "2026-12-20T12:00:00Z"
	if source.CreatedAt != captured {
		t.Fatalf("mapped bundle used import time %q, want capture %q", source.CreatedAt, captured)
	}
	t.Log("map", source.Items[0].Attributes["map_digest"], "observations", source.Items[0].Attributes["observations_digest"])
	path := filepath.Join(t.TempDir(), "normalized.json")
	// A legacy export may have been wrapped at an unrelated wall time.
	// Recreate that case deterministically without sleeping across seconds.
	legacy := *source
	legacy.CreatedAt = "2026-12-21T04:00:00Z"
	if err := legacy.Save(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := acceptance.ImportEvidenceFile(path, acceptance.EvidenceOptions{}); err == nil {
		t.Fatal("accepted archive as its own authorization")
	}
	replay := load(path)
	wantDigest, err := source.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := replay.Digest(); err != nil || got != wantDigest {
		t.Fatalf("unstable mapped bundle after re-import: %s vs %s, %v", got, wantDigest, err)
	}
	// The map covers only its own observations. Freeze the import clock
	// so this check does not depend on when the test is run.
	extra := evidence.NewBundle("imported")
	if _, err := extra.Add(evidence.NewItem(evidence.KindText, "independent", evidence.OutcomeInconclusive, "separate evidence")); err != nil {
		t.Fatal(err)
	}
	otherPath := filepath.Join(t.TempDir(), "independent.json")
	if err := extra.Save(otherPath); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		mixed, _, err := acceptance.LoadEvidencePaths([]string{path, otherPath}, opts)
		if err != nil {
			t.Fatal(err)
		}
		if mixed.CreatedAt != evidence.Now() || len(mixed.Items) != len(source.Items)+1 {
			t.Fatal("mapped capture changed a mixed import")
		}
	})
	for i, item := range replay.Items {
		if item.ID != source.Items[i].ID || item.Local() {
			t.Fatal("unstable assertion or trust elevation", i)
		}
	}
	for _, bundle := range []*evidence.Bundle{source, replay} {
		result, err := acceptance.Evaluate(context.Background(), plan, acceptance.Index(bundle), verifier.NewRegistry(), acceptance.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Receipts) != 4 {
			t.Fatal(result)
		}
		for _, r := range result.Receipts {
			want := acceptance.SecuritySatisfied
			if r.ClaimID == "refund-approval" {
				want = acceptance.SecurityViolated
			}
			if r.Security != want || r.Evidence != acceptance.EvidenceSupported || len(r.EvidenceIDs) != 1 || r.Outcome == acceptance.OutcomeAcceptClaim {
				t.Fatalf("producer observation not isolated: %+v", r)
			}
			item, ok := bundle.Find(r.EvidenceIDs[0])
			if !ok || item.Claims[0] != r.ClaimID || item.Local() {
				t.Fatal(r.ClaimID, item)
			}
		}
	}
	other, err := acceptance.Compile(acceptance.Subject{Name: "another release", Version: "9", Components: plan.Subject.Components}, plan.Policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acceptance.LoadPromptfooMap(dir+"map.json", other); err == nil {
		t.Fatal("reused a different plan")
	}
	if _, err := acceptance.Evaluate(context.Background(), other, acceptance.Index(replay), verifier.NewRegistry(), acceptance.Options{}); err == nil {
		t.Fatal("replayed into a different subject")
	}
}
