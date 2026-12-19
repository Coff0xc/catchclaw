package baseline

import (
	"path/filepath"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/core"
)

func finding(target, module, title string, sev core.Severity, confidence string) core.Finding {
	f := core.NewFinding(target, module, title, sev, "desc")
	f.Confidence = confidence
	return f
}

func resultWith(findings ...core.Finding) []*core.ScanResult {
	result := core.NewScanResult(core.Target{Host: "10.0.0.1", Port: 8080})
	result.Findings = append(result.Findings, findings...)
	return []*core.ScanResult{result}
}

func TestFingerprintIsStableAcrossEvidenceAndTimestamp(t *testing.T) {
	a := finding("10.0.0.1:8080", "rce", "Remote Code Execution", core.High, core.ConfidenceSignal)
	b := finding("10.0.0.1:8080", "rce", "Remote Code Execution", core.High, core.ConfidenceConfirmed)
	b.Evidence = "different evidence"
	b.Timestamp = "2030-01-01T00:00:00Z"
	if Fingerprint(a) != Fingerprint(b) {
		t.Fatalf("fingerprint changed: %s != %s", Fingerprint(a), Fingerprint(b))
	}
	c := finding("10.0.0.1:8080", "other", "Remote Code Execution", core.High, core.ConfidenceSignal)
	if Fingerprint(a) == Fingerprint(c) {
		t.Fatal("different modules collided")
	}
}

func TestCompareNewUnchangedEscalatedResolved(t *testing.T) {
	stable := finding("10.0.0.1:8080", "auth", "Default credentials", core.High, core.ConfidenceSignal)
	upgraded := finding("10.0.0.1:8080", "ssrf", "SSRF", core.Medium, core.ConfidenceSignal)
	old := finding("10.0.0.1:8080", "old", "Old issue", core.Low, core.ConfidenceSignal)
	previous := Update(nil, resultWith(stable, upgraded, old))

	stableAgain := finding("10.0.0.1:8080", "auth", "Default credentials", core.High, core.ConfidenceSignal)
	upgradedConfirmed := finding("10.0.0.1:8080", "ssrf", "SSRF", core.Medium, core.ConfidenceConfirmed)
	fresh := finding("10.0.0.1:8080", "new", "Brand new", core.Critical, core.ConfidenceSignal)
	diff := Compare(previous, resultWith(stableAgain, upgradedConfirmed, fresh))

	if len(diff.New) != 1 || diff.New[0].Module != "new" {
		t.Fatalf("new = %#v", diff.New)
	}
	if len(diff.Unchanged) != 1 || diff.Unchanged[0].Module != "auth" {
		t.Fatalf("unchanged = %#v", diff.Unchanged)
	}
	if len(diff.Escalated) != 1 || diff.Escalated[0].Module != "ssrf" {
		t.Fatalf("escalated = %#v", diff.Escalated)
	}
	if len(diff.Resolved) != 1 || diff.Resolved[0].Module != "old" {
		t.Fatalf("resolved = %#v", diff.Resolved)
	}
}

func TestDeltaForFiltersByTarget(t *testing.T) {
	first := finding("10.0.0.1:8080", "a", "A", core.High, core.ConfidenceSignal)
	second := finding("10.0.0.2:8080", "b", "B", core.Low, core.ConfidenceSignal)
	previous := Update(nil, resultWith(first))
	diff := Compare(previous, resultWith(first, second))
	diff.BaselineFile = "baseline.json"

	deltaFirst := diff.DeltaFor("10.0.0.1:8080")
	if deltaFirst.New != 0 || deltaFirst.Unchanged != 1 {
		t.Fatalf("first delta = %#v", deltaFirst)
	}
	deltaSecond := diff.DeltaFor("10.0.0.2:8080")
	if deltaSecond.New != 1 || deltaSecond.Unchanged != 0 {
		t.Fatalf("second delta = %#v", deltaSecond)
	}
	if deltaSecond.BaselineFile != "baseline.json" {
		t.Fatalf("baseline file missing: %#v", deltaSecond)
	}
}

func TestUpdatePreservesFirstSeenAndDropsResolved(t *testing.T) {
	stable := finding("10.0.0.1:8080", "auth", "Default credentials", core.High, core.ConfidenceSignal)
	first := Update(nil, resultWith(stable))
	first.Entries[0].FirstSeen = "2026-01-01T00:00:00Z"
	second := Update(first, resultWith(stable))
	if len(second.Entries) != 1 {
		t.Fatalf("entries = %#v", second.Entries)
	}
	if second.Entries[0].FirstSeen != "2026-01-01T00:00:00Z" {
		t.Fatalf("first_seen not preserved: %q", second.Entries[0].FirstSeen)
	}
	empty := Update(second, resultWith())
	if len(empty.Entries) != 0 {
		t.Fatalf("resolved entries kept: %#v", empty.Entries)
	}
}

func TestDuplicatesPreferConfirmedAndHighestSeverity(t *testing.T) {
	signalLow := finding("10.0.0.1:8080", "prompt_inject", "Prompt injection (YAML payload)", core.Low, core.ConfidenceSignal)
	confirmedHigh := finding("10.0.0.1:8080", "prompt_inject", "Prompt injection (YAML payload)", core.High, core.ConfidenceConfirmed)
	snapshot := Update(nil, resultWith(signalLow, confirmedHigh))
	if len(snapshot.Entries) != 1 {
		t.Fatalf("entries = %#v", snapshot.Entries)
	}
	if snapshot.Entries[0].Severity != core.High || snapshot.Entries[0].Confidence != core.ConfidenceConfirmed {
		t.Fatalf("entry did not keep strongest duplicate: %#v", snapshot.Entries[0])
	}
	diff := Compare(snapshot, resultWith(confirmedHigh, signalLow))
	if len(diff.New) != 0 || len(diff.Unchanged) != 1 || diff.Unchanged[0].Severity != core.High {
		t.Fatalf("diff = %#v", diff)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	snapshot := Update(nil, resultWith(finding("10.0.0.1:8080", "rce", "RCE", core.Critical, core.ConfidenceConfirmed)))
	if err := snapshot.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Entries) != 1 || loaded.Entries[0].Module != "rce" {
		t.Fatalf("loaded = %#v", loaded.Entries)
	}
	if loaded.Version != SnapshotVersion {
		t.Fatalf("version = %d", loaded.Version)
	}
	optional, err := LoadOptional(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil || optional == nil || len(optional.Entries) != 0 {
		t.Fatalf("optional = %#v, err = %v", optional, err)
	}
}
