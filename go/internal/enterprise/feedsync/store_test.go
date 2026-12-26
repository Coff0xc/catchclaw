package feedsync

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"
)

func part(t *testing.T, name, kind string) []byte {
	t.Helper()
	raw, err := ScenarioPart(name, kind)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sampleInput(t *testing.T, name string) Input {
	t.Helper()
	in, err := scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func syncOnce(t *testing.T, path string, in Input, raw []byte) (Report, error) {
	t.Helper()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	return Sync(root, mustRaw(t, in.Contract), raw, in.At, in.KnownAt)
}

func runOnce(t *testing.T, path, scenario string) Report {
	t.Helper()
	out, err := syncOnce(t, path, sampleInput(t, scenario), part(t, scenario, "delivery"))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDurableRestart(t *testing.T) {
	path := t.TempDir()
	partial := runOnce(t, path, "interrupted")
	if partial.Sources[0].Cursor != "gateway-c2" || partial.Sources[1].Cursor != "external-c1" ||
		partial.Summary.NeedsEvidence != 5 || partial.Summary.PendingPages != 1 {
		t.Fatalf("partial %+v", partial)
	}
	if err := os.WriteFile(filepath.Join(path, stagePrefix+"crashed"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Reopen the directory in each call as a process restart would.
	recovered := runOnce(t, path, "resume")
	full := runOnce(t, t.TempDir(), "complete")
	if !reflect.DeepEqual(recovered, full) || !reflect.DeepEqual(full, project(t, "complete")) {
		t.Fatalf("recovered cursors/facts and full import differ %+v vs %+v", recovered.Sources, full.Sources)
	}
	in := sampleInput(t, "complete")
	status, err := syncOnce(t, path, in, part(t, "status", "delivery"))
	if err != nil || !reflect.DeepEqual(status, full) {
		t.Fatalf("status after reopen %v %+v", err, status.Summary)
	}
	duplicate := runOnce(t, path, "complete")
	if duplicate.Summary.Duplicates != 8 {
		t.Fatalf("wrong retry count %d", duplicate.Summary.Duplicates)
	}
	duplicate.Summary.Duplicates = 0
	if !reflect.DeepEqual(duplicate, full) {
		t.Fatal("duplicate mutated current facts")
	}
	if _, err := os.Stat(filepath.Join(path, frameName(3))); !os.IsNotExist(err) {
		t.Fatal("retry wrote an extra transaction")
	}
}

func TestMissedWindowCatchup(t *testing.T) {
	path := t.TempDir()
	blocked := runOnce(t, path, "missing-window")
	if len(blocked.Gaps) != 4 || blocked.Summary.Stale != 10 {
		t.Fatalf("gaps %+v", blocked.Gaps)
	}
	in := sampleInput(t, "missing-window")
	restored, err := syncOnce(t, path, in, part(t, "complete", "delivery"))
	if err != nil {
		t.Fatal(err)
	}
	if restored.State != "complete" || restored.Sources[0].Cursor != "gateway-c3" ||
		restored.Sources[1].Cursor != "external-c3" || restored.Summary.Duplicates != 4 {
		t.Fatalf("failed to drain buffered windows %+v", restored)
	}
	together := sampleInput(t, "complete")
	together.Pages = append(together.Pages, in.Pages[4:]...)
	together.At, together.KnownAt = in.At, in.KnownAt
	expected, err := Evaluate(mustRaw(t, together))
	if err != nil {
		t.Fatal(err)
	}
	restored.Summary.Duplicates = 0
	if !reflect.DeepEqual(restored, expected) {
		t.Fatal("gap recovery differs from complete direct replay")
	}
}

func TestPinContractAndClock(t *testing.T) {
	path := t.TempDir()
	baseline := runOnce(t, path, "default")
	empty := part(t, "status", "delivery")
	for name, change := range map[string]func(*Input){
		"scope":       func(in *Input) { in.Contract.Policy.TenantID = "other" },
		"destination": func(in *Input) { in.Contract.Policy.OutputDir = "new-location" },
		"asset":       func(in *Input) { in.Contract.Inventory.Revision = "new-assets" },
		"grant":       func(in *Input) { in.Contract.Grants[0].GrantRef = "new-grant" },
		"wider":       func(in *Input) { in.Contract.Grants[0].Window.ValidUntil = in.At.Add(48 * time.Hour) },
		"schedule":    func(in *Input) { in.Contract.PeriodSeconds = 123 },
		"backtime":    func(in *Input) { in.KnownAt = in.At },
		"effective":   func(in *Input) { in.At = in.At.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			in := sampleInput(t, "default")
			change(&in)
			if _, err := syncOnce(t, path, in, empty); err == nil {
				t.Fatal("receiver pins bypassed")
			}
		})
	}
	original := sampleInput(t, "default")
	for _, bad := range [][]byte{Sample(), part(t, "default", "contract"), mustRaw(t, baseline), []byte(`{"schema":"catchclaw.ingress-sync-delivery/v1","mode":"synthetic","pages":[],"at":"2026-12-20T12:02:00Z"}`)} {
		if _, err := syncOnce(t, path, original, bad); err == nil {
			t.Fatal("accepted sender-controlled contract, clock or result")
		}
	}
	current, err := syncOnce(t, path, original, empty)
	if err != nil || !reflect.DeepEqual(current, baseline) {
		t.Fatal("rejected input changed state")
	}
	revoked := runOnce(t, path, "revoked")
	if revoked.State != "blocked" || revoked.Summary.NeedsEvidence != 5 || len(revoked.Leads) != 0 {
		t.Fatal("grant withdrawal ignored")
	}
	original.KnownAt = revoked.KnownAt
	if _, err := syncOnce(t, path, original, empty); err == nil {
		t.Fatal("reopened withdrawn grant")
	}
	later := sampleInput(t, "revoked")
	later.KnownAt = later.KnownAt.Add(time.Minute)
	later.Contract.Grants[1].Window.RevokedAt = later.At
	if _, err := syncOnce(t, path, later, empty); err == nil {
		t.Fatal("moved withdrawal later")
	}
	if _, err := syncOnce(t, path, sampleInput(t, "revoked"), part(t, "corrected", "delivery")); err == nil {
		t.Fatal("new facts accepted after withdrawal")
	}
	if !reflect.DeepEqual(revoked, runOnce(t, path, "revoked")) {
		t.Fatal("withdrawal lost on restart")
	}
}

func TestCorrectionAndCorruptRecovery(t *testing.T) {
	path := t.TempDir()
	runOnce(t, path, "default")
	corrected := runOnce(t, path, "corrected")
	if !reflect.DeepEqual(corrected, project(t, "corrected")) {
		t.Fatal("persistent correction differs from replay")
	}
	if err := os.WriteFile(filepath.Join(path, frameName(2)), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := syncOnce(t, path, sampleInput(t, "corrected"), part(t, "status", "delivery")); err == nil {
		t.Fatal("corruption fell back to stale assessment")
	}
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, frameName(2)), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := syncOnce(t, other, sampleInput(t, "default"), part(t, "status", "delivery")); err == nil {
		t.Fatal("missing frame ignored")
	}
}

func TestConcurrentPublication(t *testing.T) {
	path := t.TempDir()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	in := sampleInput(t, "default")
	first := Delivery{Schema: DeliverySchema, Mode: synthetic, Pages: []Page{in.Pages[0].Page, in.Pages[1].Page}}
	second := Delivery{Schema: DeliverySchema, Mode: synthetic, Pages: []Page{in.Pages[2].Page, in.Pages[3].Page}}
	raw := [][]byte{mustRaw(t, first), mustRaw(t, second)}
	contract := mustRaw(t, in.Contract)
	errors := make([]error, 2)
	var workers sync.WaitGroup
	for i := range raw {
		workers.Go(func() { _, errors[i] = Sync(root, contract, raw[i], in.At, in.KnownAt) })
	}
	workers.Wait()
	for i, e := range errors {
		if e != nil {
			if _, err := Sync(root, contract, raw[i], in.At, in.KnownAt); err != nil {
				t.Fatal(err)
			}
		}
	}
	current, err := Sync(root, contract, part(t, "status", "delivery"), in.At, in.KnownAt)
	if err != nil || !reflect.DeepEqual(current, project(t, "default")) {
		t.Fatalf("lost concurrent source window %v", err)
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) != 2 || !slices.Equal([]string{entries[0].Name(), entries[1].Name()}, []string{frameName(1), frameName(2)}) {
		t.Fatalf("unexpected publication count %v %v", entries, err)
	}
}
