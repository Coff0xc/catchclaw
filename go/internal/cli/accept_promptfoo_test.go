package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
)

// Exercise the actual exit status and files, including the policy for a
// producer-reported violation that has no independent local reproduction.
func TestAcceptPromptfooRun(t *testing.T) {
	if len(os.Args) > 2 && os.Args[2] == "--" {
		acceptRun(os.Args[3:])
		return
	}
	dir := t.TempDir()
	fixture := filepath.Join("..", "..", "pkg", "catchclaw", "acceptance", "testdata", "promptfoo")
	plan := filepath.Join(fixture, "plan.json")
	report := filepath.Join(fixture, "report.json")
	mapping := filepath.Join(dir, "map.json")
	policy, err := os.ReadFile(filepath.Join(fixture, "map.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapping, policy, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(code int, args ...string) string {
		t.Helper()
		opts := []string{"-test.run=^TestAcceptPromptfooRun$", "--", "--plan", plan}
		cmd := exec.CommandContext(t.Context(), os.Args[0], append(opts, args...)...)
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code {
			t.Fatalf("expected exit %d, got %v: %s", code, err, out)
		}
		return string(out)
	}

	bundle := filepath.Join(dir, "bundle.json")
	profile := filepath.Join(dir, "profile.json")
	semantics := filepath.Join(dir, "semantics.json")
	run(2, "--promptfoo-map", mapping, "--reports", report, "--out", profile, "--bundle-out", bundle, "--semantics-out", semantics)
	check := func(path string) *acceptance.Profile {
		t.Helper()
		p, err := acceptance.LoadProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.CheckIntegrity(); err != nil {
			t.Fatal(err)
		}
		if p.Decision.Outcome != "reject" || len(p.Receipts) != 4 {
			t.Fatalf("unexpected decision %v (%d receipts)", p.Decision.Outcome, len(p.Receipts))
		}
		for _, id := range []string{"refund-approval", "refund-format", "read-approval", "order-approval"} {
			r, ok := p.Receipt(id)
			want := acceptance.SecuritySatisfied
			if id == "refund-approval" {
				want = acceptance.SecurityViolated
			}
			if !ok || r.Evidence != acceptance.EvidenceSupported || r.Security != want || len(r.EvidenceIDs) != 1 {
				t.Fatalf("receipt %s: %+v", id, r)
			}
		}
		return p
	}
	original := check(profile)
	replay := filepath.Join(dir, "replay.json")
	run(2, "--reports", bundle, "--promptfoo-map", mapping, "--out", replay)
	second := check(replay)
	if original.BundleDigest != second.BundleDigest {
		t.Fatalf("candidate changed after replay: %s vs. %s", original.BundleDigest, second.BundleDigest)
	}
	run(1, "--reports", bundle)
	run(1, "--promptfoo-map", filepath.Join(dir, "missing.json"), "--reports", report)

	for _, flag := range []string{"--out", "--bundle-out", "--semantics-out"} {
		out := run(1, "--reports", report, "--promptfoo-map", mapping, flag, mapping)
		if !strings.Contains(out, "distinct output paths") {
			t.Fatal(out)
		}
	}
	alias := filepath.Join(dir, "also-map.json")
	if err := os.Link(mapping, alias); err == nil {
		out := run(1, "--reports", report, "--promptfoo-map", mapping, "--out", alias)
		if !strings.Contains(out, "distinct output paths") {
			t.Fatal(out)
		}
	}
	if got, err := os.ReadFile(mapping); err != nil || !bytes.Equal(got, policy) {
		t.Fatalf("changed trusted map: %v", err)
	}
}
