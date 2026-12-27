package supply

import (
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

func TestNumericVersionProfileEdges(t *testing.T) {
	interval := ingest.SupplyVersionSelector{MinInclusive: "1.2.3", MaxExclusive: "2.0.0"}
	if !interval.Valid(ingest.NumericVersionScheme) || interval.Valid(ingest.ExactVersionScheme) {
		t.Fatal("numeric range accepted outside its explicit scheme")
	}
	for _, c := range []struct {
		version      string
		match, known bool
	}{
		{"1.2.2", false, true}, {"1.2.3", true, true}, {"1.99.0", true, true},
		{"2.0.0", false, true}, {"2.0.1", false, true},
		{"1.2.3-rc1", false, false}, {"v1.2.3", false, false}, {"1.2", false, false},
		{"1.02.3", false, false}, {"1.2.3+build", false, false}, {"1.2.18446744073709551616", false, false},
		{"1.+2.3", false, false}, {"", false, false},
	} {
		match, known := interval.Matches(c.version)
		if match != c.match || known != c.known {
			t.Fatal("numeric bound/unsupported version rule", c, match, known)
		}
	}
	for _, invalid := range []ingest.SupplyVersionSelector{
		{MinInclusive: "2.0.0", MaxExclusive: "1.0.0"},
		{MinInclusive: "1.0.0", MaxExclusive: "1.0.0"},
		{MinInclusive: "1.0.0"},
		{MinInclusive: "1.0.0", MaxExclusive: "2.0.0", Version: "1.1.0"},
		{MinInclusive: "1.0.0-rc", MaxExclusive: "2.0.0"},
	} {
		if invalid.Valid(ingest.NumericVersionScheme) {
			t.Fatal("malformed range accepted", invalid)
		}
	}
	exact := ingest.SupplyVersionSelector{Version: "release-A"}
	if match, known := exact.Matches("release-a"); match || !known {
		t.Fatal("exact version alias was normalized")
	}
}

func statement(version, state string) ingest.SupplyVersionStatement {
	return ingest.SupplyVersionStatement{SupplyVersionSelector: ingest.SupplyVersionSelector{Version: version}, State: state}
}

func patch(from, to, ref, availability string) ingest.SupplyPatchStatement {
	return ingest.SupplyPatchStatement{AppliesTo: ingest.SupplyVersionSelector{Version: from}, TargetVersion: to,
		PatchRef: ref, Availability: availability}
}

func TestPatchCandidatesRequireUniqueAvailableConfirmedFix(t *testing.T) {
	for _, c := range []struct {
		name, reason string
		patches      []ingest.SupplyPatchStatement
		statements   []ingest.SupplyVersionStatement
	}{
		{"unique", "vendor_applicable_fix", []ingest.SupplyPatchStatement{patch("v1", "v2", "fix-a", "available")}, nil},
		{"none", "vendor_patch_path_missing", nil, nil},
		{"wrong origin version", "vendor_patch_not_applicable", []ingest.SupplyPatchStatement{patch("v0", "v2", "fix-a", "available")}, nil},
		{"unknown availability", "vendor_patch_availability_unconfirmed", []ingest.SupplyPatchStatement{patch("v1", "v2", "fix-a", "unknown")}, nil},
		{"withdrawn patch", "vendor_patch_availability_unconfirmed", []ingest.SupplyPatchStatement{patch("v1", "v2", "fix-a", "withdrawn")}, nil},
		{"not explicitly fixed", "target_fix_not_confirmed", []ingest.SupplyPatchStatement{patch("v1", "v3", "fix-a", "available")}, nil},
		{"same version", "target_fix_not_confirmed", []ingest.SupplyPatchStatement{patch("v1", "v1", "fix-a", "available")}, nil},
		{"conflicting patch", "vendor_patch_conflicting", []ingest.SupplyPatchStatement{patch("v1", "v2", "fix-a", "available"), patch("v1", "v2", "fix-a", "withdrawn")}, nil},
		{"contradictory reference across branches", "vendor_patch_conflicting",
			[]ingest.SupplyPatchStatement{patch("v1", "v2", "fix-a", "available"), patch("other", "v3", "fix-a", "available")}, nil},
		{"two vendor paths", "multiple_vendor_patch_paths", []ingest.SupplyPatchStatement{patch("v1", "v2", "fix-a", "available"), patch("v1", "v2", "fix-b", "available")}, nil},
		{"same path retry", "vendor_applicable_fix", []ingest.SupplyPatchStatement{patch("v1", "v2", "fix-a", "available"), patch("v1", "v2", "fix-a", "available")}, nil},
		{"conflicting target", "target_fix_not_confirmed", []ingest.SupplyPatchStatement{patch("v1", "v2", "fix-a", "available")},
			[]ingest.SupplyVersionStatement{statement("v1", "affected"), statement("v2", "fixed"), statement("v2", "affected")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			statements := c.statements
			if statements == nil {
				statements = []ingest.SupplyVersionStatement{statement("v1", "affected"), statement("v2", "fixed")}
			}
			advisory := reviewAdvisory{status: "active", noticeRef: "notice", statements: statements, patches: c.patches}
			got, reason := advisory.choosePatch("v1", "vendor")
			if reason != c.reason || (got != nil) != (reason == "vendor_applicable_fix") {
				t.Fatal("unexpected vendor patch result", got, reason)
			}
		})
	}
}

func TestExplicitOpaqueAndInvestigatingStatements(t *testing.T) {
	a := reviewAdvisory{status: "active", statements: []ingest.SupplyVersionStatement{
		{SupplyVersionSelector: ingest.SupplyVersionSelector{MinInclusive: "1.0.0", MaxExclusive: "2.0.0"}, State: "affected"},
		statement("1.2.3-rc1", "unaffected"), statement("pending-vendor", "under_investigation"),
	}}
	for _, c := range []struct{ version, state, reason string }{
		{"1.2.3-rc1", "unaffected", "vendor_version_statement"},
		{"1.2.3-rc2", "needs_evidence", "version_scheme_unsupported"},
		{"pending-vendor", "needs_evidence", "vendor_investigating"},
		{"", "needs_evidence", "deployed_version_unknown"},
	} {
		state, reason, _ := a.classify(c.version)
		if state != c.state || reason != c.reason {
			t.Fatal("unexpected version classification", c, state, reason)
		}
	}
}

func TestNoRepairedVersionInferredFromNoticeCorrection(t *testing.T) {
	base := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	f := PatchFinding{Decision: "affected", Runtime: &ingest.SupplyRuntime{EffectiveRevision: "one", ResolvedVersion: "1"},
		Evidence: []sourceview.Citation{{Role: "runtime", ObservedAt: base}}}
	var history patchHistory
	history.observe(&f)
	f.Decision = "fixed"
	history.observe(&f)
	if f.ObservedFix || !history.fixed.at.IsZero() {
		t.Fatal("changed advisory status fabricated a deployed repair")
	}
	f.Decision = "affected"
	f.Evidence[0].ObservedAt = base.Add(time.Hour)
	history.observe(&f)
	if f.Recurred {
		t.Fatal("no independently observed fixed revision existed")
	}
}
