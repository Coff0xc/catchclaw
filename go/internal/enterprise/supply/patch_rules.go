package supply

import (
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

type reviewAdvisory struct {
	component  ingest.SupplyComponent
	id, status string
	noticeRef  string
	scheme     string
	statements []ingest.SupplyVersionStatement
	patches    []ingest.SupplyPatchStatement
	proof      sourceview.Citation
	legacy     bool
}

func legacyAdvisories(view sourceview.Snapshot[ingest.SupplyAdvisory]) []reviewAdvisory {
	out := make([]reviewAdvisory, 0, len(view.Rows))
	for _, row := range view.Rows {
		a := reviewAdvisory{component: row.Fact.SupplyComponent, id: row.Fact.AdvisoryID, status: row.Fact.Status,
			proof: row.Proof, legacy: true, scheme: ingest.ExactVersionScheme}
		for _, release := range row.Fact.Releases {
			a.statements = append(a.statements, ingest.SupplyVersionStatement{
				SupplyVersionSelector: ingest.SupplyVersionSelector{Version: release.Version}, State: release.State,
			})
		}
		out = append(out, a)
	}
	return out
}

func versionedAdvisories(view sourceview.Snapshot[ingest.SupplyAdvisoryV2]) []reviewAdvisory {
	out := make([]reviewAdvisory, 0, len(view.Rows))
	for _, row := range view.Rows {
		out = append(out, reviewAdvisory{component: row.Fact.SupplyComponent, id: row.Fact.AdvisoryID,
			status: row.Fact.Status, noticeRef: row.Fact.NoticeRef, scheme: row.Fact.VersionScheme, statements: row.Fact.Statements,
			patches: row.Fact.Patches, proof: row.Proof})
	}
	return out
}

func (a reviewAdvisory) classify(version string) (decision, reason string, statements []ingest.SupplyVersionStatement) {
	if a.status == "withdrawn" {
		return "needs_evidence", "vendor_advisory_withdrawn", nil
	}
	if version == "" {
		return "needs_evidence", "deployed_version_unknown", nil
	}
	var states []string
	unsupported := false
	for _, statement := range a.statements {
		match, comparable := statement.Matches(version)
		unsupported = unsupported || !comparable
		if match {
			statements = append(statements, statement)
			if !slices.Contains(states, statement.State) {
				states = append(states, statement.State)
			}
		}
	}
	switch {
	case len(states) > 1:
		return "needs_evidence", "conflicting_version_statements", statements
	case len(states) == 1 && states[0] == "under_investigation":
		return "needs_evidence", "vendor_investigating", statements
	case len(states) == 1:
		return states[0], "vendor_version_statement", statements
	case unsupported:
		return "needs_evidence", "version_scheme_unsupported", nil
	default:
		return "needs_evidence", "version_not_covered_by_advisory", nil
	}
}

type PatchRecommendation struct {
	TargetVersion string                       `json:"target_version"`
	PatchRef      string                       `json:"patch_ref"`
	NoticeRef     string                       `json:"notice_ref"`
	AuthorityRef  string                       `json:"authority_ref"`
	AppliesTo     ingest.SupplyVersionSelector `json:"applies_to"`
	Evidence      sourceview.Citation          `json:"evidence"`
}

// choosePatch requires an explicit applicable, available vendor path and
// unambiguous confirmation that the target release is fixed. No version
// ordering is used to select a preferred target.
func (a reviewAdvisory) choosePatch(version, authority string) (*PatchRecommendation, string) {
	if a.legacy || len(a.patches) == 0 {
		return nil, "vendor_patch_path_missing"
	}
	matched := map[string]ingest.SupplyPatchStatement{}
	references := map[string]ingest.SupplyPatchStatement{}
	conflictingReferences := map[string]bool{}
	unsupported := false
	for _, patch := range a.patches {
		if previous, exists := references[patch.PatchRef]; exists &&
			(previous.TargetVersion != patch.TargetVersion || previous.Availability != patch.Availability) {
			conflictingReferences[patch.PatchRef] = true
		}
		references[patch.PatchRef] = patch
		applies, comparable := patch.AppliesTo.Matches(version)
		unsupported = unsupported || !comparable
		if !applies {
			continue
		}
		if previous, exists := matched[patch.PatchRef]; exists && previous != patch {
			return nil, "vendor_patch_conflicting"
		}
		matched[patch.PatchRef] = patch
	}
	switch {
	case len(matched) == 0 && unsupported:
		return nil, "patch_applicability_unknown"
	case len(matched) == 0:
		return nil, "vendor_patch_not_applicable"
	case len(matched) > 1:
		return nil, "multiple_vendor_patch_paths"
	}
	for _, patch := range matched {
		if conflictingReferences[patch.PatchRef] {
			return nil, "vendor_patch_conflicting"
		}
		if patch.Availability != "available" {
			return nil, "vendor_patch_availability_unconfirmed"
		}
		target, _, _ := a.classify(patch.TargetVersion)
		if patch.TargetVersion == version || target != "fixed" {
			return nil, "target_fix_not_confirmed"
		}
		return &PatchRecommendation{TargetVersion: patch.TargetVersion, PatchRef: patch.PatchRef,
			NoticeRef: a.noticeRef, AuthorityRef: authority, AppliesTo: patch.AppliesTo, Evidence: a.proof}, "vendor_applicable_fix"
	}
	return nil, "vendor_patch_path_missing"
}
