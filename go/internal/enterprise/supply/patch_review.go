package supply

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/localreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type PatchCaptureRejection = localreview.Rejection
type PatchReceipt = localreview.Receipt

// PatchRuntimeConflict retains a unique authorized reported runtime record
// whose identity disagrees with the inventory binding. It is evidence for
// reconciliation, not an effective version of the inventory component.
type PatchRuntimeConflict struct {
	ReportedRuntime ingest.SupplyRuntime `json:"reported_runtime"`
	Evidence        sourceview.Citation  `json:"evidence"`
}

type PatchFinding struct {
	ingest.SupplySlot
	FindingID         string                          `json:"finding_id,omitempty"`
	AdvisoryID        string                          `json:"advisory_id,omitempty"`
	NoticeRef         string                          `json:"notice_ref,omitempty"`
	VendorStatus      string                          `json:"vendor_status,omitempty"`
	VersionScheme     string                          `json:"version_scheme,omitempty"`
	Dependency        *ingest.SupplyDependency        `json:"dependency,omitempty"`
	Runtime           *ingest.SupplyRuntime           `json:"runtime,omitempty"`
	RuntimeConflict   *PatchRuntimeConflict           `json:"runtime_conflict,omitempty"`
	Decision          string                          `json:"decision"`
	Reason            string                          `json:"reason_code"`
	MatchedStatements []ingest.SupplyVersionStatement `json:"matched_statements,omitempty"`
	PatchState        string                          `json:"patch_state"`
	PatchReason       string                          `json:"patch_reason_code"`
	Recommendation    *PatchRecommendation            `json:"recommendation,omitempty"`
	Evidence          []sourceview.Citation           `json:"evidence"`
	ObservedFix       bool                            `json:"fixed_version_observed_after_affected,omitempty"`
	Recurred          bool                            `json:"affected_version_recurred,omitempty"`
}

type PatchPointReport struct {
	PatchCheckpoint
	Coverage []sourceview.Coverage `json:"coverage"`
	Receipts []PatchReceipt        `json:"receipts"`
	Findings []PatchFinding        `json:"findings"`
}

type PatchReviewReport struct {
	Schema             string                  `json:"schema"`
	TenantID           string                  `json:"tenant_id"`
	Region             string                  `json:"region"`
	DataClass          string                  `json:"data_class"`
	Scope              ingest.Scope            `json:"scope"`
	ReviewedAt         time.Time               `json:"authorization_checked_at"`
	AuthorizationRef   string                  `json:"authorization_ref"`
	RegistrationDigest string                  `json:"registration_digest"`
	EvidenceDigest     string                  `json:"evidence_digest"`
	MaxAgeSeconds      int64                   `json:"max_age_seconds"`
	RejectedCaptures   []PatchCaptureRejection `json:"rejected_captures"`
	Checkpoints        []PatchPointReport      `json:"checkpoints"`
}

type patchReview struct {
	registration patchRegistration
	input        patchInput
	policy       ingest.Policy
	session      localreview.Session
}

// EvaluatePatchReview reads only caller-supplied documents. Current local
// authority must cover the review, the source collection and receipt clocks,
// and every requested effective/knowledge checkpoint.
func EvaluatePatchReview(registrationData, evidenceData []byte, now time.Time) (PatchReviewReport, error) {
	now = now.UTC()
	registration, err := parsePatchRegistration(registrationData, now)
	if err != nil {
		return PatchReviewReport{}, err
	}
	in, err := parsePatchInput(evidenceData, registration, now)
	if err != nil {
		return PatchReviewReport{}, err
	}
	registrationDigest, err := evidence.HashJSON(registrationData)
	if err != nil {
		return PatchReviewReport{}, err
	}
	evidenceDigest, err := evidence.HashJSON(evidenceData)
	if err != nil {
		return PatchReviewReport{}, err
	}
	session, err := localreview.Prepare(patchProfile, registration, in.Captures, now)
	if err != nil {
		return PatchReviewReport{}, err
	}
	review := patchReview{registration: registration, input: in, policy: session.Policy(), session: session}
	out := PatchReviewReport{
		Schema: PatchReportSchema, TenantID: registration.TenantID, Region: registration.Region, DataClass: registration.DataClass,
		Scope: registration.Scope, ReviewedAt: now, AuthorizationRef: registration.AuthorizationRef, RegistrationDigest: registrationDigest,
		EvidenceDigest: evidenceDigest, MaxAgeSeconds: in.MaxAgeSeconds, RejectedCaptures: session.Rejected, Checkpoints: []PatchPointReport{},
	}
	history := make(map[string]patchHistory)
	totalFindings := 0
	for _, point := range in.Checkpoints {
		report, err := review.point(point)
		if err != nil {
			return PatchReviewReport{}, err
		}
		totalFindings += len(report.Findings)
		if totalFindings > 8192 {
			return PatchReviewReport{}, fmt.Errorf("supply review combined finding limit exceeded")
		}
		for i := range report.Findings {
			f := &report.Findings[i]
			if f.FindingID != "" {
				h := history[f.FindingID]
				h.observe(f)
				history[f.FindingID] = h
			}
		}
		out.Checkpoints = append(out.Checkpoints, report)
	}
	return out, nil
}

type patchViews struct {
	inventory sourceview.Snapshot[ingest.SupplyDependency]
	runtime   sourceview.Snapshot[ingest.SupplyRuntime]
	vendor    sourceview.Coverage
	notices   []reviewAdvisory
	local     localreview.Point
}

func (r *patchReview) views(point PatchCheckpoint) (patchViews, error) {
	var views patchViews
	vendorSchema := ingest.SupplyAdvisoryV2Schema
	for _, source := range r.registration.Sources {
		if sourceRole(source.Schema) == "vendor" {
			vendorSchema = source.Schema
		}
	}
	views.local = r.session.At(point)
	batches := views.local.Batches
	q := sourceview.Query{Query: inventory.Query{TenantID: r.registration.TenantID, Region: r.registration.Region,
		Scope: r.registration.Scope, At: point.At}, KnownAt: point.KnownAt, MaxAge: time.Duration(r.input.MaxAgeSeconds) * time.Second}
	var err error
	views.inventory, err = sourceview.ReadSupplyReview[ingest.SupplyDependency](q, r.policy, batches, "inventory", ingest.SupplyInventorySchema, ingest.SupplyInventoryKind)
	if err != nil {
		return patchViews{}, err
	}
	views.runtime, err = sourceview.ReadSupplyReview[ingest.SupplyRuntime](q, r.policy, batches, "runtime", ingest.SupplyRuntimeSchema, ingest.SupplyRuntimeKind)
	if err != nil {
		return patchViews{}, err
	}
	if vendorSchema == ingest.SupplyAdvisorySchema {
		legacy, err := sourceview.ReadSupplyReview[ingest.SupplyAdvisory](q, r.policy, batches, "vendor", vendorSchema, ingest.SupplyAdvisoryKind)
		if err != nil {
			return patchViews{}, err
		}
		views.vendor, views.notices = legacy.Coverage, legacyAdvisories(legacy)
	} else {
		versioned, err := sourceview.ReadSupplyReview[ingest.SupplyAdvisoryV2](q, r.policy, batches, "vendor", vendorSchema, ingest.SupplyAdvisoryV2Kind)
		if err != nil {
			return patchViews{}, err
		}
		views.vendor, views.notices = versioned.Coverage, versionedAdvisories(versioned)
	}
	for _, coverage := range []*sourceview.Coverage{&views.inventory.Coverage, &views.runtime.Coverage, &views.vendor} {
		views.local.ApplyCoverage(coverage)
	}
	return views, nil
}

func (r *patchReview) point(point PatchCheckpoint) (PatchPointReport, error) {
	views, err := r.views(point)
	if err != nil {
		return PatchPointReport{}, err
	}
	report := PatchPointReport{PatchCheckpoint: point, Coverage: []sourceview.Coverage{views.inventory.Coverage, views.runtime.Coverage, views.vendor},
		Receipts: []PatchReceipt{}, Findings: []PatchFinding{}}
	report.Receipts = views.local.Receipts(report.Coverage)
	dependencies := groupRows(views.inventory.Rows, func(d ingest.SupplyDependency) ingest.SupplySlot { return d.SupplySlot })
	runtimes := groupRows(views.runtime.Rows, func(d ingest.SupplyRuntime) ingest.SupplySlot { return d.SupplySlot })
	notices := map[ingest.SupplyComponent][]reviewAdvisory{}
	for _, notice := range views.notices {
		notices[notice.component] = append(notices[notice.component], notice)
	}
	observedSlots := make(map[ingest.SupplySlot]bool, len(dependencies)+len(runtimes))
	for slot := range dependencies {
		observedSlots[slot] = true
	}
	// A current authorized runtime export may describe a dependency omitted
	// from the inventory. Preserve that evidence gap without treating the
	// reported component identity as a confirmed inventory binding.
	if views.runtime.Coverage.State == "reported" {
		for slot := range runtimes {
			observedSlots[slot] = true
		}
	}
	slots := []ingest.SupplySlot{}
	for slot := range observedSlots {
		if (r.input.DeploymentID == "" || r.input.DeploymentID == slot.DeploymentID) &&
			(r.input.DependencyID == "" || r.input.DependencyID == slot.DependencyID) {
			slots = append(slots, slot)
		}
	}
	if len(slots) == 0 && r.input.DeploymentID != "" && r.input.DependencyID != "" {
		slots = append(slots, ingest.SupplySlot{DeploymentID: r.input.DeploymentID, DependencyID: r.input.DependencyID})
	}
	slices.SortFunc(slots, func(a, b ingest.SupplySlot) int {
		return cmp.Or(cmp.Compare(a.DeploymentID, b.DeploymentID), cmp.Compare(a.DependencyID, b.DependencyID))
	})
	independent := localreview.Independent(r.registration.OperatorAuthorityRef, report.Coverage)
	for _, slot := range slots {
		base := PatchFinding{SupplySlot: slot, AdvisoryID: r.input.AdvisoryID, Decision: "needs_evidence",
			PatchState: "needs_evidence", Evidence: []sourceview.Citation{}}
		if base.Reason = uniqueReason(views.inventory.Coverage, len(dependencies[slot])); base.Reason != "" {
			if uniqueReason(views.runtime.Coverage, len(runtimes[slot])) == "" {
				run := runtimes[slot][0]
				base.Runtime, base.Evidence = &run.Fact, append(base.Evidence, run.Proof)
			}
			base.PatchReason = base.Reason
			report.Findings = append(report.Findings, base)
			continue
		}
		dep := dependencies[slot][0]
		base.Dependency, base.Evidence = &dep.Fact, append(base.Evidence, dep.Proof)
		if base.Reason = uniqueReason(views.runtime.Coverage, len(runtimes[slot])); base.Reason == "" {
			run := runtimes[slot][0]
			if run.Fact.SupplyBinding != dep.Fact.SupplyBinding || run.Fact.SupplyComponent != dep.Fact.SupplyComponent {
				base.Reason = "deployed_identity_mismatch"
				base.RuntimeConflict = &PatchRuntimeConflict{ReportedRuntime: run.Fact, Evidence: run.Proof}
			} else {
				base.Runtime, base.Evidence = &run.Fact, append(base.Evidence, run.Proof)
			}
		}
		if !independent {
			base.Reason = "sources_not_independent"
		}
		findings, err := r.matchPatchAdvisories(base, views.vendor, notices[dep.Fact.SupplyComponent])
		if err != nil {
			return PatchPointReport{}, err
		}
		report.Findings = append(report.Findings, findings...)
		if len(report.Findings) > 8192 {
			return PatchPointReport{}, fmt.Errorf("supply review finding limit exceeded")
		}
	}
	return report, nil
}

func (r *patchReview) matchPatchAdvisories(base PatchFinding, coverage sourceview.Coverage, notices []reviewAdvisory) ([]PatchFinding, error) {
	groups := map[string][]reviewAdvisory{}
	for _, notice := range notices {
		groups[notice.id] = append(groups[notice.id], notice)
	}
	ids := []string{}
	if base.AdvisoryID != "" {
		ids = append(ids, base.AdvisoryID)
	} else {
		for id := range groups {
			ids = append(ids, id)
		}
		slices.Sort(ids)
	}
	if len(ids) == 0 {
		ids = append(ids, "")
	}
	out := make([]PatchFinding, 0, len(ids))
	for _, id := range ids {
		f := base
		f.AdvisoryID = id
		if id != "" {
			findingID, err := evidence.HashValue(struct {
				Tenant, Region string
				Scope          ingest.Scope
				Binding        ingest.SupplyBinding
				Component      ingest.SupplyComponent
				Advisory       string
			}{r.registration.TenantID, r.registration.Region, r.registration.Scope,
				f.Dependency.SupplyBinding, f.Dependency.SupplyComponent, id})
			if err != nil {
				return nil, err
			}
			f.FindingID = findingID
		}
		if why := uniqueReason(coverage, len(groups[id])); why != "" {
			if f.Reason == "" {
				f.Reason = why
			}
		} else {
			notice := groups[id][0]
			f.NoticeRef, f.VendorStatus, f.VersionScheme = notice.noticeRef, notice.status, notice.scheme
			f.Evidence = append(slices.Clone(f.Evidence), notice.proof)
			if f.Reason == "" {
				switch {
				case coverage.AuthorityRef != notice.component.Publisher:
					f.Reason = "vendor_authority_mismatch"
				default:
					f.Decision, f.Reason, f.MatchedStatements = notice.classify(f.Runtime.ResolvedVersion)
					switch f.Decision {
					case "affected":
						f.Recommendation, f.PatchReason = notice.choosePatch(f.Runtime.ResolvedVersion, coverage.AuthorityRef)
						if f.Recommendation != nil {
							f.PatchState = "recommended_for_review"
						}
					case "fixed", "unaffected":
						f.PatchState, f.PatchReason = "not_applicable", "version_statement_not_affected"
					}
				}
			}
		}
		if f.PatchReason == "" {
			f.PatchReason = f.Reason
		}
		out = append(out, f)
	}
	return out, nil
}

type runtimeWitness struct {
	version, revision string
	at                time.Time
}

type patchHistory struct {
	affected, fixed runtimeWitness
}

func (h *patchHistory) observe(f *PatchFinding) {
	if f.Runtime == nil || (f.Decision != "affected" && f.Decision != "fixed") {
		return
	}
	var when time.Time
	for _, proof := range f.Evidence {
		if proof.Role == "runtime" {
			when = proof.ObservedAt
		}
	}
	current := runtimeWitness{f.Runtime.ResolvedVersion, f.Runtime.EffectiveRevision, when}
	if f.Decision == "fixed" {
		if h.fixed.at.IsZero() && current.changedAfter(h.affected) {
			h.fixed, f.ObservedFix = current, true
		}
		return
	}
	if current.changedAfter(h.fixed) {
		h.fixed, f.Recurred = runtimeWitness{}, true
	}
	if current.at.After(h.affected.at) {
		h.affected = current
	}
}

func (w runtimeWitness) changedAfter(previous runtimeWitness) bool {
	return !previous.at.IsZero() && w.at.After(previous.at) && w.version != previous.version && w.revision != previous.revision
}
