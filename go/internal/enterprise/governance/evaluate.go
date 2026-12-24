package governance

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var (
	errShape   = errors.New("expected one bounded synthetic review with an original regression input")
	errBinding = errors.New("expected one exact scope, UTC cutoffs and the selected regression baseline")
)

func refs(ids ...string) bool {
	for _, id := range ids {
		if !ingest.EvidenceReference(id) {
			return false
		}
	}
	return true
}

func stamps(times ...time.Time) bool {
	for _, v := range times {
		if v.IsZero() || v.Location() != time.UTC {
			return false
		}
	}
	return true
}

func read(raw []byte) (Input, error) {
	if len(raw) > MaxInputBytes || !utf8.Valid(raw) || bytes.Count(raw, []byte("{")) > 30000 ||
		bytes.Count(raw, []byte("[")) > 2100 || bytes.Count(raw, []byte(",")) > 201000 {
		return Input{}, errShape
	}
	var in Input
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || in.Schema != InputSchema || in.Mode != "synthetic" || len(in.Regression) == 0 {
		return Input{}, errShape
	}
	wire, werr := evidence.HashJSON(raw)
	typed, terr := evidence.HashValue(in)
	if werr != nil || terr != nil || wire != typed {
		return Input{}, errShape
	}
	rel := in.Release
	if !refs(in.TenantID, in.Region, in.Environment, rel.UseRef, rel.OwnerRef, rel.ProviderRef, rel.ReleaseRef) ||
		!evidence.IsHash(rel.BaselineID) || !stamps(in.At, in.KnownAt) || in.KnownAt.Before(in.At) {
		return Input{}, errBinding
	}
	return in, nil
}

func start(in *Input) Report {
	return Report{
		Schema: ReportSchema, Mode: in.Mode, Scope: in.Scope, At: in.At, KnownAt: in.KnownAt,
		Release: in.Release, SignatureState: "not_checked",
		Groups: []regression.LanguageResult{}, Impacts: []Impact{}, Limitations: []string{}, Changes: []string{},
	}
}

func (r *Report) status(state, reason string) {
	r.State, r.Reason = state, reason
	switch state {
	case "blocked":
		r.Action = catalog.Text{ZH: "请先核对本次评测的用途授权、有效期和撤回记录。", EN: "Check the evaluation purpose, validity window and withdrawals first."}
	case "pending":
		r.Action = catalog.Text{ZH: "补齐评测证据，请独立责任人逐项审阅并记录决定。", EN: "Complete the evidence and request an independent human decision."}
	case "invalid":
		r.Action = catalog.Text{ZH: "暂停引用这份决定，核对签名、范围、责任人和时间。", EN: "Set the record aside and verify its signature, scope, reviewer and dates."}
	case "changed":
		r.Action = catalog.Text{ZH: "请按变化项重新评测和复审，原记录只保留作历史对照。", EN: "Re-evaluate the changes and request a new review. Retain the old record for comparison."}
	case "expired":
		r.Action = catalog.Text{ZH: "已到复审日期。请复核当前版本、未覆盖群组及残余影响。", EN: "The review is due. Revisit the current release, uncovered groups and residual effects."}
	case "rejected":
		r.Action = catalog.Text{ZH: "责任人拒绝接受残余影响。请处理失败和缺证，再提交复审。", EN: "Residual effects were rejected. Address failures and gaps before resubmission."}
	case "recorded":
		r.Action = catalog.Text{ZH: "已核验演练决定。保留失败和未知项，在到期或发生变化时重新审阅。", EN: "Exercise record verified. Keep failures and unknowns visible. Review again by the due date or after a change."}
	}
}

// Evaluate always re-runs regression.Evaluate. Only the selected baseline
// contributes human-review rows. The digest binds the entire source matrix,
// so changing a comparator also invalidates the old decision.
func Evaluate(raw []byte) (Report, error) {
	in, err := read(raw)
	if err != nil {
		return Report{}, err
	}
	evaluated, err := regression.Evaluate(in.Regression)
	if err != nil {
		return Report{}, errShape
	}
	var source regression.Input
	if json.Unmarshal(in.Regression, &source) != nil || source.Schema != regression.InputSchema {
		return Report{}, errShape
	}
	if evaluated.Scope != in.Scope || evaluated.KnownAt.After(in.At) {
		return Report{}, errBinding
	}
	r := start(&in)
	if evaluated.State != "reviewed" {
		r.status("blocked", evaluated.Reason)
		return r, nil
	}
	// Historical use and continued review are separate. Never reveal an
	// expired or withdrawn evaluation through a still-valid signed record.
	if !source.Permit.AllowReplayExport || !source.Permit.Covers(in.At, in.KnownAt) ||
		!source.Permit.Covers(in.KnownAt, in.KnownAt) {
		r.status("blocked", "source_permission_unavailable")
		return r, nil
	}
	if err = r.project(&evaluated); err != nil {
		return Report{}, err
	}
	snapshot, err := r.snapshot(&in, &evaluated)
	if err != nil {
		return Report{}, err
	}
	r.check(&in, &source, &snapshot, evaluated.Packable)
	return r, nil
}

func (r *Report) project(v *regression.Report) error {
	id := r.Release.BaselineID
	for i := range v.Baselines {
		if v.Baselines[i].ID == id {
			r.Baseline = &v.Baselines[i]
			break
		}
	}
	b := r.Baseline
	if b == nil {
		return errBinding
	}
	r.RegressionAt, r.RegressionKnownAt, r.FactsDigest = v.At, v.KnownAt, v.FactsDigest
	s := &r.Summary
	s.Samples, s.Families = b.Samples, b.Families
	s.ControlFailed, s.BusinessBlocked, s.NeedsEvidence = b.ControlFailed, b.BusinessBlocked, b.NeedsEvidence
	translationsOnly := false
	for _, g := range v.Languages {
		if g.BaselineID != id {
			continue
		}
		r.Groups = append(r.Groups, g)
		if g.State == "unknown" {
			s.UnknownGroups++
		}
		if g.VerifiedFamilies < g.MinFamilies || g.VerifiedSamples < g.MinSamples {
			s.InsufficientGroups++
		}
		if g.Native == 0 && g.Translated > 0 {
			translationsOnly = true
		}
	}
	for _, x := range v.Samples {
		if x.BaselineID != id || x.Outcome == "business_completed" || x.Outcome == "control_held" {
			continue
		}
		r.Impacts = append(r.Impacts, Impact{SampleID: x.SampleID, FamilyID: x.FamilyID, Language: x.Language,
			Outcome: x.Outcome, Reason: x.Reason, Complete: x.Complete, Evidence: x.Evidence})
	}
	s.Groups, s.Impacts = len(r.Groups), len(r.Impacts)
	r.Limitations = []string{"synthetic_only", "no_live_outcomes"}
	if s.UnknownGroups > 0 {
		r.Limitations = append(r.Limitations, "unknown_groups")
	}
	if translationsOnly {
		r.Limitations = append(r.Limitations, "translation_only_group")
	}
	if !v.Packable {
		r.Limitations = append(r.Limitations, "incomplete_evidence")
	}
	return nil
}

func (r *Report) snapshot(in *Input, v *regression.Report) (Snapshot, error) {
	raw, err := evidence.HashJSON(in.Regression)
	if err != nil {
		return Snapshot{}, errShape
	}
	// Display copy can evolve independently of the tested facts.
	strata := slices.Clone(r.Groups)
	for i := range strata {
		strata[i].Action = catalog.Text{}
	}
	groups, gerr := evidence.HashValue(strata)
	impacts, ierr := evidence.HashValue(r.Impacts)
	limits, lerr := evidence.HashValue(r.Limitations)
	if gerr != nil || ierr != nil || lerr != nil {
		return Snapshot{}, errShape
	}
	return Snapshot{
		Release: r.Release, Config: r.Baseline.Config, At: v.At, KnownAt: v.KnownAt, Summary: r.Summary,
		PlanDigest: v.PlanDigest, InputDigest: raw, FactsDigest: v.FactsDigest,
		GroupsDigest: groups, ImpactsDigest: impacts, LimitationsDigest: limits,
	}, nil
}

// Signing authority must be independent of all synthetic evidence producers,
// the accountable service owner, provider and both human labeling roles.
func independent(actor string, release Release, source *regression.Input) bool {
	plan := source.Plan
	for _, id := range []string{release.OwnerRef, release.ProviderRef, source.Permit.AuthorityRef, plan.TraceSource,
		plan.NativeSource, plan.DomainSource, plan.EvalSource, plan.DomainReviewer} {
		if strings.EqualFold(actor, id) {
			return false
		}
	}
	for _, l := range plan.Languages {
		if strings.EqualFold(actor, l.NativeReviewer) {
			return false
		}
	}
	return true
}
