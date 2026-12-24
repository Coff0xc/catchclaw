package workbench

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/caseimpact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const caseImpactSchema = caseimpact.InputSchema

type caseImpactView caseimpact.View

// Viewer responses omit every identifier, timestamp, source reference,
// concrete call and principal. Counts do not establish that harm occurred.
func publicCaseImpact(v *caseImpactView) *caseImpactView {
	if v == nil {
		return nil
	}
	return &caseImpactView{State: v.State, Summary: v.Summary, Next: v.Next}
}

func (v caseImpactView) MarshalJSON() ([]byte, error) {
	if v.CaseID != "" {
		return json.Marshal(caseimpact.View(v))
	}
	return json.Marshal(struct {
		State   string         `json:"state"`
		Summary impact.Summary `json:"summary"`
		Next    catalog.Text   `json:"next"`
	}{v.State, v.Summary, v.Next})
}

// Only the publishable projection enters the transient revision. The
// workspace retains no raw case approval and cannot reactivate one on boot.
type caseImpactState struct {
	Report              caseimpact.Report
	catalog, delegation string
}

func (w snapshot) caseHistoryDigest(c *Case) string {
	if c == nil || len(c.Events) == 0 {
		return ""
	}
	refs := make([]string, 0, len(c.Events))
	for _, e := range c.Events {
		digest := w.Artifacts[e.Artifact].digest
		if !evidence.IsHash(digest) {
			return ""
		}
		refs = append(refs, digest)
	}
	slices.Sort(refs)
	digest, _ := evidence.HashValue(slices.Compact(refs))
	return digest
}

// A late fact inside a previous report can invalidate the match, even
// when the visible case decision and most recent observation stay equal.
func (w snapshot) caseImpactRevision() string {
	var keys []string
	for _, link := range w.linkAssets() {
		keys = append(keys, link.CaseID+"="+w.caseHistoryDigest(w.byID[link.CaseID]))
	}
	if len(keys) == 0 {
		return ""
	}
	slices.Sort(keys)
	digest, _ := evidence.HashValue(keys)
	return digest
}

func (w snapshot) caseContext(id string) *caseImpactView {
	assets, ok := w.analyses["catalog"].report.(catalog.Report)
	if !ok {
		return nil
	}
	for _, link := range w.linkAssets() {
		if link.CaseID != id {
			continue
		}
		anchor, ok := w.caseAnchor(assets, link)
		if !ok {
			return nil
		}
		a := w.analyses["impact"]
		s := a.caseImpact
		if s != nil && a.related != nil && a.related.Workspace && s.catalog == w.analyses["catalog"].digest &&
			s.delegation == w.analyses["delegation"].digest {
			for _, v := range s.Report.Cases {
				if v.CaseID == id && v.CaseDigest != "" && v.CaseDigest == anchor.CaseDigest && v.AssetID == link.AssetID && v.Artifact == anchor.Artifact {
					out := caseImpactView(v)
					return &out
				}
			}
		}
		out := caseImpactView(caseimpact.CatalogView(anchor, assets))
		return &out
	}
	return nil
}

func (w snapshot) caseAnchors(assets catalog.Report) []caseimpact.Anchor {
	var anchors []caseimpact.Anchor
	for _, link := range w.linkAssets() {
		if a, ok := w.caseAnchor(assets, link); ok {
			anchors = append(anchors, a)
		}
	}
	return anchors
}

// The active native reports are the only eligible sources. A self-contained
// CLI exercise is evaluated in a separate, newly created snapshot.
func resolveCaseImpact(raw []byte, w snapshot) (analysis, error) {
	assets, ok := w.analyses["catalog"].report.(catalog.Report)
	actions, available := w.analyses["delegation"].report.(delegation.Comparison)
	if !ok || !available {
		return analysis{}, errors.New("load the scoped catalog and delegation sources first")
	}
	anchors := w.caseAnchors(assets)
	if len(anchors) == 0 {
		return analysis{}, errors.New("no active, time-matched catalog link to the original case")
	}
	report, native, err := caseimpact.Evaluate(raw, assets, actions.Report, anchors)
	if err != nil {
		return analysis{}, err
	}
	s := &caseImpactState{Report: report, catalog: w.analyses["catalog"].digest, delegation: w.analyses["delegation"].digest}
	return analysis{scope: boundary{native.TenantID, native.Region, native.Environment}, at: native.At, knownAt: native.KnownAt,
		report: native, related: &impactContext{Workspace: true, Catalog: assets, Delegation: actions.Report}, caseImpact: s}, nil
}
