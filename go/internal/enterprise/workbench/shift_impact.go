package workbench

import (
	_ "embed"
	"net/http"
	"slices"
	"strconv"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/caseimpact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// This fixed synthetic exercise has its own approvals and four independent
// route/runtime witnesses. Never issue an approval from a workspace or a POST.
//
//go:embed material/shift_impact.json
var shiftApproval string

// The report pin covers ordered canonical JSON digests, including the first
// observations that the separate four-report MCP exercise does not contain.
// Changes to a source or case history require an independent fixture review.
const (
	shiftReportsPin  = "sha256:60094a7df30757583a29f54b5acb2c40dbfc6929542f5c667eb6922c72871232"
	shiftApprovalPin = "sha256:42745d14543e79bcb2768e6f75e4bb8c70de6e72927477fd4c9326c417ccb48b"
	shiftCatalogPin  = "sha256:23ba3776863b99b12c79116b4c32b96f55e76899eebf4344a46ed3cf2566332f"
	shiftActionsPin  = "sha256:4609b16bd527f2201f96afaf25f4be0b630e2ac9d4d299e3f5141d285ae12b4d"
)

type shiftImpact struct {
	Report         caseimpact.Report `json:"report"`
	Distinct       *linkedCases      `json:"distinct"`
	ConfiguredOnly []impact.Agent    `json:"configured_only"`
	Calls          []shiftCall       `json:"calls"`
}

type shiftCall struct {
	impact.Link
	Authorization delegation.Finding    `json:"authorization"`
	Proof         []delegation.Citation `json:"proof"`
}

// Project only the material-producing steps from the existing full journal,
// including on restart. Opening a brief or original creates a read audit
// record, not a different approval. Do not depend on the 256-row UI history.
type shiftPublications struct {
	count    int
	head     string
	rejected bool
}

func (h *shiftPublications) observe(a activity, head string) {
	if h.rejected {
		return
	}
	if a.Added == 0 && (a.Action == "brief" || a.Action == "original" || a.Action == "read" ||
		a.Action == "dispatch" && a.Target == "periodic") {
		return
	}
	// A handoff changes who is acting on the case, not the source
	// publications. Retire links issued before the new assignment or
	// receipt, including when rebuilding this projection from the log.
	if a.Added == 0 && a.CaseID != "" && a.Target != "" && (a.Action == "assign" || a.Action == "acknowledge") {
		h.head = head
		return
	}
	added := [...]int{1, 2, 2, 1, 1, 1, 1}
	action, target := "advisory", ""
	if h.count < len(shiftChecks) {
		action, target = "dispatch", shiftChecks[h.count]
	}
	if h.count >= len(added) || a.Action != action || a.Target != target || a.Added != added[h.count] {
		h.rejected = true
		return
	}
	h.count++
	h.head = head
}

// A correct file set alone is insufficient. Require the original producers
// and publication boundaries, not an import bearing identical filenames or
// even identical bytes.
func (w snapshot) shiftOriginals() []Artifact {
	history := w.shiftHistory
	if history.rejected || history.count != len(shiftChecks)+len(exerciseFiles) || !evidence.IsHash(history.head) ||
		len(w.analyses) != 0 || len(w.Artifacts) != 9 {
		return nil
	}
	files := make([]Artifact, 0, len(w.Artifacts))
	ids := make([]string, 0, len(w.Artifacts))
	for i := 1; i <= len(w.Artifacts); i++ {
		key := "r" + strconv.Itoa(i)
		f := w.Artifacts[key]
		id, err := evidence.HashJSON(f.Raw)
		if err != nil || f.ID != key || id != f.digest {
			return nil
		}
		files = append(files, f)
		ids = append(ids, id)
	}
	if pin, err := evidence.HashValue(ids); err != nil || pin != shiftReportsPin {
		return nil
	}
	return files
}

// Called only after shiftLocked has established the complete, authorized
// seven-step history. A renewed grant cannot resurrect the original one.
func (s *session) shiftImpactRevisionLocked(p principal, grant uint64) string {
	w := s.current
	if !p.can(manage) || grant != 1 || !s.inScope(w) || w.shiftOriginals() == nil {
		return ""
	}
	account := ""
	if s.access.path != "" {
		account = s.access.operatorRevisions()[p.Name]
		if account == "" {
			return ""
		}
	}
	revision, _ := evidence.HashValue([]string{"guided-impact/v1", shiftReportsPin, shiftApprovalPin, shiftCatalogPin, shiftActionsPin,
		w.shiftHistory.head, w.dispatchDigest, strconv.FormatUint(grant, 10), p.Name, p.Role, account})
	return revision
}

type shiftSources struct{ approval, catalog, actions []byte }

func bundledShiftSources() shiftSources {
	// Only the two synthetic source exports are shared. Discard the mapping.
	_, assets, actions, err := caseimpact.Samples()
	if err != nil {
		return shiftSources{}
	}
	return shiftSources{[]byte(shiftApproval), assets, actions}
}

// Re-import the exact nine originals into an isolated snapshot. Both the
// action analysis and the cross-case rollup use their ordinary validators.
// No source, mapping, view or result is committed to the active workspace.
func (src shiftSources) evaluate(w snapshot) *shiftImpact {
	pin, err := evidence.HashJSON(src.approval)
	if err != nil || pin != shiftApprovalPin || evidence.HashBytes(src.catalog) != shiftCatalogPin ||
		evidence.HashBytes(src.actions) != shiftActionsPin {
		return nil
	}
	files := w.shiftOriginals()
	if files == nil {
		return nil
	}
	isolated, err := caseImpactSnapshot(files, src.catalog, src.actions)
	if err != nil {
		return nil
	}
	r, err := resolveCaseImpact(src.approval, isolated)
	if err != nil || r.caseImpact == nil || r.related == nil {
		return nil
	}
	native, ok := r.report.(impact.Report)
	if !ok || len(native.Gaps) != 0 || len(native.Links) == 0 {
		return nil
	}
	isolated.analyses["impact"] = r
	out := &shiftImpact{Report: r.caseImpact.Report, Distinct: isolated.linkedCases(false)}
	if len(out.Report.Cases) != 2 || out.Distinct == nil || out.Distinct.Cases != 2 || out.Distinct.Calls != len(native.Links) {
		return nil
	}
	for _, c := range out.Report.Cases {
		if c.State != "linked" || len(c.Gaps) != 0 || len(c.Links) != len(native.Links) ||
			w.caseHistoryDigest(w.byID[c.CaseID]) != c.CaseDigest {
			return nil
		}
	}
	for _, agent := range native.Agents {
		if agent.Configured && agent.Called == 0 {
			out.ConfiguredOnly = append(out.ConfiguredOnly, agent)
		}
	}
	for _, l := range native.Links {
		call, ok := confirmedShiftCall(l, out.Report.Cases, r.related.Delegation)
		if !ok {
			return nil
		}
		out.Calls = append(out.Calls, call)
	}
	return out
}

// The immutable link ID is shared across projections. Each case adds only
// its own evidence. Never join by agent label, call time or a task name.
func confirmedShiftCall(l impact.Link, cases []caseimpact.View, events delegation.Report) (shiftCall, bool) {
	for _, c := range cases {
		if !slices.ContainsFunc(c.Links, func(link impact.Link) bool { return link.ID == l.ID }) {
			return shiftCall{}, false
		}
	}
	i := slices.IndexFunc(events.Findings, func(f delegation.Finding) bool { return f.ID == l.FindingID })
	if i < 0 {
		return shiftCall{}, false
	}
	call := shiftCall{Link: l, Authorization: events.Findings[i]}
	for _, ref := range call.Authorization.EvidenceRefs {
		ix := slices.IndexFunc(events.Evidence, func(e delegation.Citation) bool { return e.EvidenceRef == ref })
		if ix < 0 || !slices.Contains(l.Evidence, ref) {
			return shiftCall{}, false
		}
		call.Proof = append(call.Proof, events.Evidence[ix])
	}
	slices.SortStableFunc(call.Proof, func(a, b delegation.Citation) int { return a.At.Compare(b.At) })
	return call, true
}

func (s *session) reviewShiftImpact(res http.ResponseWriter, req *http.Request) {
	var in struct {
		Revision string `json:"revision"`
	}
	raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, 256))
	if err != nil || ingest.DecodeDocument(raw, &in) != nil || !evidence.IsHash(in.Revision) ||
		req.URL.RawQuery != "" || req.URL.ForceQuery || len(req.Header.Values("X-CatchClaw-Grant")) != 1 {
		http.Error(res, "expected one guided impact revision", http.StatusBadRequest)
		return
	}
	wire, err := evidence.HashJSON(raw)
	typed, _ := evidence.HashValue(in)
	if err != nil || wire != typed {
		http.Error(res, "unexpected guided impact fields", http.StatusBadRequest)
		return
	}
	p := actor(req)
	current := func() (snapshot, bool) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		v := s.shiftLocked(p)
		return s.current, v.State == "complete" && v.ImpactRevision == in.Revision && req.Context().Err() == nil &&
			req.Header.Get("X-CatchClaw-Grant") == strconv.FormatUint(v.Checks.Grant, 10)
	}
	w, ok := current()
	if !ok {
		http.Error(res, "guided impact view is no longer current", http.StatusConflict)
		return
	}
	result := bundledShiftSources().evaluate(w)
	if result == nil {
		http.Error(res, "guided impact evidence does not match", http.StatusUnprocessableEntity)
		return
	}
	if _, ok = current(); !ok {
		http.Error(res, "guided impact view is no longer current", http.StatusConflict)
		return
	}
	writeJSON(res, result)
}
