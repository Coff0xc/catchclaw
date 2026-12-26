package workbench

import (
	"bytes"
	"maps"
	"net/http"
	"strconv"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// These denominators describe current cases, not catalog registrations or
// independent analysis samples. An absent projection never means zero calls.
type caseCoverage struct {
	Eligible int          `json:"eligible"`
	Separate int          `json:"separate"`
	Assets   *int         `json:"assets,omitempty"`
	Business *linkedCases `json:"business,omitempty"`
	Recheck  string       `json:"recheck,omitempty"`
}

func (w snapshot) caseCoverage() *caseCoverage {
	if len(w.Cases) == 0 {
		return nil
	}
	result := &caseCoverage{}
	for _, c := range w.Cases {
		if c.Kind == "ingress" || c.Kind == "supply" {
			result.Eligible++
		} else {
			result.Separate++
		}
	}
	if result.Eligible > 0 && w.analyses["catalog"].report != nil {
		count := len(w.linkAssets())
		result.Assets = &count
		result.Business = w.linkedCases(false)
	}
	return result
}

// Track provenance from the complete journal, independent of its 256-row
// operator view. Never keep a transient approval, witness, or user input.
// A different mapping, a changed input or a new report retires the shortcut
// even if a later update restores the original values.
type caseExerciseHistory struct {
	started bool
	pin     string
}

func (h *caseExerciseHistory) observe(c change) {
	if c.Sequence == 1 {
		h.started = c.Action == "sample" && c.Target == "mcp" && c.Added == 4
		return
	}
	if !h.started {
		return
	}
	if c.Sequence <= 4 {
		want := [...]string{"catalog", "delegation", "impact"}
		if c.Action != "analysis" || c.Target != want[c.Sequence-2] {
			h.started = false
		} else if c.Sequence == 4 {
			// Versions predating this shortcut have no bundled mapping pin.
			// They still require all four originals and both exact dependencies.
			h.pin = c.GuidedMapping
		}
		return
	}
	if c.Added > 0 || (c.Action == "analysis" && (c.Target == "catalog" || c.Target == "delegation")) {
		h.started = false
	}
	if c.Action == "analysis" && c.Target == "impact" {
		h.started = evidence.IsHash(c.GuidedMapping) && (h.pin == "" || h.pin == c.GuidedMapping)
		h.pin = c.GuidedMapping
	}
}

// Compare the recorded bytes including the publication order used by the
// original case anchors. Only a supplied exercise may offer its own input.
func (w snapshot) matchesExercise(src exerciseSource) bool {
	if src.id != "mcp" || len(src.files) != len(w.Artifacts) || len(src.inputs) != 3 {
		return false
	}
	for i, f := range src.files {
		a, ok := w.Artifacts["r"+strconv.Itoa(i+1)]
		if !ok || a.Filename != f.Filename || !bytes.Equal(a.Raw, f.Raw) {
			return false
		}
	}
	for _, in := range src.inputs {
		if in.name == "impact" {
			continue
		}
		r := w.analyses[in.name]
		if r.scope != in.scope || r.digest != evidence.HashBytes(in.raw) || !bytes.Equal(r.raw, in.raw) {
			return false
		}
	}
	return true
}

func (s *session) recheckSource(w snapshot) (exerciseInput, string) {
	if !w.caseExercise.started || w.sequence < 4 || w.analyses["impact"].report != nil ||
		len(w.Cases) != 2 || len(w.Artifacts) != 4 || !s.inScope(w) {
		return exerciseInput{}, ""
	}
	sources, err := exerciseSources()
	if err != nil {
		return exerciseInput{}, ""
	}
	for _, src := range sources {
		if !w.matchesExercise(src) {
			continue
		}
		for _, in := range src.inputs {
			if in.name != "impact" || !s.access.scope.includes(in.scope.TenantID, in.scope.Region, in.scope.Environment) {
				continue
			}
			pin := evidence.HashBytes(in.raw)
			if w.caseExercise.pin == "" || w.caseExercise.pin == pin {
				return in, evidence.HashBytes([]byte(w.triageRevision() + "/" + pin))
			}
		}
	}
	return exerciseInput{}, ""
}

func (s *session) recheckCaseExercise(res http.ResponseWriter, req *http.Request, revision string) {
	before := s.read()
	in, current := s.recheckSource(before)
	if current == "" || current != revision {
		http.Error(res, "exercise sources changed, reload the overview", http.StatusConflict)
		return
	}
	mod := modules["impact"]
	raw := bytes.Clone(in.raw)
	r, err := mod.evaluate(raw, before)
	if err != nil || r.caseImpact == nil || r.scope != in.scope || r.bindInput(mod, raw) != nil {
		http.Error(res, "the original case inputs no longer match", http.StatusUnprocessableEntity)
		return
	}
	next := before
	next.analyses = maps.Clone(before.analyses)
	next.analyses["impact"] = r
	p := actor(req)
	entry := analysisChange(p, "impact", r)
	entry.GuidedMapping = evidence.HashBytes(in.raw)
	if !s.publishCaseExercise(req, p, revision, next, entry) {
		http.Error(res, "workspace changed, reload the overview", http.StatusConflict)
		return
	}
	writeJSON(res, next.caseCoverage())
}

func (s *session) publishCaseExercise(req *http.Request, p principal, revision string, next snapshot, entry change) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !p.can(manage) || req.Context().Err() != nil || s.current.head != next.head {
		return false
	}
	_, current := s.recheckSource(s.current)
	if current == "" || current != revision {
		return false
	}
	return s.commit(next, entry) == nil
}
