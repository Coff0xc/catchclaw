package workbench

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"sync"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Only shipped, synthetic inputs are eligible. There is no URL, path, raw
// customer material or action supplied by the browser in this flow.
type exerciseInput struct {
	name  string
	scope boundary
	raw   []byte
}

type guidedPlan struct {
	ID        string   `json:"id"`
	Revision  string   `json:"revision"`
	Modules   []string `json:"modules"`
	Temporary []string `json:"temporary"`
	Reports   int      `json:"reports"`
	Skipped   int      `json:"skipped"`
	Scopes    int      `json:"scopes"`
	files     []Artifact
	inputs    []exerciseInput
}

var errExercise = errors.New("invalid built-in exercise")

// Resolve dependencies before evaluating any template. Ignore map order and
// never join independently sampled catalogs merely because names coincide.
func orderExercise(inputs map[string][]byte) ([]exerciseInput, error) {
	ordered := make([]exerciseInput, 0, len(inputs))
	known := map[string]bool{}
	names := slices.Sorted(maps.Keys(inputs))
	for len(ordered) < len(inputs) {
		before := len(ordered)
		for _, name := range names {
			if known[name] {
				continue
			}
			mod, ok := modules[name]
			if !ok || len(inputs[name]) == 0 || len(inputs[name]) > ingest.MaxInputBytes {
				return nil, errExercise
			}
			if slices.ContainsFunc(mod.dependsOn, func(k string) bool { return !known[k] }) {
				continue
			}
			b := templateScope(inputs[name])
			if !b.valid() {
				return nil, errExercise
			}
			known[name] = true
			ordered = append(ordered, exerciseInput{name, b, inputs[name]})
		}
		if before == len(ordered) {
			return nil, errExercise
		}
	}
	return ordered, nil
}

type exerciseSource struct {
	id     string
	files  []Artifact
	inputs []exerciseInput
}

// Cache only the bundled fixtures and their declared scope. Evaluations
// always run in the request's workspace, under the operator's current lease.
var exerciseSources = sync.OnceValues(func() ([]exerciseSource, error) {
	files, err := sampleReports()
	if err != nil {
		return nil, err
	}
	full := map[string][]byte{}
	for name, mod := range modules {
		full[name] = mod.sample()
	}
	mapping, assets, actions, err := impact.Samples("default")
	if err != nil {
		return nil, err
	}
	mcpFiles, mcpInputs, err := caseImpactExercise()
	if err != nil {
		return nil, err
	}
	var out []exerciseSource
	for _, seed := range []struct {
		id      string
		files   []Artifact
		payload map[string][]byte
	}{
		{"workspace", files, full},
		{"mcp", mcpFiles, mcpInputs},
		{"deployment", nil, map[string][]byte{"catalog": assets, "delegation": actions, "impact": mapping}},
		{"budget", nil, map[string][]byte{"catalog": sampleUsageInventory(), "usage": modules["usage"].sample()}},
	} {
		inputs, err := orderExercise(seed.payload)
		if err != nil {
			return nil, err
		}
		out = append(out, exerciseSource{seed.id, seed.files, inputs})
	}
	return out, nil
})

func (w snapshot) fresh() bool {
	return w.sequence == 0 && len(w.Artifacts) == 0 && len(w.analyses) == 0 && w.dispatchDigest == ""
}

func (s *session) exercises(w snapshot) []guidedPlan {
	if !w.fresh() {
		return nil
	}
	sources, err := exerciseSources()
	if err != nil {
		return nil
	}
	var result []guidedPlan
	scope := s.access.scope
	for _, src := range sources {
		plan := guidedPlan{ID: src.id, Revision: w.triageRevision(), Temporary: []string{}}
		if len(src.files) > 0 {
			plan.files, err = scope.filterSamples(src.files)
			if err != nil {
				continue
			}
			plan.Reports = len(plan.files)
			plan.Skipped = len(src.files) - plan.Reports
		}
		seen := map[boundary]bool{}
		for _, in := range src.inputs {
			if scope != (boundary{}) && scope != in.scope {
				plan.Skipped++
				continue
			}
			mod := modules[in.name]
			if slices.ContainsFunc(mod.dependsOn, func(k string) bool { return !slices.Contains(plan.Modules, k) }) {
				plan.Skipped++
				continue
			}
			plan.inputs = append(plan.inputs, in)
			plan.Modules = append(plan.Modules, in.name)
			if mod.transient {
				plan.Temporary = append(plan.Temporary, in.name)
			}
			seen[in.scope] = true
		}
		plan.Scopes = len(seen)
		if len(plan.Modules) > 0 && (src.id == "workspace" || plan.Skipped == 0) {
			result = append(result, plan)
		}
	}
	return result
}

func (s *session) prepareExercise(ctx context.Context, w snapshot, plan guidedPlan) (snapshot, error) {
	if !w.fresh() || plan.Revision != w.triageRevision() {
		return w, errExercise
	}
	next, err := w.merge(plan.files)
	if err != nil || !s.inScope(next) {
		return w, errExercise
	}
	next.analyses = map[string]analysis{}
	for _, in := range plan.inputs {
		if err := ctx.Err(); err != nil {
			return w, err
		}
		mod, ok := modules[in.name]
		if !ok || next.analyses[in.name].report != nil {
			return w, errExercise
		}
		for _, key := range mod.dependsOn {
			if next.analyses[key].scope != in.scope {
				return w, errExercise
			}
		}
		raw := bytes.Clone(in.raw)
		r, err := mod.evaluate(raw, next)
		if err != nil || r.scope != in.scope || !s.access.scope.includes(r.scope.TenantID, r.scope.Region, r.scope.Environment) {
			return w, errExercise
		}
		if err := r.bindInput(mod, raw); err != nil {
			return w, errExercise
		}
		next.analyses[in.name] = r
	}
	return next, nil
}

// Reuse the ordinary journal entries, without a new persisted schema. A
// private writer stages the case import and every input in one transaction.
// Readers only ever see the two endpoints, including in memory-only mode.
func (s *session) publishExercise(ctx context.Context, plan guidedPlan, next snapshot, p principal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.current.fresh() || s.current.triageRevision() != plan.Revision || !p.can(manage) {
		return errExercise
	}
	stage := func(tx *bolt.Tx) error {
		writer := session{current: s.current, access: s.access, interactive: true}
		record := logChange(p, "sample", "", plan.ID)
		if err := writer.writeChange(tx, &next, record); err != nil {
			return err
		}
		for _, in := range plan.inputs {
			if err := ctx.Err(); err != nil {
				return err
			}
			writer.current = next
			event := analysisChange(p, in.name, next.analyses[in.name])
			if plan.ID == "mcp" && in.name == "impact" {
				event.GuidedMapping = evidence.HashBytes(in.raw)
			}
			if err := writer.writeChange(tx, &next, event); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	if s.db != nil {
		if err := s.db.Update(stage); err != nil {
			return err
		}
	} else if err := stage(nil); err != nil {
		return err
	}
	s.current = next
	return nil
}

func (s *session) startExercise(res http.ResponseWriter, req *http.Request) {
	var in struct {
		Revision string `json:"revision"`
	}
	raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, 256))
	if err != nil || ingest.DecodeDocument(raw, &in) != nil || !evidence.IsHash(in.Revision) {
		http.Error(res, "open a fresh exercise from the overview", http.StatusBadRequest)
		return
	}
	if req.PathValue("profile") == "mcp-recheck" {
		s.recheckCaseExercise(res, req, in.Revision)
		return
	}
	before := s.read()
	if !before.fresh() || before.triageRevision() != in.Revision {
		http.Error(res, "workspace changed, reload the overview", http.StatusConflict)
		return
	}
	for _, plan := range s.exercises(before) {
		if plan.ID != req.PathValue("profile") {
			continue
		}
		next, err := s.prepareExercise(req.Context(), before, plan)
		if err != nil {
			http.Error(res, "exercise inputs could not be evaluated", http.StatusUnprocessableEntity)
			return
		}
		if err := s.publishExercise(req.Context(), plan, next, actor(req)); err != nil {
			http.Error(res, "exercise could not be published, reload the overview", http.StatusConflict)
			return
		}
		writeJSON(res, plan)
		return
	}
	http.NotFound(res, req)
}
