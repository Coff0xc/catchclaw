package workbench

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/accessreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Each module accepts a bounded offline document. An analysis never
// publishes a report into the case registry by matching a display name.
type module struct {
	sample         func() []byte
	alternate      func() []byte
	scenario       func(string) ([]byte, error)
	evaluate       func([]byte, snapshot) (analysis, error)
	transient      bool
	dependsOn      []string
	dependsOnCases bool
}

type analysis struct {
	match        string
	embedded     pairInput
	scope        boundary
	at, knownAt  time.Time
	digest       string
	raw          []byte
	report       any
	related      *impactContext
	caseImpact   *caseImpactState
	inventoryRef string
}

type analysisRef struct {
	Module string `json:"module"`
	Digest string `json:"digest"`
}

type analysisView struct {
	CRMPolicy           *accessreview.PolicyReport `json:"crm_policy,omitempty"`
	Pair                *analysisPair              `json:"pair,omitempty"`
	Module              string                     `json:"module"`
	Scenario            string                     `json:"scenario,omitempty"`
	TemplateUnavailable bool                       `json:"template_unavailable,omitempty"`
	Revision            string                     `json:"revision"`
	Dependency          string                     `json:"dependency_revision,omitempty"`
	Transient           bool                       `json:"transient"`
	Report              any                        `json:"report,omitempty"`
	Links               []assetLink                `json:"links,omitempty"`
	Related             *impactContext             `json:"related,omitempty"`
	UsageDeployment     string                     `json:"usage_deployment,omitempty"`
	ImpactLinks         []impactLink               `json:"impact_links,omitempty"`
	LinkedCases         *linkedCases               `json:"linked_cases,omitempty"`
}

// Pin each dependency independently, including a missing side of a join.
func (w snapshot) dependencyRevision(mod module) string {
	if len(mod.dependsOn) == 0 {
		if mod.dependsOnCases {
			return w.priorityRevision()
		}
		return ""
	}
	if len(mod.dependsOn) == 1 {
		return w.analyses[mod.dependsOn[0]].digest
	}
	var parts []string
	for _, key := range mod.dependsOn {
		if v := w.analyses[key].digest; v != "" {
			parts = append(parts, key+"="+v)
		}
	}
	if mod.dependsOnCases {
		if rev := w.caseImpactRevision(); rev != "" {
			parts = append(parts, "cases="+rev)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return evidence.HashBytes([]byte(strings.Join(parts, "/")))
}

func (w snapshot) analysisView(name string) analysisView {
	result := w.analyses[name]
	view := analysisView{Module: name, Transient: modules[name].transient, Revision: result.digest, Report: result.report}
	view.Dependency = w.dependencyRevision(modules[name])
	view.Related = result.related
	view.CRMPolicy = policyFor(result.report)
	if name == "priority" && result.report != nil {
		view.Report = w.priorityReport()
	}
	view.Pair = w.analysisPair(name)
	if name == "catalog" || name == "usage" {
		view.UsageDeployment = w.usageDeployment()
	}
	if name == "catalog" || name == "delegation" {
		view.ImpactLinks = w.impactLinks()
	}
	if name == "catalog" {
		view.Links = w.linkAssets()
	}
	return view
}

func (s *session) getAnalysis(res http.ResponseWriter, req *http.Request) {
	name := req.PathValue("module")
	if _, ok := modules[name]; !ok {
		http.NotFound(res, req)
		return
	}
	w := s.read()
	view := w.analysisView(name)
	if name == "impact" {
		view.LinkedCases = w.linkedCases(actor(req).can(evidenceAccess))
	}
	view.TemplateUnavailable = !s.allowsTemplate(modules[name])
	writeJSON(res, view)
}

func (s *session) analysisExample(res http.ResponseWriter, req *http.Request) {
	name := req.PathValue("module")
	mod, ok := modules[name]
	if !ok {
		http.NotFound(res, req)
		return
	}
	suffix := "-sample.json"
	if strings.HasSuffix(req.URL.Path, "/alternate") {
		if mod.alternate == nil {
			http.NotFound(res, req)
			return
		}
		mod.sample = mod.alternate
		suffix = "-alternate.json"
	}
	if !s.allowsTemplate(mod) {
		http.Error(res, "template outside workspace scope", http.StatusForbidden)
		return
	}
	res.Header().Set("Content-Disposition", `attachment; filename="`+name+suffix+`"`)
	res.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = res.Write(mod.sample())
}

func (s *session) runAnalysis(res http.ResponseWriter, req *http.Request) {
	name := req.PathValue("module")
	mod, ok := modules[name]
	if !ok {
		http.NotFound(res, req)
		return
	}
	var raw []byte
	switch req.PathValue("source") {
	case "sample", "alternate":
		if req.PathValue("source") == "alternate" {
			if mod.alternate == nil {
				http.NotFound(res, req)
				return
			}
			mod.sample = mod.alternate
		}
		if !s.allowsTemplate(mod) {
			http.Error(res, "template outside workspace scope", http.StatusForbidden)
			return
		}
		raw = mod.sample()
	case "upload":
		var err error
		raw, err = ingest.ReadBounded(http.MaxBytesReader(res, req.Body, ingest.MaxInputBytes))
		if err != nil {
			http.Error(res, "expected one JSON input up to 8 MiB", http.StatusBadRequest)
			return
		}
	default:
		http.NotFound(res, req)
		return
	}
	before := s.read()
	revision := req.Header.Get("X-CatchClaw-Revision")
	if revision != before.analyses[name].digest || req.Header.Get("X-CatchClaw-Dependency") != before.dependencyRevision(mod) {
		http.Error(res, "analysis changed, reload before replacing it", http.StatusConflict)
		return
	}
	result, err := mod.evaluate(raw, before)
	if err != nil {
		http.Error(res, fmt.Sprintf("%.240s", err), http.StatusBadRequest)
		return
	}
	if !s.access.scope.includes(result.scope.TenantID, result.scope.Region, result.scope.Environment) {
		http.Error(res, "analysis outside the configured workspace scope", http.StatusForbidden)
		return
	}
	if err := result.bindInput(mod, raw); err != nil {
		http.Error(res, "could not normalize the projection", http.StatusInternalServerError)
		return
	}
	next, err := s.saveAnalysis(name, mod, before, result, actor(req))
	if err != nil {
		http.Error(res, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(res, next.analysisView(name))
}

func (s *session) saveAnalysis(name string, mod module, before snapshot, result analysis, p principal) (snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.current
	old := next.analyses[name]
	if old.digest != before.analyses[name].digest || next.dependencyRevision(mod) != before.dependencyRevision(mod) {
		return next, errors.New("analysis or dependency changed, reload first")
	}
	if old.digest == result.digest {
		return next, nil
	}
	if old.digest != "" && (old.scope != result.scope || result.at.Before(old.at) || result.knownAt.Before(old.knownAt)) {
		return next, errors.New("use the offline command for other scopes or earlier cutoffs")
	}
	next.analyses = maps.Clone(next.analyses)
	if next.analyses == nil {
		next.analyses = map[string]analysis{}
	}
	next.analyses[name] = result
	for key, dependent := range modules {
		if slices.Contains(dependent.dependsOn, name) {
			delete(next.analyses, key)
		}
	}
	event := analysisChange(p, name, result)
	if err := s.commit(next, event); err != nil {
		return s.current, err
	}
	return next, nil
}

func (r *analysis) bindInput(mod module, raw []byte) error {
	if mod.transient {
		// Only the redacted, publishable fields can influence the visible revision.
		digest, err := evidence.HashValue(struct {
			Projection any
			Workspace  bool
			CaseImpact *caseImpactState `json:"case_impact,omitempty"`
		}{r.report, r.related != nil && r.related.Workspace, r.caseImpact})
		if err != nil {
			return err
		}
		r.digest = digest
		r.raw = nil
	} else {
		r.digest = evidence.HashBytes(raw)
		r.raw = raw
	}
	return nil
}

func analysisChange(p principal, name string, result analysis) change {
	event := logChange(p, "analysis", "", name)
	if !modules[name].transient {
		event.Analysis = &analysisRef{name, result.digest}
	}
	return event
}

var analysisBucket = []byte("analysis-inputs")

func persistAnalysis(tx *bolt.Tx, next snapshot, ref *analysisRef) error {
	if ref == nil {
		return nil
	}
	b, err := tx.CreateBucketIfNotExists(analysisBucket)
	if err != nil {
		return err
	}
	return b.Put([]byte(ref.Module), next.analyses[ref.Module].raw)
}

func restoreAnalyses(tx *bolt.Tx, w *snapshot, scope boundary, latest map[string]string) error {
	b := tx.Bucket(analysisBucket)
	if b == nil && len(latest) == 0 {
		return nil
	}
	if b == nil || b.Stats().KeyN != len(latest) {
		return errInvalidState
	}
	w.analyses = map[string]analysis{}
	for key, digest := range latest {
		mod, ok := modules[key]
		raw := b.Get([]byte(key))
		if !ok || mod.transient || len(raw) == 0 || len(raw) > ingest.MaxInputBytes || evidence.HashBytes(raw) != digest {
			return errInvalidState
		}
		raw = append([]byte(nil), raw...)
		result, err := mod.evaluate(raw, *w)
		if err != nil || !scope.includes(result.scope.TenantID, result.scope.Region, result.scope.Environment) {
			return errInvalidState
		}
		result.digest, result.raw = digest, raw
		w.analyses[key] = result
	}
	return nil
}

func printScenario(name, scenario string, out io.Writer) error {
	mod, ok := commands[name]
	if !ok || mod.scenario == nil || !validModuleName(scenario) {
		return errors.New("unsupported analysis scenario")
	}
	raw, err := mod.scenario(scenario)
	if err != nil {
		return err
	}
	_, err = out.Write(raw)
	return err
}

func analyzeFile(name, file string, out io.Writer) error {
	mod, ok := commands[name]
	if !ok {
		return errors.New("unknown analysis module")
	}
	if file == "" {
		_, err := out.Write(mod.sample())
		return err
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := ingest.ReadBounded(f)
	if err != nil {
		return err
	}
	result, err := mod.evaluate(raw, snapshot{})
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result.report)
}
