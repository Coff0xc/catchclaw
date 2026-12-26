package workbench

import (
	"encoding/json"
	"net/http"
	"strings"
)

// Only prepackaged synthetic templates enter this branch. Uploads must
// independently pass the module evaluator and workspace scope check.
func (s *session) allowsTemplate(mod module) bool {
	if s.access.scope == (boundary{}) {
		return true
	}
	return templateScope(mod.sample()) == s.access.scope
}

func templateScope(raw []byte) boundary {
	var head struct {
		boundary
		Scope   boundary `json:"scope"`
		Mapping boundary `json:"mapping"`
	}
	if json.Unmarshal(raw, &head) != nil {
		return boundary{}
	}
	for _, b := range []boundary{head.boundary, head.Scope, head.Mapping} {
		if b.valid() {
			return b
		}
	}
	return boundary{}
}

// A scenario evaluates its own evidence in an isolated snapshot. Allow moving
// between exercises without rolling back the published workspace or its clock.
func (s *session) compareAnalysis(res http.ResponseWriter, req *http.Request) {
	name, scenario := req.PathValue("module"), req.PathValue("scenario")
	mod, ok := modules[name]
	if !ok || mod.scenario == nil || scenario == "" || len(scenario) > 64 || strings.ContainsAny(scenario, "_./") {
		http.NotFound(res, req)
		return
	}
	if !s.allowsTemplate(mod) {
		http.Error(res, "exercise outside workspace scope", http.StatusForbidden)
		return
	}
	raw, err := mod.scenario(scenario)
	if err != nil {
		http.NotFound(res, req)
		return
	}
	result, err := mod.evaluate(raw, snapshot{})
	if err != nil {
		http.Error(res, "invalid built-in exercise", http.StatusInternalServerError)
		return
	}
	if !s.access.scope.includes(result.scope.TenantID, result.scope.Region, result.scope.Environment) {
		http.Error(res, "exercise outside workspace scope", http.StatusForbidden)
		return
	}
	writeJSON(res, analysisView{Module: name, Scenario: scenario, Transient: true, Report: result.report,
		Related: result.related, CRMPolicy: policyFor(result.report)})
}
