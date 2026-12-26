package workbench

import (
	"errors"
	"net/http"
)

// The import endpoints predate the interactive receipt. Keep the ordinary
// response for existing clients. Only classify failures from definite
// pre-publication checks. A storage or transport error proves nothing.
type importProblem struct {
	reason   string
	position int
	cause    error
}

func (e *importProblem) Error() string { return e.cause.Error() }
func (e *importProblem) Unwrap() error { return e.cause }

func importFeedback(req *http.Request) bool {
	values := req.Header.Values("X-CatchClaw-Import")
	return len(values) == 1 && values[0] == "v1"
}

func writeImportProblem(res http.ResponseWriter, err error) {
	// Never include the original message. It can contain a local path,
	// operator-supplied filenames and arbitrary report values.
	out := struct {
		State    string `json:"state"`
		Reason   string `json:"reason,omitempty"`
		Position int    `json:"position,omitempty"`
	}{State: "unknown"}
	var problem *importProblem
	if errors.As(err, &problem) {
		out.State, out.Reason, out.Position = "rejected", problem.reason, problem.position
	}
	res.Header().Set("Content-Type", "application/json; charset=utf-8")
	res.WriteHeader(http.StatusBadRequest)
	writeJSON(res, out)
}

type importComparison struct {
	State    string `json:"state"`
	Selected int    `json:"selected"`
	Distinct int    `json:"distinct"`
	Present  int    `json:"present"`
	Reports  int    `json:"reports"`
	Cases    int    `json:"cases"`
	Revision uint64 `json:"revision"`
}

// Inspect a single immutable, authorized snapshot. Use the same validation,
// canonical identities and limits as an actual merge. A separate route
// prevents an earlier server from treating inspection as a write.
func (s *session) compareReports(files []Artifact) (importComparison, error) {
	before := s.read()
	selected := make(map[string]bool, len(files))
	next, err := before.mergeSelection(files, selected)
	if err != nil {
		return importComparison{}, err
	}
	if !s.inScope(next) {
		return importComparison{}, outsideImportScope()
	}
	missing := len(next.Artifacts) - len(before.Artifacts)
	return importComparison{
		State: "inspected", Selected: len(files), Distinct: len(selected),
		Present: len(selected) - missing, Reports: len(before.Artifacts),
		Cases: len(before.Cases), Revision: before.inbox.last.Revision,
	}, nil
}

func outsideImportScope() error {
	return &importProblem{"scope", 0, errors.New("report outside the configured workspace scope")}
}

func (s *session) importReports(res http.ResponseWriter, req *http.Request) {
	var files []Artifact
	var err error
	action := "import"
	inspect := req.Pattern == "POST /api/reports/inspect" || req.Pattern == "POST /api/sample/inspect"
	current := inspect || importFeedback(req)
	if req.Pattern == "POST /api/sample" || req.Pattern == "POST /api/sample/inspect" {
		action = "sample"
		files, err = sampleReports()
		if err == nil {
			files, err = s.access.scope.filterSamples(files)
		}
		if err != nil {
			err = &importProblem{"sample", 0, err}
		}
	} else {
		files, err = uploadedReports(res, req)
	}
	if err == nil && inspect {
		var comparison importComparison
		comparison, err = s.compareReports(files)
		if err == nil {
			writeJSON(res, comparison)
			return
		}
	} else if err == nil {
		var result receipt
		result, err = s.publish(files, actor(req), action)
		if err == nil {
			if current {
				writeJSON(res, struct {
					State string `json:"state"`
					receipt
				}{"published", result})
			} else {
				writeJSON(res, result)
			}
			return
		}
	}
	if current {
		writeImportProblem(res, err)
		return
	}
	http.Error(res, err.Error(), http.StatusBadRequest)
}
