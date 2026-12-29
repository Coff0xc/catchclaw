package workbench

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const caseProjectionSchema = "catchclaw.case-projection/v1"

var errCaseProjection = errors.New("case projection unavailable")

type caseProjectionQuery struct {
	At, KnownAt time.Time
	Publication uint64
}

type caseProjectionEvent struct {
	ID       string    `json:"event_id"`
	At       time.Time `json:"at"`
	KnownAt  time.Time `json:"known_at"`
	Decision string    `json:"decision"`
	Artifact string    `json:"artifact,omitempty"`
}

type caseProjectionReceipt struct {
	Revision string    `json:"revision"`
	At       time.Time `json:"at"`
	Source   string    `json:"source"`
}

type caseProjectionOriginal struct {
	Artifact        string                 `json:"artifact"`
	Filename        string                 `json:"filename"`
	CanonicalDigest string                 `json:"canonical_digest"`
	OriginalDigest  string                 `json:"original_digest"`
	Publication     *caseProjectionReceipt `json:"publication,omitempty"`
}

type caseProjectionView struct {
	Schema              string                   `json:"schema"`
	CaseID              string                   `json:"case_id"`
	At                  time.Time                `json:"at"`
	KnownAt             time.Time                `json:"known_at"`
	PublicationRevision string                   `json:"publication_revision,omitempty"`
	Status              string                   `json:"status"`
	Case                *Summary                 `json:"case,omitempty"`
	Events              []caseProjectionEvent    `json:"events"`
	BasisReports        int                      `json:"basis_reports"`
	BasisDigest         string                   `json:"basis_digest"`
	Originals           []caseProjectionOriginal `json:"originals,omitempty"`
}

// The report clocks and the local publication revision are distinct. The
// latter pins the set of admitted original reports, including late imports.
func parseCaseProjectionQuery(raw string, interactive bool, last uint64) (caseProjectionQuery, bool) {
	var q caseProjectionQuery
	if len(raw) > 512 {
		return q, false
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return q, false
	}
	for key, entries := range values {
		if len(entries) != 1 || (key != "at" && key != "known_at" && key != "publication_revision") {
			return q, false
		}
	}
	q.At, err = time.Parse(time.RFC3339Nano, values.Get("at"))
	if err != nil || q.At.IsZero() {
		return q, false
	}
	q.KnownAt, err = time.Parse(time.RFC3339Nano, values.Get("known_at"))
	if err != nil || q.KnownAt.Before(q.At) {
		return q, false
	}
	q.At, q.KnownAt = q.At.UTC(), q.KnownAt.UTC()
	q.Publication = last
	if values.Has("publication_revision") {
		raw := values.Get("publication_revision")
		q.Publication, err = strconv.ParseUint(raw, 10, 64)
		if !interactive || err != nil || q.Publication == 0 || strconv.FormatUint(q.Publication, 10) != raw || q.Publication > last {
			return q, false
		}
	}
	return q, true
}

// Replay only the selected case and, for supply cases, its exact scope and
// advisory-ID candidates. The existing advisory reducer decides the actual
// supplier/component grouping. No current assignment, exception, delivery
// receipt or transient analysis enters the report projection.
func (w snapshot) projectCaseAt(target *Case, q caseProjectionQuery, originals bool) (caseProjectionView, error) {
	view := caseProjectionView{Schema: caseProjectionSchema, CaseID: target.ID, At: q.At, KnownAt: q.KnownAt,
		Status: "no_report_at_cutoff", Events: []caseProjectionEvent{}}
	if q.Publication != 0 {
		view.PublicationRevision = strconv.FormatUint(q.Publication, 10)
	}
	selected := Workspace{Mode: w.Mode, Artifacts: w.Artifacts}
	for _, c := range w.Cases {
		if c.ID != target.ID && (target.Kind != "supply" || target.Context == "" || c.Kind != target.Kind || c.Scope != target.Scope || c.Context != target.Context) {
			continue
		}
		historical := Case{Summary: Summary{ID: c.ID, Kind: c.Kind, Subject: c.Subject, Context: c.Context, Scope: c.Scope}}
		seen := map[string]bool{}
		for _, e := range c.Events {
			if !eventVisibleAt(e, q.At, q.KnownAt) {
				continue
			}
			if q.Publication != 0 {
				stamp := w.inbox.published[e.Artifact]
				if stamp.Revision == 0 || stamp.At.IsZero() {
					return view, errCaseProjection
				}
				if stamp.Revision > q.Publication {
					continue
				}
			}
			a, exists := w.Artifacts[e.Artifact]
			if !exists || !evidence.IsHash(a.digest) || e.signal.At.IsZero() || e.signal.KnownAt.IsZero() {
				return view, errCaseProjection
			}
			if seen[a.digest] {
				continue
			}
			seen[a.digest] = true
			historical.Events = append(historical.Events, e)
		}
		if len(historical.Events) != 0 {
			selected.Cases = append(selected.Cases, historical)
		}
	}
	// finish sorts the newly copied events and runs the same case, owner
	// and cross-deployment advisory projection as ordinary report imports.
	groups := selected.finish()
	for _, c := range selected.Cases {
		if c.ID != target.ID {
			continue
		}
		view.Status, view.Case = "projected", &c.Summary
		for _, e := range c.Events {
			a := w.Artifacts[e.Artifact]
			id, err := evidence.HashValue(struct {
				Schema       string `json:"schema"`
				CaseID       string `json:"case_id"`
				ReportDigest string `json:"report_digest"`
			}{caseProjectionSchema, c.ID, a.digest})
			if err != nil {
				return view, err
			}
			event := caseProjectionEvent{ID: id, At: e.At, KnownAt: e.KnownAt, Decision: e.Decision}
			if originals {
				event.Artifact = e.Artifact
			}
			view.Events = append(view.Events, event)
		}
		break
	}
	// The returned groups are the exact component/binding groups used by
	// this projection's advisory reducer. A similarly named bulletin from
	// another supplier must not enter this case's replay basis.
	basis := map[string]Artifact{}
	if view.Case != nil {
		related := map[string]bool{target.ID: true}
		for _, group := range groups {
			if !slices.ContainsFunc(group.Deployments, func(d advisoryDeployment) bool { return d.CaseID == target.ID }) {
				continue
			}
			for _, d := range group.Deployments {
				related[d.CaseID] = true
			}
			break
		}
		for _, c := range selected.Cases {
			if !related[c.ID] {
				continue
			}
			for _, e := range c.Events {
				a := w.Artifacts[e.Artifact]
				if _, exists := basis[a.digest]; !exists {
					basis[a.digest] = a
				}
			}
		}
	}
	digests := make([]string, 0, len(basis))
	for digest := range basis {
		digests = append(digests, digest)
	}
	slices.Sort(digests)
	view.BasisReports = len(digests)
	digest, err := evidence.HashValue(struct {
		Schema  string    `json:"schema"`
		CaseID  string    `json:"case_id"`
		At      time.Time `json:"at"`
		KnownAt time.Time `json:"known_at"`
		Reports []string  `json:"reports"`
	}{caseProjectionSchema, target.ID, q.At, q.KnownAt, digests})
	if err != nil {
		return view, err
	}
	view.BasisDigest = digest
	if originals {
		for _, key := range digests {
			a := basis[key]
			item := caseProjectionOriginal{Artifact: a.ID, Filename: a.Filename, CanonicalDigest: key, OriginalDigest: evidence.HashBytes(a.Raw)}
			if stamp := w.inbox.published[a.ID]; stamp.Revision != 0 {
				item.Publication = &caseProjectionReceipt{Revision: strconv.FormatUint(stamp.Revision, 10), At: stamp.At, Source: stamp.Source}
			}
			view.Originals = append(view.Originals, item)
		}
	}
	return view, nil
}

func (s *session) caseProjection(res http.ResponseWriter, req *http.Request) {
	w := s.read()
	c := w.byID[req.PathValue("id")]
	if c == nil || !s.access.scope.allows(c.Scope) {
		http.NotFound(res, req)
		return
	}
	q, ok := parseCaseProjectionQuery(req.URL.RawQuery, s.interactive, w.inbox.last.Revision)
	if !ok {
		writeCaseProjectionError(res, http.StatusBadRequest, "invalid_case_projection_query")
		return
	}
	if s.interactive && q.Publication == 0 {
		writeCaseProjectionError(res, http.StatusServiceUnavailable, "case_projection_unavailable")
		return
	}
	if s.interactive {
		published := false
		for _, stamp := range w.inbox.published {
			if stamp.Revision == q.Publication {
				published = true
				break
			}
		}
		if !published {
			if q.Publication == w.inbox.last.Revision {
				writeCaseProjectionError(res, http.StatusServiceUnavailable, "case_projection_unavailable")
			} else {
				writeCaseProjectionError(res, http.StatusBadRequest, "invalid_case_projection_query")
			}
			return
		}
	}
	view, err := w.projectCaseAt(c, q, actor(req).can(evidenceAccess))
	if req.Context().Err() != nil {
		return
	}
	if err != nil {
		writeCaseProjectionError(res, http.StatusServiceUnavailable, "case_projection_unavailable")
		return
	}
	writeJSON(res, view)
}

func writeCaseProjectionError(res http.ResponseWriter, status int, code string) {
	res.Header().Set("Content-Type", "application/json; charset=utf-8")
	res.WriteHeader(status)
	writeJSON(res, map[string]string{"error": code})
}
