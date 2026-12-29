package workbench

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func projectionURL(id string, at, known time.Time, revision string) string {
	q := url.Values{"at": {at.Format(time.RFC3339Nano)}, "known_at": {known.Format(time.RFC3339Nano)}}
	if revision != "" {
		q.Set("publication_revision", revision)
	}
	return "/api/cases/" + id + "/projection?" + q.Encode()
}

func decodeCaseProjection(t *testing.T, res *httptest.ResponseRecorder) caseProjectionView {
	t.Helper()
	var v caseProjectionView
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &v) != nil ||
		v.Schema != caseProjectionSchema || !evidence.IsHash(v.BasisDigest) {
		t.Fatalf("invalid projection response HTTP %d: %s", res.Code, res.Body)
	}
	return v
}

func TestCaseProjectionPinnedReportReplay(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			_ = s.close()
		}
	}()
	h := s.handler(localHost)
	files := testSamples(t)
	if res := request(h, "POST", "/api/reports", files[1]); res.Code != 200 {
		t.Fatal(res.Code)
	}
	id := subjectID(t, s, "support-mcp")
	end := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	path := projectionURL(id, end, end, "")
	initial := decodeCaseProjection(t, request(h, "GET", path))
	if initial.Case == nil || initial.PublicationRevision != "1" || len(initial.Events) != 1 ||
		initial.BasisReports != 1 || len(initial.Originals) != 1 || initial.Originals[0].Publication.Revision != "1" {
		t.Fatal("missing initial report basis")
	}
	if res := request(h, "POST", "/api/reports", files[3], files[4]); res.Code != 200 {
		t.Fatal(res.Code)
	}
	pin := projectionURL(id, end, end, initial.PublicationRevision)
	current := decodeCaseProjection(t, request(h, "GET", path))
	if current.Case.Decision != "reopened" || current.PublicationRevision != "2" || len(current.Events) != 3 ||
		!reflect.DeepEqual(current.Case, &s.read().byID[id].Summary) ||
		!reflect.DeepEqual(initial, decodeCaseProjection(t, request(h, "GET", pin))) {
		t.Fatal("later reports changed the pinned projection")
	}
	// A late report describes the original observation, but becomes
	// available after the otherwise latest observation.
	late := files[1]
	late.Raw = bytes.Replace(late.Raw, []byte(`"known_at":"2026-12-20T12:01:00Z"`), []byte(`"known_at":"2026-12-20T12:32:00Z"`), 1)
	var readers [8]*httptest.ResponseRecorder
	var wg sync.WaitGroup
	for i := range readers {
		wg.Go(func() { readers[i] = request(h, "GET", pin) })
	}
	if res := request(h, "POST", "/api/reports", late); res.Code != 200 {
		t.Fatal(res.Code)
	}
	wg.Wait()
	for _, r := range readers {
		if !reflect.DeepEqual(initial, decodeCaseProjection(t, r)) {
			t.Fatal("concurrent import changed a pinned read")
		}
	}
	beforeLate := projectionURL(id, end.Add(-30*time.Minute), end.Add(-29*time.Minute), "")
	// The earlier known cutoff excludes both later knowledge and any
	// compound report whose own effective cutoff is later.
	early := decodeCaseProjection(t, request(h, "GET", beforeLate))
	for _, event := range early.Events {
		if event.KnownAt.After(early.KnownAt) || event.At.After(early.At) {
			t.Fatal("future report entered projection")
		}
	}
	latest := decodeCaseProjection(t, request(h, "GET", path))
	if len(latest.Events) != 4 || latest.BasisDigest == current.BasisDigest || latest.PublicationRevision != "3" {
		t.Fatal("late report did not become visible at later cutoff")
	}
	knownBeforeLate := time.Date(2026, 12, 20, 12, 31, 0, 0, time.UTC)
	beforeKnown := decodeCaseProjection(t, request(h, "GET", projectionURL(id, knownBeforeLate, knownBeforeLate, "")))
	if len(beforeKnown.Events) != 3 {
		t.Fatal("late report leaked into earlier knowledge cutoff")
	}
	if res := request(h, "POST", "/api/reports", late); res.Code != 200 {
		t.Fatal(res.Code)
	}
	head := s.read().head
	if !reflect.DeepEqual(latest, decodeCaseProjection(t, request(h, "GET", path))) || s.read().head != head {
		t.Fatal("duplicate report or read changed the projection")
	}
	before := request(h, "GET", path).Body.Bytes()
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if after := request(s.handler(localHost), "GET", path); !bytes.Equal(before, after.Body.Bytes()) ||
		!reflect.DeepEqual(initial, decodeCaseProjection(t, request(s.handler(localHost), "GET", pin))) ||
		s.read().head != head {
		t.Fatal("original report basis or read-only state changed on restart")
	}
}

func TestCaseProjectionAdvisoryContext(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if res := request(h, "POST", "/api/reports", advisoryFile(t, "discovery"), advisoryFile(t, "mcp-repair")); res.Code != 200 {
		t.Fatal(res.Code)
	}
	id := subjectID(t, s, "mcp-live")
	at := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	known := at.Add(20 * time.Minute)
	first := decodeCaseProjection(t, request(h, "GET", projectionURL(id, at, known, "")))
	if first.Case.Decision != "ready_to_close" || first.Case.AdvisoryHold != nil || first.BasisReports != 2 {
		t.Fatal("repair fixture did not recommend closure")
	}
	late := vendorReport(t, "mcp-secondary", 0, true)
	late.At = late.At.Add(3 * time.Minute)
	late.KnownAt = late.KnownAt.Add(44 * time.Minute)
	if res := request(h, "POST", "/api/reports", advisoryInput(t, late)); res.Code != 200 {
		t.Fatal(res.Code)
	}
	beforeKnowledge := decodeCaseProjection(t, request(h, "GET", projectionURL(id, at, at, "")))
	afterKnowledge := decodeCaseProjection(t, request(h, "GET", projectionURL(id, at, known, "")))
	if beforeKnowledge.Case.Decision != "ready_to_close" || beforeKnowledge.BasisReports != 2 ||
		afterKnowledge.Case.Decision != "needs_evidence" || afterKnowledge.Case.AdvisoryHold == nil ||
		afterKnowledge.Case.AdvisoryHold.Reason != "vendor_statements_conflict" ||
		afterKnowledge.BasisReports != 3 || !reflect.DeepEqual(first.Events, afterKnowledge.Events) ||
		!reflect.DeepEqual(first, decodeCaseProjection(t, request(h, "GET", projectionURL(id, at, known, first.PublicationRevision)))) {
		t.Fatal("advisory sibling or late knowledge projected incorrectly")
	}
	// A same-name bulletin from a different component supplier has the
	// same scope and case context, but is outside the exact advisory group.
	unrelated := vendorReport(t, "mcp-secondary", 5, true)
	f := &unrelated.Findings[0]
	f.Dependency.Origin = "other-origin"
	f.Dependency.Publisher = "other-publisher"
	f.Advisory.SupplyComponent = f.Dependency.SupplyComponent
	f.Runtime.SupplyComponent = f.Dependency.SupplyComponent
	if res := request(h, "POST", "/api/reports", advisoryInput(t, unrelated)); res.Code != 200 {
		t.Fatal(res.Code)
	}
	unchanged := decodeCaseProjection(t, request(h, "GET", projectionURL(id, at, known, "")))
	afterKnowledge.PublicationRevision = unchanged.PublicationRevision
	if !reflect.DeepEqual(unchanged, afterKnowledge) {
		t.Fatal("unrelated supplier changed the exact case replay basis")
	}
}

func TestCaseProjectionPublicationPinRequiresReportBatch(t *testing.T) {
	s, err := newSession(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	files := testSamples(t)
	for _, file := range []Artifact{files[1], files[1], files[3]} {
		if res := request(h, "POST", "/api/reports", file); res.Code != 200 {
			t.Fatal(res.Code)
		}
	}
	id := subjectID(t, s, "support-mcp")
	end := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	if s.read().sequence != 3 || s.read().inbox.last.Revision != 3 ||
		decodeCaseProjection(t, request(h, "GET", projectionURL(id, end, end, "1"))).PublicationRevision != "1" ||
		decodeCaseProjection(t, request(h, "GET", projectionURL(id, end, end, "3"))).PublicationRevision != "3" ||
		request(h, "GET", projectionURL(id, end, end, "2")).Code != 400 {
		t.Fatal("non-publication journal revision was accepted as a report pin")
	}
}

func TestCaseProjectionCompoundAndStaticReplay(t *testing.T) {
	files := testSamples(t)
	w, err := (snapshot{}).merge([]Artifact{files[4]})
	if err != nil {
		t.Fatal(err)
	}
	c := briefCase(t, w, "support-mcp")
	if len(c.Events[0].prior) == 0 {
		t.Fatal("compound fixture needs an embedded earlier signal")
	}
	at := c.Events[0].prior[len(c.Events[0].prior)-1].At
	q := caseProjectionQuery{At: at, KnownAt: c.Events[0].KnownAt}
	v, err := w.projectCaseAt(c, q, true)
	if err != nil || v.Case != nil || len(v.Events) != 0 || v.BasisReports != 0 {
		t.Fatal("isolated embedded signal became an original report", err, v.Status)
	}
	w, err = w.merge([]Artifact{files[3]})
	if err != nil {
		t.Fatal(err)
	}
	v, err = w.projectCaseAt(w.byID[c.ID], q, true)
	if err != nil || v.Case == nil || v.Case.Decision != "ready_to_close" || len(v.Events) != 1 {
		t.Fatal("admitted earlier repair missing", err)
	}
	static, err := Load("sample")
	if err != nil {
		t.Fatal(err)
	}
	end := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	path := projectionURL(c.ID, end, end, "")
	v = decodeCaseProjection(t, request(static.Handler(localHost), "GET", path))
	if v.PublicationRevision != "" || v.Case.Decision != "reopened" || len(v.Originals) != 3 {
		t.Fatal("legacy read-only manifest unavailable")
	}
	if res := request(static.Handler(localHost), "GET", projectionURL(c.ID, end, end, "1")); res.Code != 400 {
		t.Fatal("static manifest invented a local publication revision")
	}
	for _, a := range v.Originals {
		if a.Publication != nil || a.OriginalDigest != evidence.HashBytes(static.Artifacts[a.Artifact].Raw) {
			t.Fatal("static manifest original identity incorrect")
		}
	}
	forward, err := (snapshot{}).merge(files)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(files)
	reverse, err := (snapshot{}).merge(files)
	if err != nil {
		t.Fatal(err)
	}
	query := caseProjectionQuery{At: end, KnownAt: end}
	a, err := forward.projectCaseAt(forward.byID[c.ID], query, false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := reverse.projectCaseAt(reverse.byID[c.ID], query, false)
	if err != nil || !reflect.DeepEqual(a, b) {
		t.Fatal("canonical case/event identity depended on import order", err)
	}
}

func TestCaseProjectionScopeAndErrors(t *testing.T) {
	policyPath, tokens := makePolicy(t)
	s, err := newSession(t.TempDir(), policyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if res := protectedRequest(h, tokens["operator"], "POST", "/api/sample", ""); res.Code != 200 {
		t.Fatal(res.Code)
	}
	id := subjectID(t, s, "support-mcp")
	end := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	path := projectionURL(id, end, end, "")
	before := s.read().head
	viewer := decodeCaseProjection(t, protectedRequest(h, tokens["viewer"], "GET", path, ""))
	admin := decodeCaseProjection(t, protectedRequest(h, tokens["admin"], "GET", path, ""))
	if viewer.BasisDigest != admin.BasisDigest || len(viewer.Originals) != 0 || len(admin.Originals) == 0 || s.read().head != before {
		t.Fatal("role separation or read-only contract failed")
	}
	for _, e := range viewer.Events {
		if e.Artifact != "" {
			t.Fatal("original reference exposed to viewer")
		}
	}
	digests := make([]string, 0, len(admin.Originals))
	byArtifact := map[string]string{}
	for _, a := range admin.Originals {
		raw := s.read().Artifacts[a.Artifact].Raw
		canonical, err := evidence.HashJSON(raw)
		if err != nil || a.CanonicalDigest != canonical || a.OriginalDigest != evidence.HashBytes(raw) ||
			protectedRequest(h, tokens["viewer"], "GET", "/api/reports/"+a.Artifact, "").Code != 403 {
			t.Fatal("original report access widened")
		}
		digests = append(digests, canonical)
		byArtifact[a.Artifact] = canonical
	}
	slices.Sort(digests)
	basis, err := evidence.HashValue(map[string]any{"schema": admin.Schema, "case_id": id,
		"at": admin.At, "known_at": admin.KnownAt, "reports": digests})
	if err != nil || basis != viewer.BasisDigest {
		t.Fatal("independent reconstruction did not match the report basis")
	}
	for _, e := range admin.Events {
		eventID, err := evidence.HashValue(map[string]string{"schema": admin.Schema, "case_id": id, "report_digest": byArtifact[e.Artifact]})
		if err != nil || eventID != e.ID {
			t.Fatal("independent event identity did not match the report")
		}
	}
	for _, malformed := range []string{
		"/api/cases/" + id + "/projection", path + "&at=2026-12-20T12:00:00Z",
		path + "&unexpected=1", path + "&publication_revision=01", path + "&publication_revision=9999",
		projectionURL(id, end, end.Add(-time.Second), ""),
	} {
		if res := protectedRequest(h, tokens["viewer"], "GET", malformed, ""); res.Code != 400 || res.Header().Get("Content-Type") != "application/json; charset=utf-8" {
			t.Fatal("invalid query not rejected", res.Code)
		}
	}
	if protectedRequest(h, "", "GET", path, "").Code != 401 ||
		protectedRequest(h, tokens["admin"], "GET", projectionURL(sampleCaseID(t, "T-17"), end, end, ""), "").Code != 404 {
		t.Fatal("unauthorized or out-of-scope projection accepted")
	}
	policy, err := readPolicy(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := range policy.Users {
		if policy.Users[i].Role == "viewer" {
			policy.Users[i].Revoked = true
		}
	}
	raw, err := json.Marshal(policy)
	if err != nil || os.WriteFile(policyPath, raw, 0600) != nil ||
		protectedRequest(h, tokens["viewer"], "GET", path, "").Code != 401 || s.read().head != before {
		t.Fatal("revoked projection access or altered history")
	}
}

type caseProjectionSchemaLoader struct{}

func (caseProjectionSchemaLoader) Load(string) (any, error) {
	return nil, errors.New("only the local case projection schema is registered")
}

func TestCaseProjectionPublishedContract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "schemas", "case-projection-v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	compiler.UseLoader(caseProjectionSchemaLoader{})
	const resource = "https://catchclaw.dev/schemas/case-projection-v1.schema.json"
	if err := compiler.AddResource(resource, doc); err != nil {
		t.Fatal(err)
	}
	contract, err := compiler.Compile(resource)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(res *httptest.ResponseRecorder) {
		t.Helper()
		if res.Code != 200 {
			t.Fatal(res.Code)
		}
		instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(res.Body.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if err := contract.Validate(instance); err != nil {
			t.Fatal(err)
		}
	}
	policy, tokens := makePolicy(t)
	s, err := newSession("", policy)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if res := protectedRequest(h, tokens["admin"], "POST", "/api/sample", ""); res.Code != 200 {
		t.Fatal(res.Code)
	}
	id := subjectID(t, s, "support-mcp")
	end := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	empty := end.Add(-2 * time.Hour)
	validate(protectedRequest(h, tokens["viewer"], "GET", projectionURL(id, end, end, ""), ""))
	validate(protectedRequest(h, tokens["admin"], "GET", projectionURL(id, end, end, ""), ""))
	validate(protectedRequest(h, tokens["admin"], "GET", projectionURL(id, empty, empty, ""), ""))
	// A later vendor statement is admitted independently of the target's
	// own original report, exercising the advisory-hold response shape.
	held, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer held.close()
	h = held.handler(localHost)
	if res := request(h, "POST", "/api/reports", advisoryFile(t, "discovery"), advisoryFile(t, "mcp-repair"),
		advisoryInput(t, vendorReport(t, "mcp-secondary", 44, true))); res.Code != 200 {
		t.Fatal(res.Code)
	}
	id = subjectID(t, held, "mcp-live")
	res := request(h, "GET", projectionURL(id, end, end, ""))
	if decodeCaseProjection(t, res).Case.AdvisoryHold == nil {
		t.Fatal("missing advisory hold fixture")
	}
	validate(res)
}

func BenchmarkCaseProjection(b *testing.B) {
	w, err := Load("sample")
	if err != nil {
		b.Fatal(err)
	}
	state := indexWorkspace(w, nil)
	end := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	for _, c := range state.Cases {
		if c.Subject != "support-mcp" && c.Subject != "mcp-live" {
			continue
		}
		b.Run(c.Kind, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := state.projectCaseAt(&c, caseProjectionQuery{At: end, KnownAt: end}, true); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
