package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const auditRoute = "/api/audit/export"

// Use the actual per-request policy and guarded response. Outer host and
// browser routing are exercised separately by the workbench integration.
func auditMux(s *session) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET "+auditRoute, s.guard(auditAccess, s.auditExportStatus))
	m.HandleFunc("POST "+auditRoute+"/page", s.guard(auditAccess, s.auditExportPage))
	m.HandleFunc("POST "+auditRoute+"/verify", s.guard(auditAccess, s.auditExportVerify))
	m.HandleFunc("POST "+auditRoute+"/failed", s.guard(auditAccess, s.auditExportFailed))
	m.HandleFunc("POST "+auditRoute+"/receipt", s.guard(auditAccess, s.auditExportReceipt))
	return m
}

type auditFixture struct {
	dir, policy string
	tokens      map[string]string
	s           *session
	h           http.Handler
}

func auditWorkspace(t *testing.T) *auditFixture {
	t.Helper()
	path, tokens := makePolicy(t)
	f := &auditFixture{dir: t.TempDir(), policy: path, tokens: tokens}
	f.open(t)
	t.Cleanup(func() {
		if f.s != nil {
			if err := f.s.close(); err != nil {
				t.Error(err)
			}
		}
	})
	return f
}

func (f *auditFixture) open(t *testing.T) {
	t.Helper()
	if f.s != nil {
		if err := f.s.close(); err != nil {
			t.Fatal(err)
		}
	}
	s, err := newSession(f.dir, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	f.s, f.h = s, auditMux(s)
}

func auditHTTP(h http.Handler, token, op, revision string, body []byte) *httptest.ResponseRecorder {
	method, route := "GET", auditRoute
	if op != "" {
		method, route = "POST", route+"/"+op
	}
	req := httptest.NewRequest(method, "http://"+localHost+route, bytes.NewReader(body))
	req.Header.Set("Origin", "http://"+localHost)
	req.Header.Set("X-CatchClaw-Session", "synthetic")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if revision != "" {
		req.Header.Set("X-CatchClaw-Revision", revision)
	}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	return res
}

func (f *auditFixture) call(t *testing.T, op, revision string, body []byte, want int) []byte {
	t.Helper()
	res := auditHTTP(f.h, f.tokens["admin"], op, revision, body)
	if res.Code != want {
		t.Fatalf("%s expected %d, got %d: %.150s", op, want, res.Code, res.Body.String())
	}
	if want == 200 && (op == "verify" || op == "page") && !strings.HasPrefix(res.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatal("missing download disposition")
	}
	return res.Body.Bytes()
}

func parseAudit[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func auditBytes(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *auditFixture) status(t *testing.T) auditStatus {
	t.Helper()
	s := parseAudit[auditStatus](t, f.call(t, "", "", nil, 200))
	if !auditHash(s.Revision) {
		t.Fatal("missing revision")
	}
	return s
}

func (f *auditFixture) seed(t *testing.T, n int) {
	t.Helper()
	p := leasedActor(t, f.s, f.tokens["operator"])
	// Stage the test history through the ordinary journal writer with one
	// fsync. The exported transitions themselves always use normal commits.
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	staging := &session{access: f.s.access, current: f.s.current}
	err := f.s.db.Update(func(tx *bolt.Tx) error {
		for range n {
			next := staging.current
			if err := staging.writeChange(tx, &next, logChange(p, "original", "", "sensitive-fixture")); err != nil {
				return err
			}
			staging.current = next
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	f.s.current = staging.current
}

func (f *auditFixture) private(t *testing.T, raw []byte) {
	t.Helper()
	ids := []string{"sensitive-fixture", "example-enterprise", "eu-demo", "prod-sim", "support-mcp", "local-admin", "local-operator", "workspace.db",
		"actor", "case_id", "target", "filename", "policy", "tenant_id", "region", "environment", "credential", "audit_pending", "audit_acknowledged",
		"audit_failed", "audit_retried", "token"}
	for _, token := range f.tokens {
		ids = append(ids, token, evidence.HashBytes([]byte(token)))
	}
	for _, id := range ids {
		if bytes.Contains(raw, []byte(id)) {
			t.Fatal("non-allowlisted field or material escaped")
		}
	}
}

func TestAuditExportFixedWindowRestartRetryAndCatchUp(t *testing.T) {
	f := auditWorkspace(t)
	empty := f.status(t)
	if empty.State != "empty" || empty.HasMore || empty.HighWater != 0 {
		t.Fatal("unexpected non-empty journal")
	}
	f.call(t, "page", empty.Revision, nil, 409)
	if res := protectedRequest(f.s.handler(localHost), f.tokens["operator"], "POST", "/api/sample", ""); res.Code != 200 {
		t.Fatal("seed report")
	}
	f.seed(t, 268)
	current := f.s.read()
	if len(current.audit) != 256 || current.sequence != 269 {
		t.Fatal("did not exceed the recent UI window")
	}
	ready := f.status(t)
	if ready.State != "ready" || ready.HighWater != 269 || !ready.HasMore || ready.Newer {
		t.Fatalf("wrong initial cursor: %+v", ready)
	}
	f.call(t, "page", empty.Revision, nil, 409)
	first := f.call(t, "page", ready.Revision, nil, 200)
	pending := f.status(t)
	if pending.State != "pending" || pending.Page != 1 || pending.Count != 64 || pending.Attempts != 1 || pending.Through != 0 {
		t.Fatalf("unexpected pending %+v", pending)
	}
	if !bytes.Equal(first, f.call(t, "page", pending.Revision, nil, 200)) || pending != f.status(t) {
		t.Fatal("retry opened a second batch")
	}
	f.seed(t, 1)
	active := f.status(t)
	if active.HighWater != 269 || !active.Newer || pending.Revision == active.Revision {
		t.Fatal("later activity extended open export")
	}
	f.call(t, "failed", pending.Revision, nil, 409)
	failed := parseAudit[auditStatus](t, f.call(t, "failed", active.Revision, nil, 200))
	if failed.State != "failed" || failed.BatchID != pending.BatchID || failed.Through != 0 {
		t.Fatal("failed handover advanced cursor")
	}
	f.call(t, "failed", failed.Revision, nil, 200)
	old, err := AuditReceipt(first)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, "receipt", failed.Revision, old, 409)
	f.open(t)
	if failed != f.status(t) {
		t.Fatal("restart changed the failed transfer")
	}
	if !bytes.Equal(first, f.call(t, "page", failed.Revision, nil, 200)) {
		t.Fatal("retry altered page bytes")
	}
	retry := f.status(t)
	if retry.State != "retried" || retry.Attempts != 2 || retry.Through != 0 || retry.BatchID != failed.BatchID {
		t.Fatalf("retry lost identity: %+v", retry)
	}
	f.open(t)
	if retry != f.status(t) {
		t.Fatal("lost retry on restart")
	}
	seen := map[string]bool{}
	var previous auditAck
	snapshotID := ""
	for n := uint64(1); n <= 6; n++ {
		before := f.status(t)
		data := f.call(t, "page", before.Revision, nil, 200)
		p := parseAudit[auditPage](t, data)
		f.private(t, data)
		status := f.status(t)
		if p.Page != n || !auditHash(p.SourceID) || p.SourceID != pending.SourceID || status.BatchID != p.BatchID || p.After != previous.Through ||
			(n > 1 && (p.Predecessor == nil || *p.Predecessor != previous)) {
			t.Fatalf("wrong predecessor on page %d", n)
		}
		if n == 1 {
			snapshotID = p.SnapshotID
			if p.Records[0].Action != "sample" || p.Records[0].Added == 0 || !bytes.Equal(first, data) {
				t.Fatal("earliest record not recovered")
			}
		} else {
			f.call(t, "receipt", status.Revision, auditBytes(t, previous), 409)
		}
		if n <= 5 && (p.HighWater != 269 || p.SnapshotID != snapshotID) || n == 6 && (p.HighWater != 270 || p.SnapshotID == snapshotID || p.Count != 1) {
			t.Fatal("window boundary drift")
		}
		for _, item := range p.Records {
			if seen[item.RecordID] || item.Sequence != uint64(len(seen))+1 {
				t.Fatal("duplicate or missing action")
			}
			seen[item.RecordID] = true
		}
		ack, err := AuditReceipt(data)
		if err != nil {
			t.Fatal(err)
		}
		verified := f.call(t, "verify", status.Revision, data, 200)
		if !bytes.Equal(verified, ack) || status != f.status(t) {
			t.Fatal("verification mutated source or diverged")
		}
		f.private(t, ack)
		previous = parseAudit[auditAck](t, ack)
		applied := parseAudit[auditStatus](t, f.call(t, "receipt", status.Revision, ack, 200))
		if applied.State != "acknowledged" || applied.ReceiptID != previous.ReceiptID || applied.Through != p.Through || applied.HasMore != (n != 6) {
			t.Fatal("wrong acknowledged cursor")
		}
		f.call(t, "receipt", status.Revision, ack, 409)
		f.call(t, "receipt", applied.Revision, ack, 200)
		if applied != f.status(t) {
			t.Fatal("duplicate acknowledgement changed the cursor")
		}
		if n == 2 {
			f.open(t)
			if applied != f.status(t) {
				t.Fatal("acknowledgement lost after restart")
			}
		}
	}
	end := f.status(t)
	if len(seen) != 270 || end.HasMore || end.Newer || end.Through != 270 || f.s.read().sequence != 284 {
		t.Fatalf("unexpected feedback: %+v", end)
	}
	f.call(t, "page", end.Revision, nil, 409)
	f.open(t)
	if end != f.status(t) {
		t.Fatal("transfer yielded itself after restart")
	}
	t.Logf("%d unique events over %d pages, journal rows %d, recent activity %d", len(seen), end.Page, f.s.read().sequence, len(f.s.read().audit))
}
