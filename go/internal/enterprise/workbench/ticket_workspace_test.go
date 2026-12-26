package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

func freshLocalQueue(t *testing.T, dir string, missing bool) {
	t.Helper()
	q, err := ticket.CreateQueue(dir, ticket.SyntheticDirectory(missing))
	if err != nil {
		t.Fatal(err)
	}
	if err = q.Close(); err != nil {
		t.Fatal(err)
	}
}

func ticketDesk(t *testing.T, dir, state, policy string) (*session, http.Handler) {
	t.Helper()
	s, err := newSession(state, policy)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.attachTicketQueue(dir); err != nil {
		_ = s.close()
		t.Fatal(err)
	}
	return s, s.handler(localHost)
}

func queuePost(h http.Handler, token, action, revision string, raw []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "http://"+localHost+ticketAPI+action, bytes.NewReader(raw))
	req.Header.Set("Origin", "http://"+localHost)
	req.Header.Set("X-CatchClaw-Session", "synthetic")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if revision != "" {
		req.Header.Set(ticketRevisionHeader, revision)
	}
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	return res
}

func currentRevision(t *testing.T, h http.Handler, token string, raw []byte) string {
	t.Helper()
	res := queuePost(h, token, "current", "", raw)
	if res.Code != 200 || res.Header().Get(ticketRevisionHeader) == "" {
		t.Fatal("missing current ticket revision", res.Code, res.Body)
	}
	return res.Header().Get(ticketRevisionHeader)
}

func readTicketQueue(t *testing.T, h http.Handler, token, rev string, raw []byte) ticketQueueResponse {
	t.Helper()
	res := queuePost(h, token, "queue", rev, raw)
	var view ticketQueueResponse
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &view) != nil || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(res.Code, res.Body)
	}
	for _, bad := range []string{"outbox.db", "receiver.db", "approval_id", "owner-mcp", "delivery_id", "case_digest", "authorization", "queue_ref", "item_refs", "independent-change-board", "triage-desk"} {
		if bytes.Contains(res.Body.Bytes(), []byte(bad)) {
			t.Fatal("private queue content", bad)
		}
	}
	return view
}

func downloadHandoff(t *testing.T, h http.Handler, token, revision string, exchange []byte) []byte {
	t.Helper()
	res := queuePost(h, token, "handoff", revision, exchange)
	var fields map[string]any
	if res.Code != 200 || !strings.Contains(res.Header().Get("Content-Disposition"), "ticket-handoff.json") ||
		json.Unmarshal(res.Body.Bytes(), &fields) != nil || len(fields) != 5 {
		t.Fatal(res.Code, res.Body)
	}
	for _, bad := range []string{"example-enterprise", "mcp-live", "mcp-secondary", "owner-", "approval", "receipt", "requester", "at\"", "plan", "decision", "delivery", "issue", "known_at", "path", "case_digest"} {
		if bytes.Contains(res.Body.Bytes(), []byte(bad)) {
			t.Fatal("reference contains private material", bad)
		}
	}
	return res.Body.Bytes()
}

func useQueue(t *testing.T, dir string, run func(*ticket.Queue) error) ticket.QueueView {
	t.Helper()
	q, err := ticket.OpenQueue(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	if err = run(q); err != nil {
		t.Fatal(err)
	}
	v, err := q.View()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func queueClock(sec int) time.Time { return ticketTime(55).Add(time.Duration(sec) * time.Second) }

func stageHandoff(t *testing.T, dir string, ref []byte, approval string) {
	t.Helper()
	bundle, err := ticketScenario("default")
	if err != nil {
		t.Fatal(err)
	}
	r, err := evaluateTicketBundle(bundle)
	var b ticketBundle
	if err != nil || json.Unmarshal(bundle, &b) != nil {
		t.Fatal(err)
	}
	auth, err := os.ReadFile(filepath.Join("..", "..", "..", "cmd", "ticket-queue", "testdata", approval+".json"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := ticket.ParseQueueApproval(auth)
	if err != nil {
		t.Fatal(err)
	}
	useQueue(t, dir, func(q *ticket.Queue) error {
		if err := q.PrepareWorkspace(queueClock(0), b.Exchange, r, 2, ref); err != nil {
			return err
		}
		return q.Approve(queueClock(10), a)
	})
}

func TestTicketWorkspaceHandoffReconcilesReceipt(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	freshLocalQueue(t, dir, false)
	s, h := ticketDesk(t, dir, "", "")
	defer s.close()
	raw := ticketGet(t, h, "template/default")
	if res := request(h, "POST", "/api/advisories/sample/upgrade"); res.Code != 200 {
		t.Fatal(res.Body)
	}
	before := s.read()
	original := currentTicket(t, s, h, raw)
	if original.Summary != (ticket.Summary{Bindings: 3, Verified: 1, Affected: 1, Pending: 1}) || original.Business != nil {
		t.Fatal("wrong starting material")
	}
	rev := currentRevision(t, h, "", raw)
	inspect := func() ticketQueueResponse { return readTicketQueue(t, h, "", rev, raw) }
	initial := inspect()
	if initial.State != "matched" || !initial.CanExport || len(initial.Rows) != 3 ||
		initial.Rows[0].State != "ready" || initial.Rows[1].State != "ready" || initial.Rows[2].State != "hold_evidence" {
		t.Fatal("workbench and independent review diverged", initial)
	}
	ref := downloadHandoff(t, h, "", rev, raw)
	stageHandoff(t, dir, ref, "secondary")
	if rows := inspect().Rows; rows[0].State != "pending_approval" || rows[1].State != "approved" || rows[1].Receipt != "" {
		t.Fatal("approval counted as delivery", rows)
	}
	for i, step := range []struct {
		stop, want string
		sent       int
	}{{"before", "reserved", 0}, {"after", "awaiting_reconciliation", 1}} {
		snapshot := useQueue(t, dir, func(q *ticket.Queue) error { return q.Send(queueClock(i+11), "secondary-1", 1, step.stop) })
		if snapshot.Transfers != step.sent || snapshot.Recorded != 0 {
			t.Fatal("queue interruption", i)
		}
		row := inspect().Rows[1]
		if row.State != step.want || row.Receipt != "" || !row.ReceivedAt.IsZero() {
			t.Fatal("unrecorded receipt was promoted", row)
		}
	}
	recorded := useQueue(t, dir, func(q *ticket.Queue) error { return q.Control(queueClock(13), "reconcile", "") })
	if recorded.Recorded != 1 || recorded.Transfers != 1 {
		t.Fatal("reconciliation redelivered")
	}
	receipt := recorded.Outbox[0]
	read := func(file string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, file+".db"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sender, receiver := read("outbox"), read("receiver")
	for range 3 {
		row := inspect().Rows[1]
		if row.State != "delivered" || row.To != "owner" || row.Receipt != receipt.ReceiptID || !row.ReceivedAt.Equal(receipt.ReceivedAt) {
			t.Fatal("not verified against receiver", row)
		}
	}
	if !bytes.Equal(sender, read("outbox")) || !bytes.Equal(receiver, read("receiver")) {
		t.Fatal("web read altered the stores")
	}
	useQueue(t, dir, func(q *ticket.Queue) error {
		return q.Callback(queueClock(14), receipt.ID, receipt.Recipient, "accept")
	})
	if row := inspect().Rows[1]; row.State != "owner_accepted" || row.Receipt != receipt.ReceiptID {
		t.Fatal("lost owner decision", row)
	}
	useQueue(t, dir, func(q *ticket.Queue) error { return q.Control(queueClock(15), "revoke", "secondary-fix-1") })
	if view := inspect(); view.CanExport || view.Rows[1].State != "revoked" || view.Rows[1].Receipt != "" || view.Rows[1].Historical != 1 {
		t.Fatal("withdrawn transfer shown as active", view)
	}
	if after := s.read(); after.head != before.head || after.sequence != before.sequence || len(after.assignments) != 0 ||
		!reflect.DeepEqual(original, currentTicket(t, s, h, raw)) {
		t.Fatal("delivery changed case evidence or the workbench journal")
	}
}
