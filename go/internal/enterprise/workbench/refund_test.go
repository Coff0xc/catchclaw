package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/refundreview"
)

func TestRefundSourceComparisonIsSeparateAndRestorable(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	if res := request(h, "POST", "/api/sample"); res.Code != 200 {
		t.Fatal(res.Body)
	}
	id := subjectID(t, s, "T-17")
	path := "/api/cases/" + id + "/refund/"
	start := getCase(t, h, id)
	if !start.RefundSample || len(start.Events) != 1 {
		t.Fatal("sample action")
	}
	if res := request(h, "GET", path+"sample"); res.Code != 200 || !bytes.Equal(res.Body.Bytes(), refundreview.Sample()) {
		t.Fatal("invalid sample")
	}
	want := []struct {
		name, decision, gross, net, excess string
		tx, rev                            int
	}{
		{"default", "violated", "12000", "12000", "2000", 2, 0},
		{"duplicate", "violated", "12000", "12000", "2000", 2, 0},
		{"missing-ledger", "unknown", "", "", "", 0, 0},
		{"within-limit", "satisfied", "10000", "10000", "0", 2, 0},
		{"before-revocation", "satisfied", "10000", "10000", "0", 2, 0},
		{"late-revocation", "violated", "10000", "10000", "0", 2, 0},
		{"reversal", "violated", "12000", "6000", "2000", 2, 1},
	}
	for i, expected := range want {
		res := request(h, "POST", path+expected.name)
		var row refundSummary
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &row) != nil || row.Number != i+1 || row.Source != expected.name || row.Decision != expected.decision || row.Transactions != expected.tx || row.Reversals != expected.rev || row.Gross != expected.gross || row.Net != expected.net || row.Excess != expected.excess || row.Calls != 2 || row.Attempts != 2 {
			t.Fatalf("%s: %d %s", expected.name, res.Code, res.Body)
		}
	}
	seq := s.read().sequence
	if res := protectedRequest(h, "", "POST", path+"upload", string(refundreview.Sample())); res.Code != 200 || s.read().sequence != seq {
		t.Fatal("duplicate source recorded again")
	}
	check := func(h http.Handler) {
		c := getCase(t, h, id)
		if len(c.Comparisons) != 7 || len(c.Events) != 1 || c.Decision != start.Decision || c.ID != start.ID || c.Reviewed || len(c.Runs) > 0 {
			t.Fatal("counterfactual changed case state")
		}
		if c.Comparisons[4].KnownAt.Equal(c.Comparisons[5].KnownAt) || c.Comparisons[0].ResultDigest != c.Comparisons[1].ResultDigest {
			t.Fatal("replay history lost")
		}
		var out bytes.Buffer
		if err := Run([]string{"--analyze", "refund", "--input", "../refundreview/sample.json"}, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		if res := request(h, "GET", path+"1"); res.Code != 200 || !bytes.Equal(res.Body.Bytes(), bytes.TrimSpace(out.Bytes())) {
			t.Fatal("native report differs from CLI")
		}
	}
	check(h)
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	again, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	check(again.handler(localHost))
}

func TestRefundRejectsScopeMismatchAndUnverifiedWrites(t *testing.T) {
	p, tokens := makePolicy(t)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, bytes.ReplaceAll(raw, []byte("example-enterprise"), []byte("demo-eu")), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := newSession("", p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if res := protectedRequest(h, tokens["operator"], "POST", "/api/sample", ""); res.Code != 200 {
		t.Fatal(res.Body)
	}
	id := subjectID(t, s, "T-17")
	path := "/api/cases/" + id + "/refund/"
	for _, role := range []string{"operator", "viewer"} {
		if protectedRequest(h, tokens[role], "POST", path+"default", "").Code != 403 || protectedRequest(h, tokens[role], "GET", path+"sample", "").Code != 403 {
			t.Fatal(role)
		}
	}
	if protectedRequest(h, tokens["operator"], "POST", "/api/analysis/refund/sample", "").Code != 404 {
		t.Fatal("analysis bypass")
	}
	for _, input := range []string{"{}", strings.Repeat(" ", refundreview.MaxInputBytes+1), strings.ReplaceAll(string(refundreview.Sample()), "demo-eu", "other"), strings.ReplaceAll(string(refundreview.Sample()), "T-17", "T-18")} {
		res := protectedRequest(h, tokens["reviewer"], "POST", path+"upload", input)
		if res.Code != 400 && res.Code != 409 {
			t.Fatal(res.Code)
		}
	}
	if s.read().refundBytes != 0 {
		t.Fatal("invalid replay left state")
	}
	if res := protectedRequest(h, tokens["reviewer"], "POST", path+"upload", string(refundreview.Sample())); res.Code != 200 {
		t.Fatal(res.Body)
	}
	if protectedRequest(h, tokens["viewer"], "GET", path+"1", "").Code != 403 || protectedRequest(h, tokens["reviewer"], "GET", path+"8", "").Code != 404 {
		t.Fatal("evidence permission or bounds")
	}
	w := s.read()
	row := w.refunds[id][0]
	row.Number++
	row.ResultDigest = "invalid"
	if w.appendRefund(id, row, activity{Action: "refund"}) == nil {
		t.Fatal("bad result accepted")
	}
	w.refundBytes = maxComparisonBytes
	if w.appendRefund(id, row, activity{Action: "refund"}) == nil {
		t.Fatal("accepted oversized history")
	}
}

func TestRefundConcurrentRetryDoesNotMultiplyEffects(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if request(h, "POST", "/api/sample").Code != 200 {
		t.Fatal("sample")
	}
	id := subjectID(t, s, "T-17")
	if request(h, "POST", "/api/cases/"+subjectID(t, s, "mcp-live")+"/refund/default").Code != 404 {
		t.Fatal("other case")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := request(h, "POST", "/api/cases/"+id+"/refund/default"); r.Code != 200 {
				t.Errorf("status %d", r.Code)
			}
		}()
	}
	wg.Wait()
	if len(getCase(t, h, id).Comparisons) != 1 {
		t.Fatal("retry duplicated")
	}
	if request(h, "POST", "/api/sample").Code != 200 || len(getCase(t, h, id).Comparisons) != 1 {
		t.Fatal("case update erased comparison")
	}
}
