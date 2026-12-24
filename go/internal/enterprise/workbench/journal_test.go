package workbench

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestRestoreOriginalsRunsAndHandoffs(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := newSession(dir, ""); err == nil {
		_ = opened.close()
		t.Fatal("two writers opened")
	}
	h := s.handler(localHost)
	files := testSamples(t)
	files[1].Raw = append([]byte(" \n"), files[1].Raw...)
	if res := request(h, "POST", "/api/reports", files...); res.Code != 200 {
		t.Fatal(res.Body)
	}
	id := subjectID(t, s, "support-mcp")
	route := "/api/cases/" + id
	for range 2 {
		if res := request(h, "POST", route+"/verify/repair"); res.Code != 200 {
			t.Fatal(res.Body)
		}
	}
	cmd := assignmentCommand{Action: "assign", Assignee: "team-x", Due: time.Now().Add(2 * time.Hour), Reference: "OPS-10"}
	raw, _ := json.Marshal(cmd)
	assign := func(b []byte) int { return protectedRequest(h, "", "POST", route+"/handoff", string(b)).Code }
	if assign(raw) != 200 || assign(raw) != 409 {
		t.Fatal("lost optimistic concurrency")
	}
	raw = []byte(`{"action":"acknowledge","version":1,"reference":"OPS-11"}`)
	if assign(raw) != 200 || assign(raw) != 409 || assign([]byte(`{"action":"close","version":2,"reference":"OPS-12"}`)) != 400 {
		t.Fatal("invalid handoff semantics")
	}
	if res := request(h, "POST", "/api/reports", Artifact{Filename: "bad.json", Raw: json.RawMessage("{}")}); res.Code != 400 {
		t.Fatal(res.Code)
	}
	before := s.read()
	if len(before.Artifacts) != 10 || before.sequence != 5 || len(before.runs[id]) != 2 || before.assignments[id].Status != "acknowledged" {
		t.Fatal("bad state before restart")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if res := request(h, "POST", route+"/verify/repair"); res.Code == 200 || s.read().head != before.head || len(s.read().runs[id]) != 2 {
		t.Fatal("published a failed write")
	}
	restored, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer restored.close()
	after := restored.read()
	if after.head != before.head || after.sequence != before.sequence || len(after.history[id]) != 2 || after.assignments[id].Status != "acknowledged" || len(after.runs[id]) != 2 || after.runs[id][0].Number != 2 {
		t.Fatal("lost history or repeated action during restore")
	}
	got := request(restored.handler(localHost), "GET", "/api/reports/r2")
	if !bytes.Equal(got.Body.Bytes(), files[1].Raw) {
		t.Fatal("changed original bytes")
	}
	if restored.read().sequence != 6 {
		t.Fatal("read not recorded")
	}
}

func TestRejectDamagedState(t *testing.T) {
	for _, problem := range []string{"bytes", "gap", "header", "empty"} {
		t.Run(problem, func(t *testing.T) {
			dir := t.TempDir()
			s, err := newSession(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			if res := request(s.handler(localHost), "POST", "/api/sample"); res.Code != 200 {
				t.Fatal(res.Body)
			}
			err = s.db.Update(func(tx *bolt.Tx) error {
				switch problem {
				case "bytes":
					return tx.Bucket(originals).Put([]byte("r1"), []byte("{}"))
				case "gap":
					k, _ := tx.Bucket(journal).Cursor().First()
					return tx.Bucket(journal).Delete(k)
				case "header":
					return tx.Bucket(metadata).Put([]byte("format"), []byte("{}"))
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.close(); err != nil {
				t.Fatal(err)
			}
			if problem == "empty" {
				if err := os.Truncate(filepath.Join(dir, "workspace.db"), 0); err != nil {
					t.Fatal(err)
				}
			}
			if opened, err := newSession(dir, ""); err == nil {
				_ = opened.close()
				t.Fatal("silently accepted damaged workspace")
			}
		})
	}
}

func TestConcurrentHandoffsAndReads(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession(t.TempDir(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	send := func(role, verb, route, body string) int {
		return protectedRequest(h, tokens[role], verb, route, body).Code
	}
	if send("operator", "POST", "/api/sample", "") != 200 {
		t.Fatal("load")
	}
	path = "/api/cases/" + subjectID(t, s, "support-mcp") + "/handoff"
	for _, bad := range []string{"local-viewer", "local-reviewer", "unregistered"} {
		raw, _ := json.Marshal(assignmentCommand{Action: "assign", Assignee: bad, Reference: "OPS-20", Due: time.Now().Add(time.Hour)})
		if send("operator", "POST", path, string(raw)) != 400 {
			t.Fatal("unregistered or ineligible assignee")
		}
	}
	raw, _ := json.Marshal(assignmentCommand{Action: "assign", Assignee: "local-operator", Reference: "OPS-21", Due: time.Now().Add(time.Hour)})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			code := send("operator", "POST", path, string(raw))
			if code != http.StatusOK && code != http.StatusConflict {
				t.Error(code)
			}
			if code := send("viewer", "GET", "/api/cases", ""); code != http.StatusOK {
				t.Error(code)
			}
		})
	}
	wg.Wait()
	if s.read().sequence != 2 {
		t.Fatal("stale versions overwrote each other")
	}
	ack := `{"action":"acknowledge","version":1,"reference":"OPS-22"}`
	if send("admin", "POST", path, ack) != 409 || send("operator", "POST", path, ack) != 200 {
		t.Fatal("acknowledged on behalf of another user")
	}
	log := protectedRequest(h, tokens["admin"], "GET", "/api/audit", "").Body.String()
	if strings.Contains(log, "source_run_ref") || !strings.Contains(log, `"total":3`) {
		t.Fatal("unexpected audit log")
	}
}
