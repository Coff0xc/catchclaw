package workbench

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"sync"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func getOverview(t *testing.T, h http.Handler, token string) *overview {
	t.Helper()
	res := protectedRequest(h, token, "GET", "/api/home", "")
	var view workspaceView
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &view) != nil || view.Overview == nil || len(view.Cases) != len(view.Overview.Notices) {
		t.Fatalf("home %d %.150s", res.Code, res.Body.String())
	}
	seen := map[string]bool{}
	var previous int
	for _, n := range view.Overview.Notices {
		if n.Priority < previous || seen[n.ID] || n.Revision == 0 || n.At.IsZero() || n.KnownAt.IsZero() {
			t.Fatal(n)
		}
		seen[n.ID], previous = true, n.Priority
	}
	return view.Overview
}

func acknowledge(h http.Handler, token string, n notice) int {
	return protectedRequest(h, token, "POST", "/api/cases/"+n.ID+"/read", fmt.Sprintf(`{"revision":%d}`, n.Revision)).Code
}

func TestReadingIsPersonalDurableAndIdempotent(t *testing.T) {
	file, tokens := makePolicy(t)
	dir := t.TempDir()
	s, err := newSession(dir, file)
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	load := func() {
		if res := protectedRequest(h, tokens["operator"], "POST", "/api/sample", ""); res.Code != 200 {
			t.Fatal(res.Body)
		}
	}
	load()
	start := s.read()
	v := getOverview(t, h, tokens["viewer"])
	n := v.Notices[0]
	if len(v.Notices) != 13 || !n.Latest || !n.Unread {
		t.Fatal("initial scope")
	}
	const count = 10
	var wg sync.WaitGroup
	for range count {
		wg.Go(func() {
			if status := acknowledge(h, tokens["viewer"], n); status != 200 {
				t.Errorf("mark %d", status)
			}
		})
	}
	wg.Wait()
	after := s.read()
	if after.sequence != start.sequence+1 || len(start.inbox.seen) != 0 || !reflect.DeepEqual(start.Cases, after.Cases) || len(after.assignments) != 0 {
		t.Fatal("reading modified published state or added duplicate marks")
	}
	load()
	if getOverview(t, h, tokens["viewer"]).Notices[0].Unread || !getOverview(t, h, tokens["operator"]).Notices[0].Unread {
		t.Fatal("mark leaked to another identity")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, file)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h = s.handler(localHost)
	v = getOverview(t, h, tokens["viewer"])
	if v.Notices[0].Unread || v.Last.Revision != n.Revision || !getOverview(t, h, tokens["admin"]).Notices[0].Unread {
		t.Fatal("lost personal progress")
	}
	for body, code := range map[string]int{`{}`: 400, `{"revision":1,"actor":"local-operator"}`: 400, `{"revision":999}`: 409, `{"revision":0}`: 400, `{"revision":1,"revision":1}`: 400} {
		if res := protectedRequest(h, tokens["viewer"], "POST", "/api/cases/"+n.ID+"/read", body); res.Code != code {
			t.Fatalf("%s got %d", body, res.Code)
		}
	}
	if acknowledge(h, "", n) != 401 || acknowledge(h, tokens["viewer"], notice{ID: "nonexistent", updateStamp: n.updateStamp}) != 404 {
		t.Fatal("unknown case or actor")
	}
}

func TestOverviewReopenOnceAndNoLateReminder(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	upload := func(stage string) *overview {
		res := request(h, "POST", "/api/reports", advisoryFile(t, stage))
		if res.Code != 200 {
			t.Fatal(res.Body)
		}
		return getOverview(t, h, "")
	}
	first := upload("discovery")
	for _, n := range first.Notices {
		if acknowledge(h, "", n) != 200 {
			t.Fatal("mark")
		}
	}
	id := subjectID(t, s, "mcp-live")
	find := func(v *overview) notice {
		for _, n := range v.Notices {
			if n.ID == id {
				return n
			}
		}
		t.Fatal("missing live case")
		return notice{}
	}
	fixed := find(upload("mcp-repair"))
	if fixed.Reason != "review" || !fixed.Unread || !fixed.Latest || acknowledge(h, "", fixed) != 200 {
		t.Fatal(fixed)
	}
	ret := upload("recurrence")
	n := ret.Notices[0]
	if n.ID != id || n.Reason != "recurrence" || n.Priority != 0 || !n.Unread || !n.Latest || acknowledge(h, "", fixed) != 409 {
		t.Fatal(n)
	}
	for _, other := range ret.Notices[1:] {
		if other.Unread || other.Latest {
			t.Fatalf("unrelated reminder %v", other)
		}
	}
	if acknowledge(h, "", n) != 200 || find(upload("recurrence")).Unread || find(upload("discovery")).Unread {
		t.Fatal("repeat alarm")
	}
	if res := request(h, "POST", "/api/reports", Artifact{Filename: "bad.json", Raw: []byte("invalid")}); res.Code == 200 || getOverview(t, h, "").Last.Revision != n.Revision {
		t.Fatal("failed batch published")
	}
}

func TestOverviewCoverageAndReadOnly(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	v := getOverview(t, h, "")
	if v.Last != nil || len(v.Notices) > 0 || v.Checks == nil || v.Checks.Round != 0 {
		t.Fatal("empty scope")
	}
	checkCommand(t, h, `{"action":"change","request_id":"event-7"}`)
	if request(h, "POST", "/api/analysis/catalog/sample").Code != 200 {
		t.Fatal("catalog")
	}
	v = getOverview(t, h, "")
	if v.Checks.Coverage.Verified != 4 || len(v.Checks.Leads) != 1 || v.Checks.Coverage.Unclaimed != 1 || v.Last.Source != "dispatch" || len(v.Sources) != 9 || v.Assets.Registered != 21 || v.Analyses["catalog"].At.IsZero() {
		t.Fatal("coverage")
	}
	if request(h, "POST", "/api/sample").Code != 200 {
		t.Fatal("sample")
	}
	v = getOverview(t, h, "")
	if len(v.Notices) != 14 || v.Notices[0].Reason != "recurrence" || v.Notices[1].Reason != "recurrence" || v.Notices[2].Reason != "business" {
		t.Fatal(v.Notices)
	}
	for i, subject := range []string{"support-mcp", "mcp-live", "T-17"} {
		if v.Notices[i].ID != subjectID(t, s, subject) {
			t.Fatal("unexpected priority", i, subject)
		}
	}
	ro := s.read().Handler(localHost)
	res := request(ro, "GET", "/api/home")
	if res.Code != 200 || bytes.Contains(res.Body.Bytes(), []byte(`"overview"`)) || acknowledge(ro, "", v.Notices[0]) < 400 {
		t.Fatal("read-only mode")
	}
}

func TestOverviewMigratesWorkspaceWithoutDeltas(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if request(s.handler(localHost), "POST", "/api/sample").Code != 200 {
		t.Fatal("sample")
	}
	err = s.db.Update(func(tx *bolt.Tx) error {
		key := binary.BigEndian.AppendUint64(nil, 1)
		var r change
		log := tx.Bucket(journal)
		if err := json.Unmarshal(log.Get(key), &r); err != nil {
			return err
		}
		r.Changed = nil
		data, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if err = log.Put(key, data); err != nil {
			return err
		}
		return putHeader(tx, workspaceHeader{Schema: storeSchema, Head: evidence.HashBytes(data), Sequence: 1})
	})
	if err != nil || s.close() != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		s, err = newSession(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		h := s.handler(localHost)
		n := getOverview(t, h, "").Notices[0]
		if n.Revision != 1 || n.Unread != (i == 0) || acknowledge(h, "", n) != 200 {
			t.Fatal("legacy case", n)
		}
		if err = s.close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOverviewDoesNotRepublishOlderEvidence(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if res := request(h, "POST", "/api/reports", advisoryFile(t, "recurrence")); res.Code != http.StatusOK {
		t.Fatal(res.Body)
	}
	n := getOverview(t, h, "").Notices[0]
	if n.Reason != "recurrence" || acknowledge(h, "", n) != 200 {
		t.Fatal(n)
	}
	if res := request(h, "POST", "/api/reports", advisoryFile(t, "mcp-repair")); res.Code != http.StatusOK {
		t.Fatal(res.Body)
	}
	v := getOverview(t, h, "")
	got := v.Notices[0]
	if got.Unread || got.Latest || got.Revision != n.Revision || v.Last.Revision <= n.Revision || len(s.read().byID[n.ID].Events) != 2 {
		t.Fatal("late report changed reminder", n, got)
	}
}
