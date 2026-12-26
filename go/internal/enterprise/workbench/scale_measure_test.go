package workbench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

var scaleNow = newScaleClock()

type scaleSample struct {
	Wall      int64   `json:"wall_ns"`
	Latency   []int64 `json:"latencies_ns"`
	Allocated uint64  `json:"allocated_bytes"`
	Allocs    uint64  `json:"allocations"`
	Response  int     `json:"response_bytes_per_read"`
	Retries   int     `json:"retries"`
}

type scaleMeasurement struct {
	Cases    int         `json:"cases"`
	Readers  int         `json:"readers"`
	Route    string      `json:"route"`
	Trial    int         `json:"trial"`
	Mode     string      `json:"mode"`
	Open     int64       `json:"open_ns"`
	Publish  int64       `json:"publish_ns"`
	First    scaleSample `json:"first"`
	Warm     scaleSample `json:"warm"`
	Retained int         `json:"retained_summary_bytes"`
}

type scaleEvidence struct {
	Schema    string             `json:"schema"`
	GOOS      string             `json:"goos"`
	GOARCH    string             `json:"goarch"`
	GoVersion string             `json:"go_version"`
	Procs     int                `json:"gomaxprocs"`
	Reports   int                `json:"reports_per_workspace"`
	Generate  map[int]int64      `json:"generate_ns"`
	Runs      []scaleMeasurement `json:"runs"`
}

type scaleResponse struct {
	one, two []byte
	err      error
}

// Include local request construction, the production handler and capturing
// its response. Only the action chain decodes JSON on the timed path.
func readScaleRoute(h http.Handler, route, id string) (out scaleResponse) {
	get := func(method, path, body string) []byte {
		res := protectedRequest(h, "", method, path, body)
		if res.Code != http.StatusOK || res.Header().Get("Content-Type") != "application/json; charset=utf-8" {
			out.err = fmt.Errorf("%s returned %d", path, res.Code)
		}
		return res.Body.Bytes()
	}
	switch route {
	case "home":
		out.one = get("GET", "/api/home", "")
	case "list":
		out.one = get("GET", "/api/cases", "")
	case "triage":
		out.one = get("POST", "/api/triage", scaleFilter)
	case "detail":
		out.one = get("GET", "/api/cases/"+id, "")
	case "action":
		out.one = get("GET", "/api/home", "")
		var home struct {
			Overview struct {
				Notices []struct{ ID, Reason string }
			}
		}
		if json.Unmarshal(out.one, &home) != nil || len(home.Overview.Notices) == 0 ||
			home.Overview.Notices[0].ID != id || home.Overview.Notices[0].Reason != "risk" {
			out.err = fmt.Errorf("no first actionable notice")
			return out
		}
		out.two = get("GET", "/api/cases/"+home.Overview.Notices[0].ID, "")
		var detail caseView
		if json.Unmarshal(out.two, &detail) != nil || detail.Case == nil || detail.ID != id ||
			detail.Subject != "scale-0000" || detail.Owner != "scale-team-0" || len(detail.Events) != scaleHistory {
			out.err = fmt.Errorf("action lost its case, owner or history")
		}
	default:
		out.err = fmt.Errorf("unknown measured route")
	}
	return out
}

func (v scaleResponse) check(t testing.TB, want scaleResponse) {
	t.Helper()
	if v.err != nil || want.err != nil || len(v.one) == 0 || !bytes.Equal(v.one, want.one) || !bytes.Equal(v.two, want.two) {
		t.Fatalf("API response mismatch (%d/%d bytes): %v %v", len(v.one), len(v.two), v.err, want.err)
	}
}

// No retry loop. A failed status, unexpected target or byte difference fails
// the whole run. Barriers and result slots are set up before timing.
func scaleWave(t testing.TB, h http.Handler, route, id string, readers, repeats int) (scaleSample, scaleResponse) {
	t.Helper()
	out := scaleSample{Latency: make([]int64, readers*repeats)}
	replies := make([]scaleResponse, len(out.Latency))
	start := make(chan struct{})
	var ready, wg sync.WaitGroup
	ready.Add(readers)
	for worker := range readers {
		wg.Go(func() {
			ready.Done()
			<-start
			for n := range repeats {
				i := worker*repeats + n
				begin := scaleNow()
				replies[i] = readScaleRoute(h, route, id)
				out.Latency[i] = scaleNow() - begin
			}
		})
	}
	ready.Wait()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	begin := scaleNow()
	close(start)
	wg.Wait()
	out.Wall = scaleNow() - begin
	runtime.ReadMemStats(&after)
	out.Allocated = after.TotalAlloc - before.TotalAlloc
	out.Allocs = after.Mallocs - before.Mallocs
	for _, v := range replies {
		v.check(t, replies[0])
	}
	out.Response = len(replies[0].one) + len(replies[0].two)
	return out, replies[0]
}

func measureScaleRoute(t *testing.T, files []Artifact, m scaleMeasurement) scaleMeasurement {
	t.Helper()
	start := scaleNow()
	s, h := scaleOpen(t, "", "")
	m.Open = scaleNow() - start
	defer s.close()
	start = scaleNow()
	result := scaleUpload(t, h, "", files, 200)
	m.Publish = scaleNow() - start
	if result != (receipt{Added: scaleHistory, Reports: scaleHistory, Cases: m.Cases}) {
		t.Fatal(result)
	}
	// Switch only the optional per-index encoding, without a public test flag.
	// No reads of any endpoint or preparation of a summary have occurred.
	if m.Mode == "ordinary" {
		s.current.summaryJSON = nil
	}
	id := s.current.Cases[0].ID
	var first, warm scaleResponse
	m.First, first = scaleWave(t, h, m.Route, id, m.Readers, 1)
	m.Warm, warm = scaleWave(t, h, m.Route, id, m.Readers, 5)
	first.check(t, warm)
	if e := s.current.summaryJSON; e != nil {
		m.Retained = len(e.rows)
	}
	// The publication clock and journal head vary between sessions. Use
	// the exact same snapshot for the untimed ordinary-byte comparison.
	s.current.summaryJSON = nil
	first.check(t, readScaleRoute(h, m.Route, id))
	return m
}

func measureWorkbenchAPI(t *testing.T) scaleEvidence {
	t.Helper()
	report := scaleEvidence{Schema: "catchclaw.synthetic-workbench-read/v1", GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, GoVersion: runtime.Version(),
		Procs: runtime.GOMAXPROCS(0), Reports: scaleHistory, Generate: map[int]int64{}}
	for _, n := range scaleSizes {
		begin := scaleNow()
		files := scaleFiles(t, n)
		report.Generate[n] = scaleNow() - begin
		for trial := 1; trial <= 3; trial++ {
			for _, readers := range []int{1, 20} {
				for i, route := range []string{"home", "list", "triage", "detail", "action"} {
					modes := []string{"ordinary", "bounded"}
					if (trial+i)%2 == 0 {
						slices.Reverse(modes)
					}
					for _, mode := range modes {
						m := scaleMeasurement{Cases: n, Trial: trial, Readers: readers, Route: route, Mode: mode}
						report.Runs = append(report.Runs, measureScaleRoute(t, files, m))
					}
				}
			}
		}
		t.Logf("verified %d deployment bindings, %d events", n, n*scaleHistory)
	}
	return report
}

// Manual only. Open an exclusive new evidence file; never replace a record.
func TestMeasureWorkbenchScale(t *testing.T) {
	label := os.Getenv("CATCHCLAW_WORKBENCH_SCALE")
	if label == "" {
		t.Skip("manual synthetic API timing only")
	}
	if !ingest.EvidenceReference(label) || strings.ContainsAny(label, ".:") {
		t.Fatal("use a fresh portable run label")
	}
	path := filepath.Join("..", "..", "..", "..", "docs", "enterprise", "workbench-scale-"+label+".json")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("use a fresh run label")
	}
	report := measureWorkbenchAPI(t)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(file).Encode(report); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	t.Logf("verified %d independent publications, saved %s", len(report.Runs), path)
}

func TestWorkbenchScaleAPIBytes(t *testing.T) {
	files := scaleFiles(t, 100)
	s, h := scaleOpen(t, "", "")
	defer s.close()
	scaleUpload(t, h, "", files, 200)
	id := s.current.Cases[0].ID
	index := s.current.summaryJSON
	if index == nil || index.rows != nil {
		t.Fatal("expected lazy encoding")
	}
	for _, route := range []string{"home", "list", "detail", "triage", "action"} {
		s.current.summaryJSON = index
		_, got := scaleWave(t, h, route, id, 20, 1)
		s.current.summaryJSON = nil
		got.check(t, readScaleRoute(h, route, id))
	}
	if len(index.rows) == 0 || len(index.rows) > maxSummaryJSON {
		t.Fatal("unexpected summary budget")
	}
	// Structured fields must never be located by searching for JSON markers.
	for _, size := range []int{32, maxSummaryJSON / 16} {
		v := workspaceView{Cases: []Summary{{Subject: strings.Repeat("<&>", size), Owner: `"cases":null`}}}
		v.Assignments = map[string]assignment{"one": {}}
		v.Assignees = []string{"demo-operator"}
		var e summaryEncoding
		actual, want := httptest.NewRecorder(), httptest.NewRecorder()
		e.write(actual, v)
		writeJSON(want, v)
		if !bytes.Equal(actual.Body.Bytes(), want.Body.Bytes()) || (len(e.rows) == 0) != (size == maxSummaryJSON/16) {
			t.Fatal("escaping, fallback or tail bytes changed")
		}
	}
}
