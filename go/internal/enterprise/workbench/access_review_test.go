package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/accessreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
)

func TestAccessReviewOfflineInputs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source.json")
	for _, name := range []string{"default", "reverse", "cycle", "bounded", "before-revocation", "revoked", "before-correction", "corrected", "missing-source", "crm"} {
		var buf bytes.Buffer
		if err := Run([]string{"--analyze", "access-review", "--scenario", name}, &buf, io.Discard); err != nil {
			t.Fatal(name, err)
		}
		want, err := accessreview.Evaluate(buf.Bytes())
		if err != nil {
			t.Fatal(name, err)
		}
		if err = os.WriteFile(path, buf.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		buf.Reset()
		if err = Run([]string{"--analyze", "access-review", "--input", path}, &buf, io.Discard); err != nil {
			t.Fatal(name, err)
		}
		var got accessreview.Report
		if json.Unmarshal(buf.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) || !got.ReadOnly {
			t.Fatal("offline projection mismatch", name)
		}
	}
	for _, args := range [][]string{
		{"--scenario", "crm"}, {"--analyze", "catalog", "--scenario", "default"},
		{"--analyze", "access-review", "--scenario", "crm", "--input", path},
		{"--analyze", "access-review", "--scenario", "crm", "--state", "unused"},
		{"--analyze", "access-review", "--scenario", "unknown"}, {"--analyze", "crm", "--scenario", "../recovery"},
		{"--analyze", "crm", "--scenario="}, {"--analyze", "access-review", "--input="},
	} {
		var buf bytes.Buffer
		if Run(args, &buf, io.Discard) == nil || buf.Len() != 0 {
			t.Fatal("unexpected input or output", args)
		}
	}
	var out bytes.Buffer
	if Run([]string{"--analyze", "crm", "--scenario", "partial-fix"}, &out, io.Discard) != nil {
		t.Fatal("built-in comparison unavailable")
	}
	if r, err := crmreview.Evaluate(out.Bytes()); err != nil || r.Decision != "failed" {
		t.Fatal(err, r.Decision)
	}
}

func TestTraceCatalogViewerScopeAndRevision(t *testing.T) {
	path, tokens := makePolicy(t)
	p := leasePolicy(t, path)
	p.Scope = templateScope(catalog.Sample())
	writeLeasePolicy(t, path, p)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	const route = "/api/catalog/trace"
	query := func(body string, code int) []byte {
		t.Helper()
		res := protectedRequest(h, tokens["viewer"], "POST", route, body)
		if res.Code != code || (code != 200 && strings.Contains(res.Body.String(), "support-mcp")) {
			t.Fatalf("trace returned %d, expected %d", res.Code, code)
		}
		return res.Body.Bytes()
	}
	query(`{"revision":"stale","root_id":"support-mcp"}`, 409)
	res := protectedRequest(h, tokens["operator"], "POST", "/api/analysis/catalog/sample", "")
	if res.Code != 200 {
		t.Fatal(res.Code, res.Body)
	}
	before := s.read()
	rev := before.analyses["catalog"].digest
	body := `{"revision":"` + rev + `","root_id":"support-mcp","direction":"forward","max_depth":6}`
	var view traceResponse
	want, err := catalog.Trace(catalog.Sample(), catalog.TraceQuery{RootID: "support-mcp"})
	if err != nil || json.Unmarshal(query(body, 200), &view) != nil || view.Revision != rev || !reflect.DeepEqual(view.Trace, want) {
		t.Fatal("trace differed from source replay", err)
	}
	for _, invalid := range []string{"", "{}", body + body, strings.Repeat(" ", 4096) + body,
		strings.Replace(body, "support-mcp", "unregistered", 1), strings.Replace(body, "forward", "sideways", 1),
		strings.Replace(body, ":6}", ":17}", 1), strings.Replace(body, ":6}", ":-1}", 1),
		strings.Replace(body, ":6}", `:6,"at":"2020-01-01T00:00:00Z"}`, 1),
		strings.Replace(body, ":6}", `:6,"report":{}}`, 1), strings.Replace(body, ":6}", `:6,"max_depth":1}`, 1)} {
		query(invalid, 400)
	}
	query(strings.Replace(body, rev, "stale", 1), 409)
	if protectedRequest(h, "", "POST", route, body).Code != 401 || protectedRequest(h, tokens["viewer"], "GET", route, "").Code == 200 {
		t.Fatal("unprotected trace")
	}
	changeDuringUpload(t, h, tokens["viewer"], route, []byte(body), nil, func() {
		changed := leasePolicy(t, path)
		changed.Scope.Region = "different-region"
		writeLeasePolicy(t, path, changed)
	})
	writeLeasePolicy(t, path, p)
	if s.read().head != before.head || s.read().analyses["catalog"].digest != rev {
		t.Fatal("query mutated workspace")
	}
}

func TestCRMPolicyIsDerivedAndIsolated(t *testing.T) {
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
	const path = "/api/analysis/crm"
	if request(h, "POST", path+"/sample").Code != 200 {
		t.Fatal("load sample")
	}
	before := s.read()
	check := func(suffix string) {
		t.Helper()
		res := request(h, "GET", path+suffix)
		var view struct {
			Report crmreview.Report           `json:"report"`
			Policy *accessreview.PolicyReport `json:"crm_policy"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &view) != nil || view.Policy == nil {
			t.Fatal("missing projection", suffix, res.Code)
		}
		// Rebuild from native inputs. The JSON report intentionally omits
		// private identity resolution and per-grant observation timestamps.
		raw := crmreview.Sample()
		if suffix != "" {
			var sourceErr error
			raw, sourceErr = crmreview.Scenario(strings.ReplaceAll(strings.TrimPrefix(suffix, "/compare/"), "-", "_"))
			if sourceErr != nil {
				t.Fatal(sourceErr)
			}
		}
		source, sourceErr := crmreview.Evaluate(raw)
		if sourceErr != nil || source.Decision != view.Report.Decision {
			t.Fatal("source mismatch", suffix, sourceErr)
		}
		want, err := accessreview.CompareCRM(source)
		if err != nil || !reflect.DeepEqual(*view.Policy, want) {
			t.Fatal("policy and report do not match", suffix, err)
		}
		if suffix == "" && (view.Policy.Baseline.Summary.Excessive != 2 || view.Policy.Readback.Summary.Excessive != 0 || view.Policy.Readback.Summary.Unknown != 1) {
			t.Fatal("unexpected CRM transition")
		}
		if suffix == "/compare/recurrence" && (view.Policy.Followup == nil || view.Policy.Followup.Summary.Excessive != 1) {
			t.Fatal("follow-up projection missing")
		}
	}
	for _, suffix := range []string{"", "/compare/partial-fix", "/compare/recurrence", "/compare/missing-evidence", "/compare/self-approval"} {
		check(suffix)
	}
	if policyFor(crmreview.Report{}) != nil || policyFor(catalog.Report{}) != nil || s.read().head != before.head {
		t.Fatal("invented or persisted an unrelated comparison")
	}
	if err = s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h = s.handler(localHost)
	check("")
	if s.read().analyses["crm"].digest != before.analyses["crm"].digest || s.read().head != before.head {
		t.Fatal("projection changed stored evidence")
	}
}
