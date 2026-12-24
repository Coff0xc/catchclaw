package workbench

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerServesReportsOnlyToItsLocalOrigin(t *testing.T) {
	const host = "127.0.0.1:8944"
	const original = `{"schema":"example","original":true}`
	w := Workspace{Mode: "synthetic", Cases: []Case{{Summary: Summary{ID: "case-1", Subject: "T-17", Decision: "violated"},
		Events: []Event{{Artifact: "r1", Filename: "refund.json", Decision: "violated"}}}},
		Artifacts: map[string]Artifact{"r1": {ID: "r1", Filename: "refund.json", Raw: json.RawMessage(original)}}}
	h := w.Handler(host)
	for _, test := range []struct {
		name, method, path, hostname, origin, site, wantBody string
		wantCode                                             int
	}{
		{name: "application", method: "GET", path: "/", wantCode: 200, wantBody: "/assets/app.js"},
		{name: "script", method: "GET", path: "/assets/app.js", wantCode: 200, wantBody: "/api/cases"},
		{name: "list", method: "GET", path: "/api/cases", wantCode: 200, wantBody: `"subject":"T-17"`},
		{name: "detail", method: "GET", path: "/api/cases/case-1", wantCode: 200, wantBody: `"filename":"refund.json"`},
		{name: "original", method: "GET", path: "/api/reports/r1", wantCode: 200, wantBody: original},
		{name: "unlisted report", method: "GET", path: "/api/reports/workspace.json", wantCode: 404},
		{name: "no write", method: "POST", path: "/api/cases/case-1", wantCode: 405},
		{name: "foreign host", method: "GET", path: "/api/cases", hostname: "external.example", wantCode: 400},
		{name: "cross-site fetch", method: "GET", path: "/api/cases", site: "cross-site", wantCode: 403},
		{name: "foreign origin", method: "GET", path: "/api/cases", origin: "http://127.0.0.1:8050", wantCode: 403},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(test.method, "http://"+host+test.path, nil)
			if test.hostname != "" {
				req.Host = test.hostname
			}
			req.Header.Set("Origin", test.origin)
			req.Header.Set("Sec-Fetch-Site", test.site)
			res := httptest.NewRecorder()
			h.ServeHTTP(res, req)
			if res.Code != test.wantCode || !strings.Contains(res.Body.String(), test.wantBody) {
				t.Fatalf("got %d %q", res.Code, res.Body.String())
			}
			if res.Header().Get("Cache-Control") != "no-store" || !strings.Contains(res.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
				t.Fatal("missing local workspace response headers")
			}
		})
	}
}
