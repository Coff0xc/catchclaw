package runtimeweb_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeweb"
)

func TestEmbeddedRuntimeAssets(t *testing.T) {
	handler := runtimeweb.Handler()
	for _, asset := range []struct{ url, filename, mime string }{
		{"/runtime/", "web/index.html", "text/html; charset=utf-8"},
		{"/runtime/runtime.css", "web/runtime.css", "text/css; charset=utf-8"},
		{"/runtime/runtime.js", "web/runtime.js", "text/javascript; charset=utf-8"},
		{"/runtime/design.css", "../deskui/theme.css", "text/css; charset=utf-8"},
		{"/runtime/inter.woff2", "../deskui/inter.woff2", "font/woff2"},
		{"/runtime/mono.woff2", "../deskui/mono.woff2", "font/woff2"},
		{"/runtime/inter-license.txt", "../deskui/inter-license.txt", "text/plain; charset=utf-8"},
		{"/runtime/mono-license.txt", "../deskui/mono-license.txt", "text/plain; charset=utf-8"},
	} {
		t.Run(asset.filename, func(t *testing.T) {
			want, err := os.ReadFile(asset.filename)
			if err != nil {
				t.Fatal(err)
			}
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				req := httptest.NewRequest(method, "http://127.0.0.1:8152"+asset.url, nil)
				req.RemoteAddr = "[::1]:65128"
				req.Header.Set("Origin", "http://127.0.0.1:8152")
				res := httptest.NewRecorder()
				handler.ServeHTTP(res, req)
				h := res.Header()
				if res.Code != http.StatusOK || h.Get("Content-Type") != asset.mime ||
					h.Get("Content-Length") != strconv.Itoa(len(want)) || h.Get("Set-Cookie") != "" ||
					h.Get("Cache-Control") != "no-store" || h.Get("Referrer-Policy") != "no-referrer" ||
					h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Access-Control-Allow-Origin") != "" ||
					h.Get("Cross-Origin-Resource-Policy") != "same-origin" {
					t.Fatalf("%s: unexpected static response %d", method, res.Code)
				}
				for _, directive := range []string{"default-src 'none'", "connect-src 'self'", "frame-ancestors 'none'", "form-action 'none'", "script-src 'self'", "style-src 'self'", "font-src 'self'", "base-uri 'none'"} {
					if !strings.Contains(h.Get("Content-Security-Policy"), directive) {
						t.Errorf("missing %s", directive)
					}
				}
				if (method == http.MethodGet && !bytes.Equal(res.Body.Bytes(), want)) || (method == http.MethodHead && res.Body.Len() != 0) {
					t.Errorf("%s: wrong asset data", method)
				}
				if bytes.Contains(want, []byte("token_sha256")) || bytes.Contains(want, []byte("reviewer-demo")) {
					t.Error("embedded consumer configuration")
				}
			}
		})
	}
}

func TestOnlyStaticLoopbackPaths(t *testing.T) {
	const host = "127.0.0.1:8080"
	const remote = "127.0.0.1:1024"
	for _, tc := range []struct {
		name, method, url, host, remote, origin, site string
		status                                        int
	}{
		{"missing-slash", "GET", "/runtime", host, remote, "", "", 404},
		{"not-API", "GET", "/v1/runtime/audit", host, remote, "", "", 404},
		{"no-directory", "GET", "/runtime/web/", host, remote, "", "", 404},
		{"no-credentials", "GET", "/runtime/demo-credentials.json", host, remote, "", "", 404},
		{"no-alias", "GET", "/runtime/%72untime.js", host, remote, "", "", 400},
		{"no-font-alias", "GET", "/runtime/%69nter.woff2", host, remote, "", "", 400},
		{"no-font-query", "GET", "/runtime/mono.woff2?x=1", host, remote, "", "", 400},
		{"same-font-site", "GET", "/runtime/inter.woff2", host, remote, "", "cross-site", 403},
		{"no-query", "GET", "/runtime/?language=en", host, remote, "", "", 400},
		{"no-empty-query", "GET", "/runtime/?", host, remote, "", "", 400},
		{"no-POST", "POST", "/runtime/", host, remote, "", "", 405},
		{"numeric-host", "GET", "/runtime/", "localhost:8080", remote, "", "", 403},
		{"local-peer", "GET", "/runtime/", host, "192.0.2.1:5000", "", "", 403},
		{"same-port", "GET", "/runtime/", host, remote, "http://127.0.0.1:8081", "", 403},
		{"same-site", "GET", "/runtime/", host, remote, "", "cross-site", 403},
		{"ipv6", "GET", "/runtime/", "[::1]:8080", "[::1]:1024", "http://[::1]:8080", "same-origin", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.url, nil)
			req.RemoteAddr = tc.remote
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.site != "" {
				req.Header.Set("Sec-Fetch-Site", tc.site)
			}
			res := httptest.NewRecorder()
			runtimeweb.Handler().ServeHTTP(res, req)
			if res.Code != tc.status || res.Header().Get("Cache-Control") != "no-store" || (tc.status != 200 && res.Body.Len() != 0) {
				t.Fatalf("response %d, expected %d", res.Code, tc.status)
			}
		})
	}
}
