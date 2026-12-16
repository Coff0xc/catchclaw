package scan

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/core"
)

func TestDetectPlatformDify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"name":"Dify","version":"1"}`))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	got, _ := DetectPlatform(host, port, false, 2*time.Second)
	if got != core.PlatformDify {
		t.Fatalf("platform = %q, want dify", got)
	}
}

func TestPortScanLocalListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	open := PortScan("127.0.0.1", []int{port, 1}, 500*time.Millisecond, 4)
	found := false
	for _, p := range open {
		if p == port {
			found = true
		}
	}
	if !found {
		t.Fatalf("open = %v, want %d", open, port)
	}
}

func TestDetectPlatformUsesDistinctFingerprints(t *testing.T) {
	cases := []struct {
		name string
		body string
		want core.Platform
	}{
		{"open-webui", `{"enable_signup":true,"version":"0.6"}`, core.PlatformOpenWebUI},
		{"generic-openai", `{"data":[{"id":"gpt"}],"object":"list"}`, core.PlatformUnknown},
		{"nextjs", `{"__NEXT_DATA__":{"props":{}}}`, core.PlatformUnknown},
		{"generic-health", `{"status":"ok"}`, core.PlatformUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			host, port := hostPort(t, server.URL)
			got, _ := DetectPlatform(host, port, false, time.Second)
			if got != tc.want {
				t.Fatalf("platform = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDiscoverServicesFallsBackToHTTPS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"Dify","version":"1"}`))
	}))
	defer server.Close()
	host, port := hostPort(t, server.URL)
	results := DiscoverServices(host, []int{port}, time.Second, 2)
	if len(results) != 1 {
		t.Fatalf("results = %#v", results)
	}
	if !results[0].TLS || results[0].Platform != core.PlatformDify {
		t.Fatalf("TLS discovery = %#v", results[0])
	}
}

func hostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	host, portString, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portString)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}
