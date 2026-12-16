package utils

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/config"
	"github.com/Coff0xc/catchclaw/go/internal/core"
)

func TestChallengeAndSPAFilters(t *testing.T) {
	if !IsChallengeResponse(`{"type":"challenge"}`) {
		t.Fatal("challenge json")
	}
	if IsChallengeResponse(`{"ok":true}`) {
		t.Fatal("clean json flagged")
	}
	if !IsNonAPIResponse("<!DOCTYPE html><html><div id=\"app\">x</div>", "text/html") {
		t.Fatal("html spa")
	}
	if IsNonAPIResponse(`{"data":1}`, "application/json") {
		t.Fatal("json flagged as spa")
	}
}

func TestIsRealSuccess(t *testing.T) {
	if !IsRealSuccess(200, `{"ok":true}`, "application/json") {
		t.Fatal("json 200")
	}
	if IsRealSuccess(200, "<!DOCTYPE html><html>", "text/html") {
		t.Fatal("html 200")
	}
	if IsRealSuccess(404, `{"ok":true}`, "application/json") {
		t.Fatal("404")
	}
}

func TestBuildClientTLSAndRedirect(t *testing.T) {
	skip := BuildClient(time.Second, nil, true)
	tr, ok := skip.Transport.(*http.Transport)
	if !ok {
		t.Fatal("transport type")
	}
	if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("skip verify")
	}
	verify := BuildClient(time.Second, &config.ProxyConfig{HTTP: "http://127.0.0.1:9"}, false)
	tr2 := verify.Transport.(*http.Transport)
	if tr2.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("verify still skipped")
	}
	if tr2.Proxy == nil {
		t.Fatal("http proxy not installed")
	}
	req, _ := http.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	if err := skip.CheckRedirect(req, []*http.Request{req}); err != http.ErrUseLastResponse {
		t.Fatalf("redirect policy = %v", err)
	}
}

func TestTruncateValidUTF8(t *testing.T) {
	got := core.TruncateStr("ééé", 3)
	if !utf8.ValidString(got) {
		t.Fatalf("invalid utf8 %q", got)
	}
}

func TestBuildPinnedClientOverridesDialOnly(t *testing.T) {
	seenHost := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost <- r.Host
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	address := strings.TrimPrefix(server.URL, "http://")
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	client := BuildPinnedClient(time.Second, nil, true, "rebind.invalid", "127.0.0.1")
	req, err := http.NewRequest(http.MethodGet, "http://rebind.invalid:"+port+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("pinned request failed: %v", err)
	}
	defer resp.Body.Close()
	select {
	case host := <-seenHost:
		if host != "rebind.invalid:"+port {
			t.Fatalf("Host header = %q", host)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not receive request")
	}
}
