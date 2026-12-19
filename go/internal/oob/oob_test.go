package oob

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestServerRecordsSanitizedHit(t *testing.T) {
	server, err := Start("127.0.0.1:0", "")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	callback := server.URL("scan")
	parsed, err := url.Parse(callback)
	if err != nil {
		t.Fatal(err)
	}
	secret := "do-not-store"
	response, err := http.Get(callback + "?api_key=" + secret + "&probe=1")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	hit, ok := server.Wait(ctx)
	if !ok {
		t.Fatal("callback was not observed")
	}
	if hit.Path != parsed.Path || len(hit.QueryKeys) != 2 || hit.QueryKeys[0] != "api_key" || hit.QueryKeys[1] != "probe" {
		t.Fatalf("hit = %#v", hit)
	}
	data, err := json.Marshal(hit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatalf("query value leaked into hit: %s", data)
	}
}

func TestServerRejectsUnknownToken(t *testing.T) {
	server, err := Start("127.0.0.1:0", "")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	response, err := http.Get(server.BaseURL() + "/o/unknown")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d", response.StatusCode)
	}
	if hits := server.Hits(); len(hits) != 0 {
		t.Fatalf("unknown token recorded hits: %#v", hits)
	}
}

func TestPublicBaseExpandsPort(t *testing.T) {
	server, err := Start("127.0.0.1:0", "http://192.0.2.10:{port}")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	parsed, err := url.Parse(server.BaseURL())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Hostname() != "192.0.2.10" || parsed.Port() == "" {
		t.Fatalf("base URL = %q", server.BaseURL())
	}
}
