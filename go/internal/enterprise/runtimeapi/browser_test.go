package runtimeapi

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestRuntimeBrowserWorkspaceAndOriginBoundary(t *testing.T) {
	f := newFixture(t, nil)
	f.pushAll(t)
	for _, path := range []string{"/runtime/", "/runtime/runtime.css", "/runtime/runtime.js"} {
		res, err := f.client.Get(f.server.url + path)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK || len(data) == 0 || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("runtime workspace failed for %s: %d %v", path, res.StatusCode, err)
		}
		if strings.Contains(string(data), f.Secrets.Consumers["reviewer-demo"]) {
			t.Fatal("workspace embedded consumer credential")
		}
	}
	headers := demoConsumerHeaders(f.Demo, "reviewer-demo")
	headers["Origin"] = f.server.url
	headers["Sec-Fetch-Site"] = "same-origin"
	f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusOK, nil)
	headers["Origin"] = "http://other.invalid"
	f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusForbidden, nil)
	request, err := http.NewRequest(http.MethodGet, f.server.url+"/runtime/", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "other.invalid"
	res, err := f.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatal("browser host binding missing")
	}
}

func TestRuntimeBrowserWorkspaceSyntheticMode(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Feed.Policy.DataClass = "field" })
	f.send(t, http.MethodGet, "/runtime/", nil, nil, http.StatusForbidden, nil)
	headers := demoConsumerHeaders(f.Demo, "reviewer-demo")
	headers["Origin"] = f.server.url
	f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusForbidden, nil)
	delete(headers, "Origin")
	f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusOK, nil)
}
