package runtimeapi

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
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

func TestRuntimeAuthorizedFieldBrowserReviewOnly(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Feed.Policy.DataClass = "field"
		c.EnableFieldWorkspace = true
	})
	f.send(t, http.MethodGet, "/runtime/", nil, nil, http.StatusOK, nil)
	f.send(t, http.MethodGet, StatusPath, nil, nil, http.StatusUnauthorized, nil)
	headers := demoConsumerHeaders(f.Demo, "crm-reader")
	headers["Origin"] = f.server.url
	headers["Sec-Fetch-Site"] = "same-origin"
	var status statusReport
	f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusOK, &status)
	if status.DataClass != "field" || len(status.Sources) != 7 {
		t.Fatal("field browser status is improperly scoped")
	}
	f.send(t, http.MethodPost, DecisionPath, headers, f.Proposal, http.StatusOK, nil)
	f.send(t, http.MethodPost, CorrelationPath, headers, f.Query, http.StatusForbidden, nil)
	control := demoConsumerHeaders(f.Demo, "control-demo")
	control["Origin"] = f.server.url
	f.send(t, http.MethodPost, AdmissionPath, control, f.Proposal, http.StatusForbidden, nil)
	producer := demoProducerHeaders(f.Demo, f.Exports[0].SourceID)
	producer["Origin"] = f.server.url
	f.send(t, http.MethodPost, livefeed.PushPath, producer, map[string]any{}, http.StatusForbidden, nil)
	headers["Origin"] = "http://other.invalid"
	f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusForbidden, nil)
	headers["Origin"] = f.server.url
	next := cloneConfig(t, f.Config)
	next.Revision++
	next.EnableFieldWorkspace = false
	f.save(t, next)
	f.send(t, http.MethodGet, "/runtime/", nil, nil, http.StatusForbidden, nil)
	f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusForbidden, nil)
	delete(headers, "Origin")
	delete(headers, "Sec-Fetch-Site")
	f.send(t, http.MethodGet, StatusPath, headers, nil, http.StatusOK, nil)
}
