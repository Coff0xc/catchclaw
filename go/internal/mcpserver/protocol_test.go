package mcpserver

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
)

func TestNegotiateProtocolVersion(t *testing.T) {
	cases := []struct {
		requested string
		want      string
	}{
		{"2026-07-28", "2026-07-28"},
		{"2025-11-25", "2025-11-25"},
		{"2025-06-18", "2025-06-18"},
		{"2025-03-26", "2025-03-26"},
		{"2024-11-05", "2024-11-05"},
		{"", latestProtocolVersion},
		{"1999-01-01", latestProtocolVersion},
	}
	for _, tc := range cases {
		if got := negotiateProtocolVersion(tc.requested); got != tc.want {
			t.Errorf("negotiateProtocolVersion(%q) = %q, want %q", tc.requested, got, tc.want)
		}
	}
}

func TestInitializeNegotiatesSupportedProtocol(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	}, "\n") + "\n"
	server := New(Options{AuditLog: io.Discard})
	var out bytes.Buffer
	if err := server.Serve(strings.NewReader(input), &out); err != nil && err != io.EOF {
		t.Fatal(err)
	}
	var response struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
			Instructions    string `json:"instructions"`
			ServerInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"serverInfo"`
			Capabilities map[string]interface{} `json:"capabilities"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out.Bytes(), &response); err != nil {
		t.Fatalf("invalid response %q: %v", out.String(), err)
	}
	if response.Result.ProtocolVersion != "2025-06-18" {
		t.Fatalf("protocolVersion = %q, want 2025-06-18", response.Result.ProtocolVersion)
	}
	if response.Result.Instructions == "" {
		t.Fatal("missing server instructions")
	}
	if response.Result.ServerInfo.Version != buildinfo.Version {
		t.Fatalf("serverInfo.version = %q, want %q", response.Result.ServerInfo.Version, buildinfo.Version)
	}
	if _, ok := response.Result.Capabilities["tools"]; !ok {
		t.Fatalf("capabilities = %#v", response.Result.Capabilities)
	}
	if got := server.negotiatedProtocol(); got != "2025-06-18" {
		t.Fatalf("negotiatedProtocol = %q, want 2025-06-18", got)
	}
}
