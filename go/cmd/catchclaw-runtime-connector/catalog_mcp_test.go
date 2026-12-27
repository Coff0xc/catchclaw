package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func TestMCPAssetCatalogCommand(t *testing.T) {
	for _, c := range []struct{ name, source string }{{"vscode-mcp", "editor-mcp-inventory"}, {"copilot-mcp", "copilot-mcp-inventory"}} {
		t.Run(c.name, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			for _, name := range []string{"mcp-policy", c.name, c.name + "-registration"} {
				data, err := os.ReadFile(filepath.Join("..", "..", "internal", "enterprise", "runtimeconnector", "testdata", "asset-catalog", name+".json"))
				if err != nil || root.WriteFile(name+".json", data, 0o600) != nil {
					t.Fatal("MCP fixture unavailable")
				}
			}
			args := []string{"--asset-catalog", "--policy", "mcp-policy.json", "--registration", c.name + "-registration.json", "--input", c.name + ".json", "--output", "assets.json"}
			var out bytes.Buffer
			if err := dispatch(t.Context(), root, args, &out, syntheticTime); err != nil || strings.TrimSpace(out.String()) != `{"assets":3,"unknown_kind":0}` {
				t.Fatalf("MCP catalog CLI failed: %v", err)
			}
			data, err := root.ReadFile("assets.json")
			if err != nil || bytes.Contains(data, []byte("PRIVATE-FIXTURE")) || bytes.Contains(data, []byte("开发工具")) {
				t.Fatal("MCP output leaked native names or confidential configuration")
			}
			raw, err := root.ReadFile("mcp-policy.json")
			if err != nil {
				t.Fatal(err)
			}
			p, err := ingest.ParsePolicy(raw)
			if err != nil {
				t.Fatal(err)
			}
			route, err := p.AuthorizeRuntime(c.source, p.Region)
			if err != nil {
				t.Fatal(err)
			}
			batch, err := ingest.NormalizeRuntime(route, data, syntheticTime())
			if err != nil {
				t.Fatal(err)
			}
			assets, err := assetgraph.ProjectBatch(batch)
			if err != nil || len(assets) != 3 {
				t.Fatal("CLI did not produce a runtime-compatible MCP catalog")
			}
			for _, asset := range assets {
				if asset.Kind != "mcp_server" || asset.Version != "" || asset.Lifecycle != "unknown" {
					t.Fatal("CLI inferred actual server release or running state from configuration")
				}
			}
		})
	}
}
