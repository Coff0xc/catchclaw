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

func TestOllamaAssetCatalogCommand(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	for _, name := range []string{"ollama", "ollama-policy", "ollama-registration"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "enterprise", "runtimeconnector", "testdata", "asset-catalog", name+".json"))
		if err != nil || root.WriteFile(name+".json", data, 0o600) != nil {
			t.Fatal("model fixture unavailable")
		}
	}
	args := []string{"--asset-catalog", "--policy", "ollama-policy.json", "--registration", "ollama-registration.json", "--input", "ollama.json", "--output", "assets.json"}
	var out bytes.Buffer
	if err := dispatch(t.Context(), root, args, &out, syntheticTime); err != nil || strings.TrimSpace(out.String()) != `{"assets":3,"unknown_kind":0}` {
		t.Fatalf("model catalog command failed: %v", err)
	}
	data, err := root.ReadFile("assets.json")
	if err != nil || bytes.Contains(data, []byte("PRIVATE-FIXTURE")) || bytes.Contains(data, []byte("synthetic-team")) {
		t.Fatal("model projection leaked native names or metadata")
	}
	raw, err := root.ReadFile("ollama-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := ingest.ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	route, err := p.AuthorizeRuntime("ollama-inventory", p.Region)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := ingest.NormalizeRuntime(route, data, syntheticTime())
	if err != nil {
		t.Fatal(err)
	}
	assets, err := assetgraph.ProjectBatch(batch)
	if err != nil || len(assets) != 3 {
		t.Fatal("CLI output did not reach typed model inventory")
	}
	known, unknown, conflict := 0, 0, 0
	for _, a := range assets {
		if a.Version == "" {
			unknown++
		} else {
			known++
		}
		if a.Classification == "conflicting" {
			conflict++
		}
	}
	if known != 2 || unknown != 1 || conflict != 1 {
		t.Fatal("CLI lost known/unknown digest or classification conflict")
	}
}
