package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestAssetCatalogCommand(t *testing.T) {
	for _, name := range []string{"kubernetes", "docker"} {
		t.Run(name, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			for _, file := range []string{"policy", name, name + "-registration"} {
				data, err := os.ReadFile(filepath.Join("..", "..", "internal", "enterprise", "runtimeconnector", "testdata", "asset-catalog", file+".json"))
				if err != nil || root.WriteFile(file+".json", data, 0o600) != nil {
					t.Fatal("fixture unavailable")
				}
			}
			args := []string{"--asset-catalog", "--policy", "policy.json", "--registration", name + "-registration.json", "--input", name + ".json", "--output", "assets.json"}
			var out bytes.Buffer
			if err := dispatch(t.Context(), root, args, &out, syntheticTime); err != nil ||
				strings.TrimSpace(out.String()) != `{"assets":2,"unknown_kind":1}` {
				t.Fatalf("native command failed: %v", err)
			}
			data, err := root.ReadFile("assets.json")
			if err != nil || bytes.Contains(data, []byte("PRIVATE-FIXTURE")) {
				t.Fatal("native output unavailable or leaked raw fields")
			}
			policy, err := root.ReadFile("policy.json")
			if err != nil {
				t.Fatal(err)
			}
			p, err := ingest.ParsePolicy(policy)
			if err != nil {
				t.Fatal(err)
			}
			source := "k8s-inventory"
			if name == "docker" {
				source = "docker-inventory"
			}
			route, err := p.AuthorizeRuntime(source, p.Region)
			if err != nil {
				t.Fatal(err)
			}
			batch, err := ingest.NormalizeRuntime(route, data, syntheticTime())
			if err != nil {
				t.Fatal(err)
			}
			if assets, err := assetgraph.ProjectBatch(batch); err != nil || len(assets) != 2 {
				t.Fatal("CLI did not produce a runtime-compatible asset export")
			}
			if err := dispatch(t.Context(), root, args, io.Discard, syntheticTime); err == nil {
				t.Fatal("overwrote previous output")
			}
			args[len(args)-1] = "held.json"
			if err := root.WriteFile(name+".json", []byte("PRIVATE-FIXTURE"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := dispatch(t.Context(), root, args, io.Discard, syntheticTime); err == nil || strings.Contains(err.Error(), "PRIVATE-FIXTURE") {
				t.Fatal("changed input accepted or echoed")
			}
			if _, err := root.Stat("held.json"); !os.IsNotExist(err) {
				t.Fatal("held batch left a partial output")
			}
		})
	}
}

func TestDockerImagePinCommand(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	fixture := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "enterprise", "runtimeconnector", "testdata", "asset-catalog", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var registration runtimeconnector.AssetCatalogRegistration
	if err := json.Unmarshal(fixture("docker-registration"), &registration); err != nil {
		t.Fatal(err)
	}
	const image = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	registration.Bindings[0].ExpectedDigest = image
	writePair := func(raw []byte) {
		t.Helper()
		registration.ExportDigest = evidence.HashBytes(raw)
		manifest, err := json.Marshal(registration)
		if err != nil || root.WriteFile("registration.json", manifest, 0o600) != nil || root.WriteFile("docker.json", raw, 0o600) != nil {
			t.Fatal("could not write approved local fixture")
		}
	}
	if err := root.WriteFile("policy.json", fixture("policy"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := fixture("docker")
	writePair(raw)
	args := []string{"--asset-catalog", "--policy", "policy.json", "--registration", "registration.json", "--input", "docker.json", "--output", "assets.json"}
	if err := dispatch(t.Context(), root, args, io.Discard, syntheticTime); err != nil {
		t.Fatal(err)
	}
	data, err := root.ReadFile("assets.json")
	if err != nil || bytes.Contains(data, []byte(image)) || bytes.Contains(data, []byte("PRIVATE-FIXTURE")) {
		t.Fatal("image digest or private input escaped local projection")
	}
	writePair(bytes.ReplaceAll(raw, []byte(image), []byte("sha256:"+strings.Repeat("b", 64))))
	args[len(args)-1] = "held.json"
	if err := dispatch(t.Context(), root, args, io.Discard, syntheticTime); err == nil || !strings.Contains(err.Error(), "asset_catalog_version_mismatch") {
		t.Fatalf("mismatched authorized bytes not held: %v", err)
	}
	if _, err := root.Stat("held.json"); !os.IsNotExist(err) {
		t.Fatal("mismatched image produced a partial export")
	}
}
