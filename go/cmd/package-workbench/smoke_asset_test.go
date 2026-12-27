package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func packagedCatalogFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "examples", "asset-catalog")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"policy.json", "kubernetes.json", "kubernetes-registration.json", "docker.json", "docker-registration.json",
		"ollama-policy.json", "ollama.json", "ollama-registration.json", "mcp-policy.json", "vscode-mcp.json", "vscode-mcp-registration.json", "copilot-mcp.json", "copilot-mcp-registration.json"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "enterprise", "runtimeconnector", "testdata", "asset-catalog", file))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestInstalledCatalogFieldBindingRetainsPackagedDigest(t *testing.T) {
	root := packagedCatalogFixture(t)
	now := time.Now().UTC()
	policy, catalogs, err := installedCatalogs(root, now)
	if err != nil || policy.DataClass != "field" || len(catalogs) != 5 {
		t.Fatalf("field catalog preparation failed: %v", err)
	}
	for _, c := range catalogs {
		raw, err := os.ReadFile(filepath.Join(root, "examples", "asset-catalog", c.profile+"-registration.json"))
		var original runtimeconnector.AssetCatalogRegistration
		if err != nil || json.Unmarshal(raw, &original) != nil {
			t.Fatal("fixture manifest unavailable")
		}
		native, err := os.ReadFile(filepath.Join(root, "examples", "asset-catalog", c.profile+".json"))
		if err != nil || !bytes.Equal(native, c.native) || evidence.HashBytes(native) != original.ExportDigest ||
			c.registration.ExportDigest != original.ExportDigest || c.registration.DataClass != "field" || original.DataClass != "synthetic" ||
			c.registration.Source.AuthorityRef == original.Source.AuthorityRef || !strings.HasPrefix(c.registration.Source.AuthorityRef, "synthetic-package-") ||
			!c.registration.WindowStart.Equal(original.WindowStart) || !c.registration.WindowEnd.Equal(original.WindowEnd) ||
			!c.registration.ExpiresAt.Equal(now.Add(time.Hour)) {
			t.Fatal("catalog preparation changed original bytes or inherited synthetic authorization")
		}
	}
	// The independent manifest must prevent an altered installed original
	// from becoming field evidence through a newly calculated digest.
	path := filepath.Join(root, "examples", "asset-catalog", "docker.json")
	if err := os.WriteFile(path, append(bytes.Clone(catalogs[1].native), ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := installedCatalogs(root, now); err == nil {
		t.Fatal("altered original catalog accepted")
	}
}

func TestInstalledRuntimeAddressValidation(t *testing.T) {
	if endpoint, err := installedRuntimeEndpoint("CatchClaw runtime: http://127.0.0.1:49152/healthz\n"); err != nil || endpoint != "http://127.0.0.1:49152" {
		t.Fatalf("unexpected local listener %q %v", endpoint, err)
	}
	for _, line := range []string{
		"CatchClaw runtime: http://192.0.2.10:8080/healthz",
		"CatchClaw runtime: http://localhost:8080/healthz",
		"CatchClaw runtime: http://127.0.0.1:0/healthz",
		"CatchClaw runtime: http://127.0.0.1:080/healthz",
		"CatchClaw runtime: http://127.0.0.1:65536/healthz",
		"CatchClaw runtime: http://127.0.0.1:1234/healthz?external=true",
	} {
		if _, err := installedRuntimeEndpoint(line); err == nil {
			t.Fatal("unexpected runtime address accepted")
		}
	}
}

func TestInstalledCredentialIndexRequiresIndependentPaths(t *testing.T) {
	_, catalogs, err := installedCatalogs(packagedCatalogFixture(t), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Close()
	if err := workspace.Mkdir("credentials", 0o700); err != nil {
		t.Fatal(err)
	}
	path := func(role, id string) string {
		return fmt.Sprintf("credentials/%s/%x.token", role, sha256.Sum256([]byte(id)))
	}
	entries := []map[string]any{{"role": "consumers", "id": assetSmokeConsumer, "path": path("consumers", assetSmokeConsumer), "generation": 1}}
	for _, c := range catalogs {
		id := c.registration.Source.ID
		entries = append(entries, map[string]any{"role": "sources", "id": id, "path": path("sources", id), "generation": 1})
	}
	write := func() {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"schema": "catchclaw.runtime-credential-index/v1", "credentials": entries})
		if err != nil || workspace.WriteFile(filepath.FromSlash("credentials/index.json"), raw, 0o600) != nil {
			t.Fatal("could not write test credential metadata")
		}
	}
	write()
	got, err := installedAssetCredentialPaths(workspace, catalogs)
	if err != nil || got.consumer != path("consumers", assetSmokeConsumer) || len(got.producers) != 5 {
		t.Fatal("independent credential metadata rejected")
	}
	// Paths are checked before any actual credential file is opened.
	entries[1]["path"] = got.consumer
	write()
	if _, err := installedAssetCredentialPaths(workspace, catalogs); err == nil {
		t.Fatal("producer could reuse consumer credential path")
	}
	entries[1]["path"] = "credentials/sources/../secret.token"
	write()
	if _, err := installedAssetCredentialPaths(workspace, catalogs); err == nil {
		t.Fatal("non-bound credential path accepted")
	}
}
