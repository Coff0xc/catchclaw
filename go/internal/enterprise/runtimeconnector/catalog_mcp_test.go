package runtimeconnector_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	rc "github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func mcpAssetOwner(t *testing.T, assets []assetgraph.Asset) assetgraph.Asset {
	t.Helper()
	for _, asset := range assets {
		if asset.OwnerRef == "developer-team" {
			return asset
		}
	}
	t.Fatal("registered MCP slot missing")
	return assetgraph.Asset{}
}

func approvedMCPBytes(f *catalogFixture, raw []byte) {
	f.raw = raw
	f.reg.ExportDigest = evidence.HashBytes(raw)
}

func TestMCPNativeConfigurationProjection(t *testing.T) {
	var sourceIDs []string
	for _, profile := range []string{"vscode-mcp", "copilot-mcp"} {
		t.Run(profile, func(t *testing.T) {
			f := catalog(t, profile)
			result := f.convert(t)
			assets := f.assets(t, result)
			if result.Assets != 3 || result.UnknownKind != 0 || !bytes.Equal(result.Data, f.convert(t).Data) {
				t.Fatal("declared server count or deterministic projection changed")
			}
			conflicts := 0
			for _, asset := range assets {
				if asset.Kind != "mcp_server" || (asset.Classification != "supporting" && asset.Classification != "conflicting") ||
					asset.Lifecycle != "unknown" || asset.Version != "" || asset.Trust != "reported" || !asset.ObservedAt.Equal(f.reg.WindowEnd) {
					t.Fatal("configuration inferred running server, release or unsupported type")
				}
				if asset.Classification == "conflicting" {
					conflicts++
					if asset.ReportedClassification != "ai" || asset.Reason != "classification_conflict" {
						t.Fatal("configuration declaration conflict concealed")
					}
				}
			}
			if conflicts != 1 {
				t.Fatal("expected one independent declaration conflict")
			}
			owner := mcpAssetOwner(t, assets)
			sourceIDs = append(sourceIDs, owner.AssetID)
			for _, forbidden := range []string{"PRIVATE-FIXTURE", "开发工具", "remoteAlias", "legacySSE", "private-package", "example.invalid", "private-tool",
				"mcp-slot", "mcp-config-proof", "workspace-demo", "private-token", f.reg.ExportDigest} {
				if bytes.Contains(result.Data, []byte(forbidden)) {
					t.Fatal("MCP native name, command, endpoint, credential or manifest mapping escaped")
				}
			}
			// A configured endpoint can be a reachable localhost origin; the
			// adapter only matches the declaration and makes no request to it.
			var endpointRequests atomic.Int32
			trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				endpointRequests.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(trap.Close)
			changed := bytes.ReplaceAll(f.raw, []byte("https://example.invalid/PRIVATE-FIXTURE/mcp"), []byte(trap.URL))
			changed = bytes.ReplaceAll(changed, []byte("PRIVATE-FIXTURE"), []byte("OTHER-PRIVATE-PLACEHOLDER"))
			if profile == "vscode-mcp" {
				changed = append([]byte{0xef, 0xbb, 0xbf}, changed...)
			}
			approvedMCPBytes(&f, changed)
			if !bytes.Equal(result.Data, f.convert(t).Data) || endpointRequests.Load() != 0 {
				t.Fatal("private configuration changed batch identity or caused endpoint access")
			}
			// A verified alias rename retains the operator's stable slot UID.
			f.reg.Revision = "config-r2"
			f.reg.Bindings[0].Name = "新工具别名"
			approvedMCPBytes(&f, bytes.ReplaceAll(f.raw, []byte("开发工具"), []byte("新工具别名")))
			renamed := mcpAssetOwner(t, f.assets(t, f.convert(t)))
			if renamed.AssetID != owner.AssetID || renamed.ObservationID == owner.ObservationID || renamed.Version != "" {
				t.Fatal("independently reconciled alias changed identity or invented version")
			}
			f.reg.TargetRef = "another-profile-or-workspace"
			if other := mcpAssetOwner(t, f.assets(t, f.convert(t))); other.AssetID == owner.AssetID {
				t.Fatal("distinct configuration origins merged on slot ID")
			}
		})
	}
	if len(sourceIDs) != 2 || sourceIDs[0] == sourceIDs[1] {
		t.Fatal("editor and portable sources merged on shared alias/UID")
	}
}

func TestMCPManifestAuthorization(t *testing.T) {
	for name, alter := range map[string]func(*rc.AssetCatalogRegistration){
		"revoked":                func(r *rc.AssetCatalogRegistration) { r.Revoked = true },
		"wrong source":           func(r *rc.AssetCatalogRegistration) { r.Source.ID = "unregistered" },
		"wrong authority":        func(r *rc.AssetCatalogRegistration) { r.Source.AuthorityRef = "another" },
		"missing stable UID":     func(r *rc.AssetCatalogRegistration) { r.Bindings[0].UID = "" },
		"duplicate stable UID":   func(r *rc.AssetCatalogRegistration) { r.Bindings[1].UID = r.Bindings[0].UID },
		"duplicate alias":        func(r *rc.AssetCatalogRegistration) { r.Bindings[1].Name = r.Bindings[0].Name },
		"missing proof":          func(r *rc.AssetCatalogRegistration) { r.Bindings[0].ProofRef = "" },
		"omitted transport":      func(r *rc.AssetCatalogRegistration) { r.Bindings[0].Transport = "" },
		"unsupported transport":  func(r *rc.AssetCatalogRegistration) { r.Bindings[0].Transport = "websocket" },
		"wrong asset kind":       func(r *rc.AssetCatalogRegistration) { r.Bindings[0].Kind = "model" },
		"guessed version":        func(r *rc.AssetCatalogRegistration) { r.Bindings[0].Version = "tag-1.2.3" },
		"wrong digest semantics": func(r *rc.AssetCatalogRegistration) { r.Bindings[0].ExpectedDigest = strings.Repeat("a", 64) },
		"namespace":              func(r *rc.AssetCatalogRegistration) { r.Namespace = "other" },
		"target URL":             func(r *rc.AssetCatalogRegistration) { r.TargetRef = "https://example.invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			f := catalog(t, "vscode-mcp")
			alter(&f.reg)
			if candidate, err := rc.OpenAssetCatalog(encode(t, f.policy), encode(t, f.reg), catalogNow); err == nil || candidate != nil {
				t.Fatal("unapproved configuration registration accepted")
			}
		})
	}
	old := catalog(t, "ollama")
	old.reg.Bindings[0].Transport = "stdio"
	if c, err := rc.OpenAssetCatalog(encode(t, old.policy), encode(t, old.reg), catalogNow); err == nil || c != nil {
		t.Fatal("MCP transport binding escaped into another profile")
	}
}

func TestMCPConfigNativeBoundaries(t *testing.T) {
	servers := func(value any) obj { return value.(obj)["mcpServers"].(obj) }
	stdio := func(value any) obj { return servers(value)["开发工具"].(obj) }
	remote := func(value any) obj { return servers(value)["remoteAlias"].(obj) }
	for _, test := range []struct {
		name, code string
		alter      func(any)
	}{
		{"renamed alias", "asset_catalog_binding_mismatch", func(v any) { servers(v)["other"] = stdio(v); delete(servers(v), "开发工具") }},
		{"missing alias", "asset_catalog_incomplete", func(v any) { delete(servers(v), "开发工具") }},
		{"mismatched transport", "asset_catalog_transport_mismatch", func(v any) { stdio(v)["type"] = "http" }},
		{"missing transport", "asset_catalog_transport_mismatch", func(v any) { delete(stdio(v), "type") }},
		{"unknown transport", "asset_catalog_transport_mismatch", func(v any) { stdio(v)["type"] = "other" }},
		{"stdio missing command", "invalid_asset_catalog", func(v any) { delete(stdio(v), "command") }},
		{"stdio blank command", "invalid_asset_catalog", func(v any) { stdio(v)["command"] = " " }},
		{"stdio ambiguous URL", "invalid_asset_catalog", func(v any) { stdio(v)["url"] = "PRIVATE-FIXTURE" }},
		{"nonstring args", "invalid_asset_catalog", func(v any) { stdio(v)["args"] = []any{1} }},
		{"portable nonstring env", "invalid_asset_catalog", func(v any) { stdio(v)["env"] = obj{"KEY": 1} }},
		{"portable envFile", "invalid_asset_catalog", func(v any) { stdio(v)["envFile"] = "PRIVATE-FIXTURE" }},
		{"remote no URL", "invalid_asset_catalog", func(v any) { delete(remote(v), "url") }},
		{"remote mixed transport", "invalid_asset_catalog", func(v any) { remote(v)["command"] = "PRIVATE-FIXTURE" }},
		{"invalid header shape", "invalid_asset_catalog", func(v any) { remote(v)["headers"] = []any{"PRIVATE-FIXTURE"} }},
		{"mixed profile", "invalid_asset_catalog", func(v any) { v.(obj)["servers"] = obj{} }},
		{"portable inputs", "invalid_asset_catalog", func(v any) { v.(obj)["inputs"] = []any{} }},
		{"case alias", "invalid_asset_catalog", func(v any) { stdio(v)["Type"] = "stdio" }},
		{"null server", "invalid_asset_catalog", func(v any) { servers(v)["开发工具"] = nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := catalog(t, "copilot-mcp")
			f.update(t, test.alter)
			result, err := f.open(t).Convert(f.raw, catalogNow)
			if err == nil || err.Error() != test.code || result.Data != nil || strings.Contains(err.Error(), "PRIVATE-FIXTURE") {
				t.Fatalf("expected %s and no partial output, got %v", test.code, err)
			}
		})
	}
	// JSONC support must preserve the strictness of ordinary JSON parsing,
	// including token boundaries, duplicate keys and genuinely missing values.
	for name, document := range map[string]string{
		"unclosed block":        `{"servers":{}/*`,
		"empty object comma":    `{"servers": {,}}`,
		"empty array comma":     `{"servers": {}, "inputs":[,]}`,
		"double comma":          `{"servers":{},,}`,
		"token concatenation":   `{"servers":{}, "inputs":[1/*separator*/2]}`,
		"duplicate root":        `{"servers":{}, /* duplicate */ "servers":{}}`,
		"invalid quoted escape": `{"servers": {}, "inputs": ["illegal\q"]}`,
		"unterminated string":   `{"servers": {}, "inputs": ["https://example.invalid]}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := catalog(t, "vscode-mcp")
			approvedMCPBytes(&f, []byte(document))
			if result, err := f.open(t).Convert(f.raw, catalogNow); err == nil || err.Error() != "invalid_asset_catalog" || result.Data != nil {
				t.Fatal("invalid JSONC became an accepted configuration")
			}
		})
	}
	f := catalog(t, "vscode-mcp")
	duplicate := bytes.Replace(f.raw, []byte(`"type": "stdio"`), []byte(`"type":"stdio", /* duplicate */ "type":"stdio"`), 1)
	approvedMCPBytes(&f, duplicate)
	if result, err := f.open(t).Convert(f.raw, catalogNow); err == nil || result.Data != nil {
		t.Fatal("duplicate nested transport key accepted")
	}
	f = catalog(t, "copilot-mcp")
	approvedMCPBytes(&f, append(f.raw, []byte("\n// comment")...))
	if result, err := f.open(t).Convert(f.raw, catalogNow); err == nil || result.Data != nil {
		t.Fatal("portable strict JSON accepted comments")
	}
	for _, profile := range []string{"vscode-mcp", "copilot-mcp"} {
		f := catalog(t, profile)
		f.reg.Bindings = []rc.CatalogBinding{}
		data := []byte(`{"mcpServers":{}}`)
		if profile == "vscode-mcp" {
			data = []byte(`{"servers":{}}`)
		}
		approvedMCPBytes(&f, data)
		if result := f.convert(t); result.Assets != 0 || len(f.assets(t, result)) != 0 {
			t.Fatal("empty configuration invented a running or retired asset")
		}
	}
}

func TestMCPConfigContinuousRuntime(t *testing.T) {
	for _, profile := range []string{"vscode-mcp", "copilot-mcp"} {
		t.Run(profile, func(t *testing.T) {
			var calls, endpointCalls atomic.Int32
			trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				endpointCalls.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(trap.Close)
			f, fixture := newCatalogSpool(t, profile, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if calls.Add(1) == 1 {
						recorder := httptest.NewRecorder()
						next.ServeHTTP(recorder, r)
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					next.ServeHTTP(w, r)
				})
			})
			approvedMCPBytes(&fixture, bytes.ReplaceAll(fixture.raw, []byte("https://example.invalid/PRIVATE-FIXTURE/mcp"), []byte(trap.URL)))
			publishAssetCatalog(t, f, fixture, 2)
			s := f.open(t)
			assetSpoolHealth(t, step(t, s, "waiting_registration", 1, false), fixture.reg.Format, 0, time.Time{})
			publishAssetCatalog(t, f, fixture, 1)
			assetSpoolHealth(t, step(t, s, "receiver_unavailable", 1, true), fixture.reg.Format, 0, time.Time{})
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = f.open(t)
			replayed := step(t, s, "replayed", 2, false)
			assetSpoolHealth(t, replayed, fixture.reg.Format, 1, replayed.ReceivedAt)
			second := step(t, s, "accepted", 3, false)
			assetSpoolHealth(t, second, fixture.reg.Format, 2, second.ReceivedAt)
			snapshot, err := f.store.Snapshot(t.Context(), 4)
			if err != nil || len(snapshot.Batches) != 2 || snapshot.Sources[0].LastSequence != 2 || endpointCalls.Load() != 0 {
				t.Fatal("MCP configuration failed durable intake or contacted a declared endpoint")
			}
			identities := make(map[string]int)
			for _, page := range snapshot.Batches {
				assets, err := assetgraph.ProjectBatch(page.Batch)
				if err != nil || len(assets) != 3 || bytes.Contains(encode(t, page), []byte("PRIVATE-FIXTURE")) {
					t.Fatal("runtime retained private config or lost entries")
				}
				for _, asset := range assets {
					if asset.Version != "" || asset.Lifecycle != "unknown" {
						t.Fatal("runtime inferred actual MCP server version or status")
					}
					identities[asset.AssetID]++
				}
			}
			if len(identities) != 3 {
				t.Fatal("MCP config revisions changed stable slot identity")
			}
			for _, count := range identities {
				if count != 2 {
					t.Fatal("MCP config observation history lost")
				}
			}
		})
	}
}
