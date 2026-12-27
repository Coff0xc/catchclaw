package runtimeconnector_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	rc "github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var catalogNow = time.Date(2026, 12, 27, 1, 0, 0, 0, time.UTC)

func catalogFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "asset-catalog", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type catalogFixture struct {
	policy ingest.Policy
	reg    rc.AssetCatalogRegistration
	raw    []byte
}

func catalog(t *testing.T, name string) catalogFixture {
	t.Helper()
	f := catalogFixture{raw: catalogFile(t, name)}
	var err error
	policyName := "policy"
	switch name {
	case "ollama":
		policyName = "ollama-policy"
	case "vscode-mcp", "copilot-mcp":
		policyName = "mcp-policy"
	}
	f.policy, err = ingest.ParsePolicy(catalogFile(t, policyName))
	if err != nil || json.Unmarshal(catalogFile(t, name+"-registration"), &f.reg) != nil {
		t.Fatal("invalid local catalog fixture")
	}
	return f
}

func (f catalogFixture) open(t *testing.T) *rc.AssetCatalog {
	t.Helper()
	c, err := rc.OpenAssetCatalog(encode(t, f.policy), encode(t, f.reg), catalogNow)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (f catalogFixture) convert(t *testing.T) rc.AssetCatalogResult {
	t.Helper()
	result, err := f.open(t).Convert(f.raw, catalogNow)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func (f *catalogFixture) update(t *testing.T, edit func(any)) {
	t.Helper()
	var doc any
	if json.Unmarshal(f.raw, &doc) != nil {
		t.Fatal("invalid native fixture")
	}
	edit(doc)
	f.raw = encode(t, doc)
	f.reg.ExportDigest = evidence.HashBytes(f.raw)
}

func (f catalogFixture) assets(t *testing.T, result rc.AssetCatalogResult) []assetgraph.Asset {
	t.Helper()
	route, err := f.policy.AuthorizeRuntime(f.reg.Source.ID, f.reg.Region)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := ingest.NormalizeRuntime(route, result.Data, catalogNow)
	if err != nil {
		t.Fatal(err)
	}
	assets, err := assetgraph.ProjectBatch(batch)
	if err != nil || len(assets) != result.Assets {
		t.Fatal("native projection did not reach runtime asset contract")
	}
	return assets
}

func (f catalogFixture) byKind(t *testing.T, result rc.AssetCatalogResult, kind string) assetgraph.Asset {
	t.Helper()
	for _, a := range f.assets(t, result) {
		if a.Kind == kind {
			return a
		}
	}
	t.Fatalf("missing kind %s", kind)
	return assetgraph.Asset{}
}

func TestAssetCatalogNativeProjection(t *testing.T) {
	for _, c := range []struct{ file, kind, class, release string }{{"kubernetes", "agent_deployment", "ai", "1.2.3+build.5"}, {"docker", "agent_runtime", "supporting", "release-2"}} {
		t.Run(c.file, func(t *testing.T) {
			f := catalog(t, c.file)
			result := f.convert(t)
			if result.Assets != 2 || result.UnknownKind != 1 || !bytes.Equal(result.Data, f.convert(t).Data) {
				t.Fatal("catalog counters or deterministic output differ")
			}
			known, unknown := f.byKind(t, result, c.kind), f.byKind(t, result, "unknown")
			if known.Classification != c.class || known.OwnerRef != "orders-team" || known.OwnerStatus != "reported" || known.Version != c.release ||
				known.Lifecycle != "active" || !known.ObservedAt.Equal(f.reg.WindowEnd) || !known.ReceivedAt.Equal(catalogNow) || !evidence.IsHash(known.NativeID) {
				t.Fatal("independent binding or observation time was lost")
			}
			if unknown.Classification != "unknown" || unknown.OwnerRef != "" || unknown.Version != "" || unknown.Lifecycle != "unknown" ||
				unknown.NativeID == known.NativeID {
				t.Fatal("unbound workload inferred AI, version, owner or retirement")
			}
			for _, denied := range []string{"PRIVATE-FIXTURE", "raw-private-name", "ai-claim", "registry.example.invalid", "192.0.2.10", "orders-agent",
				"orders-runtime", "utility", f.reg.ExportDigest, f.reg.Bindings[0].UID, f.reg.TargetRef, "inventory-record"} {
				if bytes.Contains(result.Data, []byte(denied)) {
					t.Fatal("native source detail escaped minimized projection")
				}
			}
			// A separately approved re-export with different ignored data or
			// ordering has the same minimized identity and output.
			f.raw = bytes.ReplaceAll(f.raw, []byte("PRIVATE-FIXTURE"), []byte("OTHER-PLACEHOLDER"))
			f.update(t, func(value any) {
				var items []any
				if list, ok := value.(obj); ok {
					items = list["items"].([]any)
				} else {
					items = value.([]any)
				}
				items[0], items[1] = items[1], items[0]
			})
			if !bytes.Equal(result.Data, f.convert(t).Data) {
				t.Fatal("discarded data or list order changed runtime evidence")
			}
			f.reg.TargetRef = "another-authorized-target"
			other := f.byKind(t, f.convert(t), c.kind)
			if other.AssetID == known.AssetID || other.NativeID == known.NativeID {
				t.Fatal("same workload UID merged across independently registered targets")
			}
			f = catalog(t, c.file)
			f.reg.Revision = "catalog-r2"
			f.reg.Bindings[0].Version = "release-next"
			updated := f.byKind(t, f.convert(t), c.kind)
			if updated.AssetID != known.AssetID || updated.ObservationID == known.ObservationID || updated.Version != "release-next" {
				t.Fatal("revision or observed version changed stable workload identity")
			}
		})
	}
}

func TestAssetCatalogRegistrationBoundaries(t *testing.T) {
	for name, alter := range map[string]func(*catalogFixture){
		"revoked":             func(f *catalogFixture) { f.reg.Revoked = true },
		"expired":             func(f *catalogFixture) { f.reg.ExpiresAt = catalogNow },
		"future window":       func(f *catalogFixture) { f.reg.WindowEnd = catalogNow.Add(time.Minute) },
		"foreign tenant":      func(f *catalogFixture) { f.reg.TenantID = "other-tenant" },
		"foreign source":      func(f *catalogFixture) { f.reg.Source.ID = "unregistered" },
		"foreign authority":   func(f *catalogFixture) { f.reg.Source.AuthorityRef = "another-authority" },
		"foreign scope":       func(f *catalogFixture) { f.reg.Source.Scope.Environment = "other" },
		"missing authority":   func(f *catalogFixture) { f.policy.Sources[0].AuthorityRef = "" },
		"nonlocal target":     func(f *catalogFixture) { f.reg.TargetRef = "https://example.invalid" },
		"namespace glob":      func(f *catalogFixture) { f.reg.Namespace = "*" },
		"duplicate UID":       func(f *catalogFixture) { f.reg.Bindings[1].UID = f.reg.Bindings[0].UID },
		"duplicate name":      func(f *catalogFixture) { f.reg.Bindings[1].Name = f.reg.Bindings[0].Name },
		"missing proof":       func(f *catalogFixture) { f.reg.Bindings[0].ProofRef = "" },
		"overlength bindings": func(f *catalogFixture) { f.reg.Bindings = make([]rc.CatalogBinding, ingest.MaxRuntimeRecords+1) },
		"unregistered format": func(f *catalogFixture) { f.reg.Format = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			f := catalog(t, "kubernetes")
			alter(&f)
			c, err := rc.OpenAssetCatalog(encode(t, f.policy), encode(t, f.reg), catalogNow)
			if err == nil || c != nil || strings.Contains(err.Error(), "PRIVATE-FIXTURE") {
				t.Fatal("invalid or unauthorized manifest accepted")
			}
		})
	}
	f := catalog(t, "kubernetes")
	c := f.open(t)
	if result, err := c.Convert(f.raw, f.reg.ExpiresAt); err == nil || result.Data != nil {
		t.Fatal("registration expired after open still accepted")
	}
	invalid := bytes.Replace(encode(t, f.reg), []byte(`"owner_ref":"orders-team"`), []byte(`"owner_ref":null`), 1)
	if c, err := rc.OpenAssetCatalog(encode(t, f.policy), invalid, catalogNow); err == nil || c != nil {
		t.Fatal("null manifest field accepted")
	}
	if result, err := f.open(t).Convert(bytes.ReplaceAll(f.raw, []byte("PRIVATE-FIXTURE"), []byte("CHANGED-FIXTURE")), catalogNow); err == nil || result.Data != nil {
		t.Fatal("native bytes differing from authorized digest accepted")
	}
}

func TestAssetCatalogNativeBoundaries(t *testing.T) {
	kItems := func(v any) []any { return v.(obj)["items"].([]any) }
	kMeta := func(v any) obj { return kItems(v)[0].(obj)["metadata"].(obj) }
	dItem := func(v any) obj { return v.([]any)[0].(obj) }
	for _, test := range []struct {
		name, file, code string
		edit             func(any)
	}{
		{"continue", "kubernetes", "asset_catalog_incomplete", func(v any) { v.(obj)["metadata"].(obj)["continue"] = "opaque-next-page" }},
		{"remaining", "kubernetes", "asset_catalog_incomplete", func(v any) { v.(obj)["metadata"].(obj)["remainingItemCount"] = 1 }},
		{"truncated", "kubernetes", "asset_catalog_incomplete", func(v any) { v.(obj)["items"] = kItems(v)[:1] }},
		{"list revision", "kubernetes", "asset_catalog_scope_mismatch", func(v any) { v.(obj)["metadata"].(obj)["resourceVersion"] = "other-version" }},
		{"wrong list type", "kubernetes", "invalid_asset_catalog", func(v any) { v.(obj)["kind"] = "PodList" }},
		{"wrong namespace", "kubernetes", "asset_catalog_scope_mismatch", func(v any) { kMeta(v)["namespace"] = "other-namespace" }},
		{"replacement UID", "kubernetes", "asset_catalog_binding_mismatch", func(v any) { kMeta(v)["uid"] = "other-uid" }},
		{"renamed UID", "kubernetes", "asset_catalog_binding_mismatch", func(v any) { kMeta(v)["name"] = "different-name" }},
		{"duplicate UID", "kubernetes", "asset_catalog_binding_mismatch", func(v any) { kItems(v)[1] = kItems(v)[0] }},
		{"case alias", "kubernetes", "asset_catalog_scope_mismatch", func(v any) { kMeta(v)["UID"] = "another-id" }},
		{"future creation", "kubernetes", "asset_catalog_time_invalid", func(v any) { kMeta(v)["creationTimestamp"] = "2030-01-01T00:00:00Z" }},
		{"deletion predates creation", "kubernetes", "asset_catalog_time_invalid", func(v any) { kMeta(v)["deletionTimestamp"] = "2025-01-01T00:00:00Z" }},
		{"short ID", "docker", "asset_catalog_binding_mismatch", func(v any) { dItem(v)["Id"] = "abcdef" }},
		{"wrong name", "docker", "asset_catalog_binding_mismatch", func(v any) { dItem(v)["Name"] = "/other" }},
		{"case alias", "docker", "invalid_asset_catalog", func(v any) { dItem(v)["id"] = "other" }},
		{"duplicate object", "docker", "asset_catalog_binding_mismatch", func(v any) { v.([]any)[1] = v.([]any)[0] }},
		{"unknown state", "docker", "invalid_asset_catalog", func(v any) { dItem(v)["State"].(obj)["Status"] = "retired" }},
		{"missing creation", "docker", "asset_catalog_time_invalid", func(v any) { delete(dItem(v), "Created") }},
	} {
		t.Run(test.file+"/"+test.name, func(t *testing.T) {
			f := catalog(t, test.file)
			f.update(t, test.edit)
			result, err := f.open(t).Convert(f.raw, catalogNow)
			if err == nil || err.Error() != test.code || result.Data != nil {
				t.Fatalf("expected %s without partial output, got %v", test.code, err)
			}
		})
	}
	for _, name := range []string{"kubernetes", "docker"} {
		f := catalog(t, name)
		f.raw = append(f.raw, []byte("{}")...)
		f.reg.ExportDigest = evidence.HashBytes(f.raw)
		if result, err := f.open(t).Convert(f.raw, catalogNow); err == nil || result.Data != nil {
			t.Fatal("trailing native document accepted")
		}
		f = catalog(t, name)
		f.raw = bytes.Repeat([]byte("x"), rc.MaxDocumentBytes+1)
		f.reg.ExportDigest = evidence.HashBytes(f.raw)
		if result, err := f.open(t).Convert(f.raw, catalogNow); err == nil || result.Data != nil {
			t.Fatal("oversized native document accepted")
		}
		f = catalog(t, name)
		f.reg.Bindings = []rc.CatalogBinding{}
		if name == "docker" {
			f.raw = []byte("[]")
			f.reg.ExportDigest = evidence.HashBytes(f.raw)
		} else {
			f.update(t, func(v any) { v.(obj)["items"] = []any{} })
		}
		if result := f.convert(t); result.Assets != 0 || len(f.assets(t, result)) != 0 {
			t.Fatal("registered empty native catalog invented an asset")
		}
	}
	f := catalog(t, "kubernetes")
	f.raw = bytes.Replace(f.raw, []byte(`"kind": "DeploymentList"`), []byte(`"kind": "DeploymentList", "kind":"DeploymentList"`), 1)
	f.reg.ExportDigest = evidence.HashBytes(f.raw)
	if result, err := f.open(t).Convert(f.raw, catalogNow); err == nil || result.Data != nil {
		t.Fatal("duplicate native fields accepted")
	}
	f = catalog(t, "docker")
	f.raw = []byte(strings.Repeat("[", 66) + strings.Repeat("]", 66))
	f.reg.ExportDigest = evidence.HashBytes(f.raw)
	if result, err := f.open(t).Convert(f.raw, catalogNow); err == nil || result.Data != nil {
		t.Fatal("overdeep native document accepted")
	}
}

func TestAssetCatalogLocalRuntimeDelivery(t *testing.T) {
	actual := time.Now().UTC()
	p := catalog(t, "docker").policy
	cfg := livefeed.Config{Policy: p}
	tokens := make(map[string]string)
	for _, source := range p.Sources {
		token := "synthetic-local-catalog-token-" + source.ID
		tokens[source.ID] = token
		hash := sha256.Sum256([]byte(token))
		cfg.Grants = append(cfg.Grants, livefeed.Grant{SourceID: source.ID, Generation: 1, TokenSHA256: hex.EncodeToString(hash[:]),
			NotBefore: actual.Add(-time.Hour), ExpiresAt: actual.Add(time.Hour)})
	}
	store, err := livefeed.Open(filepath.Join(t.TempDir(), "catalog.db"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	server := httptest.NewServer(store.Handler())
	t.Cleanup(server.Close)
	for _, name := range []string{"kubernetes", "docker"} {
		f := catalog(t, name)
		data := f.convert(t).Data
		for _, expected := range []int{http.StatusCreated, http.StatusOK} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+livefeed.PushPath, bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+tokens[f.reg.Source.ID])
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(livefeed.SourceHeader, f.reg.Source.ID)
			req.Header.Set(livefeed.GenerationHeader, "1")
			req.Header.Set(livefeed.SequenceHeader, "1")
			response, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var receipt livefeed.Receipt
			decodeErr := json.NewDecoder(response.Body).Decode(&receipt)
			_ = response.Body.Close()
			if response.StatusCode != expected || decodeErr != nil || receipt.Sequence != 1 {
				t.Fatalf("runtime delivery failed: %d %s", response.StatusCode, receipt.Code)
			}
		}
	}
	snapshot, err := store.Snapshot(t.Context(), 4)
	if err != nil || len(snapshot.Batches) != 2 || !snapshot.Complete {
		t.Fatal("receiver did not store exactly two catalog batches")
	}
	count := 0
	for _, page := range snapshot.Batches {
		assets, err := assetgraph.ProjectBatch(page.Batch)
		if err != nil || len(assets) != 2 || bytes.Contains(encode(t, page), []byte("PRIVATE-FIXTURE")) {
			t.Fatal("receiver projection leaked native material or failed")
		}
		count += len(assets)
	}
	if count != 4 {
		t.Fatal("source assets missing from runtime evidence")
	}
}
