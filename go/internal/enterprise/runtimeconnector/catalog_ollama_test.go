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

func modelRows(doc any) []any { return doc.(obj)["models"].([]any) }

func modelRow(doc any, i int) obj { return modelRows(doc)[i].(obj) }

func modelOwner(t *testing.T, assets []assetgraph.Asset) assetgraph.Asset {
	t.Helper()
	for _, a := range assets {
		if a.OwnerRef == "model-owner" {
			return a
		}
	}
	t.Fatal("registered model owner observation missing")
	return assetgraph.Asset{}
}

func TestOllamaNativeProjection(t *testing.T) {
	f := catalog(t, "ollama")
	result := f.convert(t)
	assets := f.assets(t, result)
	if result.Assets != 3 || result.UnknownKind != 0 || !bytes.Equal(result.Data, f.convert(t).Data) {
		t.Fatal("complete typed model catalog or deterministic projection missing")
	}
	known := modelOwner(t, assets)
	if known.Kind != "model" || known.Classification != "ai" || known.Version != "sha256:"+strings.Repeat("a", 64) ||
		known.Trust != "reported" || known.Lifecycle != "active" || !known.ObservedAt.Equal(f.reg.WindowEnd) {
		t.Fatal("independent content digest, catalog type or observation time lost")
	}
	var conflicted, unknown assetgraph.Asset
	for _, asset := range assets {
		if asset.Classification == "conflicting" {
			conflicted = asset
		}
		if asset.Version == "" {
			unknown = asset
		}
	}
	if conflicted.AssetID == "" || conflicted.AssetID == known.AssetID || conflicted.Version != known.Version ||
		conflicted.ReportedClassification != "non_ai" || conflicted.Reason != "classification_conflict" {
		t.Fatal("model aliases merged or classification conflict concealed")
	}
	if unknown.AssetID == "" || unknown.Kind != "model" || unknown.ReportedClassification != "unknown" || unknown.OwnerStatus != "unknown" || unknown.Version != "" {
		t.Fatal("unknown model version or ownership acquired an invented value")
	}
	for _, forbidden := range []string{"PRIVATE-FIXTURE", "synthetic-team", "gguf", "quantization_level", "model-proof", "operator-model-slot", f.reg.ExportDigest, f.reg.TargetRef} {
		if bytes.Contains(result.Data, []byte(forbidden)) {
			t.Fatal("native names, metadata or private mapping escaped projection")
		}
	}
	// Names and content digest are independently matched, while the
	// operator's stable slot survives a verified rename and content upgrade.
	f.reg.Revision = "model-catalog-r2"
	f.reg.Bindings[0].Name = "synthetic-team/revised:version"
	f.reg.Bindings[0].ExpectedDigest = "sha256:" + strings.Repeat("b", 64)
	f.update(t, func(v any) {
		row := modelRow(v, 0)
		row["name"], row["model"], row["digest"] = f.reg.Bindings[0].Name, f.reg.Bindings[0].Name, strings.Repeat("b", 64)
		row["details"] = obj{"family": "DIFFERENT-PRIVATE-FIXTURE"}
		items := modelRows(v)
		items[0], items[2] = items[2], items[0]
	})
	updated := modelOwner(t, f.assets(t, f.convert(t)))
	if updated.AssetID != known.AssetID || updated.ObservationID == known.ObservationID || updated.Version != "sha256:"+strings.Repeat("b", 64) {
		t.Fatal("verified model-slot upgrade changed asset identity or lost the version")
	}
	f.reg.TargetRef = "another-authorized-model-instance"
	other := modelOwner(t, f.assets(t, f.convert(t)))
	if other.AssetID == updated.AssetID {
		t.Fatal("same model slot merged across targets")
	}
}

func TestOllamaModelVersionAndNativeBoundaries(t *testing.T) {
	for _, test := range []struct {
		name, code string
		alter      func(any)
	}{
		{"digest conflict", "asset_catalog_version_mismatch", func(v any) { modelRow(v, 0)["digest"] = strings.Repeat("b", 64) }},
		{"known digest absent", "asset_catalog_version_mismatch", func(v any) { delete(modelRow(v, 0), "digest") }},
		{"unregistered digest", "asset_catalog_version_mismatch", func(v any) { modelRow(v, 2)["digest"] = strings.Repeat("b", 64) }},
		{"invalid digest", "asset_catalog_version_mismatch", func(v any) { modelRow(v, 0)["digest"] = "PRIVATE-FIXTURE" }},
		{"null digest", "asset_catalog_version_mismatch", func(v any) { modelRow(v, 2)["digest"] = nil }},
		{"zero digest", "asset_catalog_version_mismatch", func(v any) { modelRow(v, 0)["digest"] = strings.Repeat("0", 64) }},
		{"name mismatch", "asset_catalog_binding_mismatch", func(v any) { modelRow(v, 0)["name"] = "another:version" }},
		{"model alias mismatch", "asset_catalog_binding_mismatch", func(v any) { modelRow(v, 0)["model"] = "another:version" }},
		{"duplicate model slot", "asset_catalog_binding_mismatch", func(v any) { modelRows(v)[1] = modelRows(v)[0] }},
		{"truncated list", "asset_catalog_incomplete", func(v any) { v.(obj)["models"] = modelRows(v)[:2] }},
		{"pagination field", "invalid_asset_catalog", func(v any) { v.(obj)["next"] = "another-page" }},
		{"error envelope", "invalid_asset_catalog", func(v any) { v.(obj)["error"] = "PRIVATE-FIXTURE" }},
		{"future modification", "asset_catalog_time_invalid", func(v any) { modelRow(v, 0)["modified_at"] = "2030-01-01T00:00:00Z" }},
		{"missing modification", "asset_catalog_time_invalid", func(v any) { delete(modelRow(v, 0), "modified_at") }},
		{"negative size", "invalid_asset_catalog", func(v any) { modelRow(v, 0)["size"] = -1 }},
		{"noninteger size", "invalid_asset_catalog", func(v any) { modelRow(v, 0)["size"] = 1.25 }},
		{"case alias", "invalid_asset_catalog", func(v any) { modelRow(v, 0)["Digest"] = "PRIVATE-FIXTURE" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := catalog(t, "ollama")
			f.update(t, test.alter)
			result, err := f.open(t).Convert(f.raw, catalogNow)
			if err == nil || err.Error() != test.code || result.Data != nil || strings.Contains(err.Error(), "PRIVATE-FIXTURE") {
				t.Fatalf("expected fixed %s rejection with no output; got %v", test.code, err)
			}
		})
	}
	f := catalog(t, "ollama")
	baseline := f.convert(t)
	f.update(t, func(v any) {
		modelRow(v, 0)["digest"] = "sha256:" + strings.Repeat("a", 64)
		delete(modelRow(v, 1), "model")
		delete(modelRow(v, 2), "digest")
		modelRow(v, 1)["details"] = obj{"private": "OTHER-PRIVATE-FIXTURE"}
		items := modelRows(v)
		items[0], items[2] = items[2], items[0]
	})
	if !bytes.Equal(baseline.Data, f.convert(t).Data) {
		t.Fatal("canonical digest, missing optional alias, model order or private native details changed projected evidence")
	}
	f.reg.Bindings = []rc.CatalogBinding{}
	f.update(t, func(v any) { v.(obj)["models"] = []any{} })
	if result := f.convert(t); result.Assets != 0 || len(f.assets(t, result)) != 0 {
		t.Fatal("empty approved model catalog invented retirement or an asset")
	}
}

func TestOllamaRegistrationBoundaries(t *testing.T) {
	for _, test := range []struct {
		name  string
		alter func(*rc.AssetCatalogRegistration)
	}{
		{"withdrawn", func(r *rc.AssetCatalogRegistration) { r.Revoked = true }},
		{"unknown slot", func(r *rc.AssetCatalogRegistration) { r.Bindings[0].UID = "" }},
		{"duplicate slot", func(r *rc.AssetCatalogRegistration) { r.Bindings[1].UID = r.Bindings[0].UID }},
		{"duplicate name", func(r *rc.AssetCatalogRegistration) { r.Bindings[1].Name = r.Bindings[0].Name }},
		{"missing proof", func(r *rc.AssetCatalogRegistration) { r.Bindings[0].ProofRef = "" }},
		{"incorrect kind", func(r *rc.AssetCatalogRegistration) { r.Bindings[0].Kind = "agent" }},
		{"guessed version", func(r *rc.AssetCatalogRegistration) { r.Bindings[0].Version = "version-guessed-from-tag" }},
		{"malformed digest", func(r *rc.AssetCatalogRegistration) { r.Bindings[0].ExpectedDigest = "PRIVATE-FIXTURE" }},
		{"namespace", func(r *rc.AssetCatalogRegistration) { r.Namespace = "other" }},
		{"network target", func(r *rc.AssetCatalogRegistration) { r.TargetRef = "https://example.invalid" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := catalog(t, "ollama")
			test.alter(&f.reg)
			if c, err := rc.OpenAssetCatalog(encode(t, f.policy), encode(t, f.reg), catalogNow); err == nil || c != nil || strings.Contains(err.Error(), "PRIVATE-FIXTURE") {
				t.Fatal("unregistered model identity, version or authority accepted")
			}
		})
	}
	legacy := catalog(t, "kubernetes")
	legacy.reg.Bindings[0].ExpectedDigest = strings.Repeat("a", 64)
	if c, err := rc.OpenAssetCatalog(encode(t, legacy.policy), encode(t, legacy.reg), catalogNow); err == nil || c != nil {
		t.Fatal("legacy workload manifest gained an unsupported digest field")
	}
}

func TestOllamaCatalogContinuousRuntime(t *testing.T) {
	var calls atomic.Int32
	f, fixture := newCatalogSpool(t, "ollama", func(next http.Handler) http.Handler {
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
	publishAssetCatalog(t, f, fixture, 1)
	s := f.open(t)
	assetSpoolHealth(t, step(t, s, "receiver_unavailable", 1, true), rc.OllamaModelList, 0, time.Time{})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = f.open(t)
	replayed := step(t, s, "replayed", 2, false)
	assetSpoolHealth(t, replayed, rc.OllamaModelList, 1, replayed.ReceivedAt)
	fixture.reg.Bindings[0].ExpectedDigest = strings.Repeat("b", 64)
	fixture.update(t, func(v any) { modelRow(v, 0)["digest"] = strings.Repeat("b", 64) })
	publishAssetCatalog(t, f, fixture, 2)
	second := step(t, s, "accepted", 3, false)
	assetSpoolHealth(t, second, rc.OllamaModelList, 2, second.ReceivedAt)
	snapshot, err := f.store.Snapshot(t.Context(), 4)
	if err != nil || len(snapshot.Batches) != 2 || snapshot.Sources[0].LastSequence != 2 {
		t.Fatal("model sources did not reach durable runtime storage")
	}
	var owned []assetgraph.Asset
	for _, page := range snapshot.Batches {
		assets, err := assetgraph.ProjectBatch(page.Batch)
		if err != nil || len(assets) != 3 || bytes.Contains(encode(t, page), []byte("PRIVATE-FIXTURE")) {
			t.Fatal("stored model catalog leaked metadata or lost observations")
		}
		owned = append(owned, modelOwner(t, assets))
	}
	if !evidence.IsHash(owned[0].AssetID) || owned[0].AssetID != owned[1].AssetID || owned[0].Version == owned[1].Version {
		t.Fatal("model content upgrades did not preserve source-local asset identity")
	}
}
