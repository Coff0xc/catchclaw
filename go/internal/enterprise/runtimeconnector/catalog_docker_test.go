package runtimeconnector_test

import (
	"bytes"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	rc "github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
)

const dockerFixtureImage = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestDockerImagePinPreservesProjection(t *testing.T) {
	fixture := catalog(t, "docker")
	legacy := fixture.convert(t)
	fixture.reg.Bindings[0].ExpectedDigest = dockerFixtureImage
	pinned := fixture.convert(t)
	if !bytes.Equal(pinned.Data, legacy.Data) || bytes.Contains(pinned.Data, []byte(dockerFixtureImage)) {
		t.Fatal("matching pin changed the minimized export or leaked the image identity")
	}
	for _, tc := range []struct {
		name string
		edit func(obj)
	}{
		{"missing image", func(row obj) { delete(row, "Image") }},
		{"wrong image", func(row obj) { row["Image"] = "sha256:" + strings.Repeat("b", 64) }},
		{"upper case image", func(row obj) { row["Image"] = strings.ToUpper(dockerFixtureImage) }},
		{"unlabeled digest", func(row obj) { row["Image"] = strings.TrimPrefix(dockerFixtureImage, "sha256:") }},
		{"alias only", func(row obj) { delete(row, "Image"); row["image"] = dockerFixtureImage }},
		{"conflicting alias", func(row obj) { row["image"] = "PRIVATE-FIXTURE" }},
		{"configuration image only", func(row obj) { delete(row, "Image"); row["Config"].(obj)["Image"] = dockerFixtureImage }},
		{"null image", func(row obj) { row["Image"] = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := catalog(t, "docker")
			f.reg.Bindings[0].ExpectedDigest = dockerFixtureImage
			// Approve the exact new export bytes, but retain the independent pin.
			f.update(t, func(value any) { tc.edit(value.([]any)[0].(obj)) })
			result, err := f.open(t).Convert(f.raw, catalogNow)
			if err == nil || err.Error() != "asset_catalog_version_mismatch" || result.Data != nil {
				t.Fatalf("unexpected pinned read: %v", err)
			}
		})
	}
	for _, digest := range []string{"PRIVATE-FIXTURE", strings.TrimPrefix(dockerFixtureImage, "sha256:"),
		strings.ToUpper(dockerFixtureImage), dockerFixtureImage + " ", "sha256:" + strings.Repeat("0", 64)} {
		f := catalog(t, "docker")
		f.reg.Bindings[0].ExpectedDigest = digest
		c, err := rc.OpenAssetCatalog(encode(t, f.policy), encode(t, f.reg), catalogNow)
		if err == nil || c != nil || strings.Contains(err.Error(), "PRIVATE-FIXTURE") {
			t.Fatal("invalid image pin accepted or exposed")
		}
	}
	f := catalog(t, "docker")
	injected := bytes.Replace(encode(t, f.reg), []byte(`"version":"release-2"`), []byte(`"version":"release-2","expected_digest":""`), 1)
	if c, err := rc.OpenAssetCatalog(encode(t, f.policy), injected, catalogNow); err == nil || c != nil {
		t.Fatal("explicit empty Docker pin was treated as absent")
	}
	// Unpinned v1 inputs keep their previous ignored-native-field behavior.
	f.update(t, func(value any) { value.([]any)[0].(obj)["image"] = "PRIVATE-FIXTURE" })
	if !bytes.Equal(f.convert(t).Data, legacy.Data) {
		t.Fatal("an unpinned native field changed the legacy projection")
	}
}

func TestDockerImagePinSpoolDoesNotPublishMismatchedExport(t *testing.T) {
	var calls atomic.Int32
	f, c := newCatalogSpool(t, "docker", func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			next.ServeHTTP(w, r)
		})
	})
	c.reg.Bindings[0].ExpectedDigest = dockerFixtureImage
	publishAssetCatalog(t, f, c, 1)
	s := f.open(t)
	first := step(t, s, "accepted", 2, false)
	assetSpoolHealth(t, first, c.reg.Format, 1, first.ReceivedAt)
	changed := catalog(t, "docker")
	changed.reg.Bindings[0].ExpectedDigest = dockerFixtureImage
	changed.update(t, func(value any) { value.([]any)[0].(obj)["Image"] = "sha256:" + strings.Repeat("b", 64) })
	publishAssetCatalog(t, f, changed, 2)
	held := step(t, s, "asset_catalog_version_mismatch", 2, false)
	assetSpoolHealth(t, held, c.reg.Format, 1, first.ReceivedAt)
	if calls.Load() != 1 {
		t.Fatal("mismatched image reached the receiver")
	}
	// An approved matching replacement at the same uncommitted sequence works.
	publishAssetCatalog(t, f, c, 2)
	second := step(t, s, "accepted", 3, false)
	assetSpoolHealth(t, second, c.reg.Format, 2, second.ReceivedAt)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = f.open(t)
	t.Cleanup(func() { _ = s.Close() })
	assetSpoolHealth(t, step(t, s, "waiting_registration", 3, false), c.reg.Format, 2, second.ReceivedAt)
}
