package reviewoci

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/disclosure"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestDescriptorValidationAndImageClosure(t *testing.T) {
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	blobs, err := root(path)
	if err != nil {
		t.Fatal(err)
	}
	defer blobs.Close()
	l := layout{blobs: blobs}
	write := func(media string, b []byte) Descriptor {
		t.Helper()
		d := describe(media, b)
		if err := os.WriteFile(filepath.Join(path, strings.TrimPrefix(d.Digest, evidence.HashPrefix)), b, 0o600); err != nil {
			t.Fatal(err)
		}
		return d
	}
	config := write(imageConfig, []byte(`{"os":"linux","architecture":"amd64"}`))
	// An empty tar stream is inspected as raw bytes only.
	layer := write("application/vnd.oci.image.layer.v1.tar", make([]byte, 1024))
	image := func(d Descriptor) Descriptor {
		raw, err := json.Marshal(manifest{SchemaVersion: 2, MediaType: ImageManifest, Config: config, Layers: []Descriptor{d}})
		if err != nil {
			t.Fatal(err)
		}
		return write(ImageManifest, raw)
	}
	if err := l.image(t.Context(), image(layer)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if l.image(ctx, image(layer)) == nil {
		t.Fatal("cancellation ignored")
	}
	for _, bad := range []Descriptor{
		{MediaType: layer.MediaType, Digest: layer.Digest, Size: layer.Size + 1},
		{MediaType: layer.MediaType, Digest: " " + layer.Digest, Size: layer.Size},
		{MediaType: layer.MediaType, Digest: "sha256:../../other", Size: layer.Size},
		{MediaType: layer.MediaType, Digest: layer.Digest, Size: 0},
		{MediaType: layer.MediaType, Digest: layer.Digest, Size: 65 << 20},
		{MediaType: imageConfig, Digest: layer.Digest, Size: layer.Size},
	} {
		if l.image(t.Context(), image(bad)) == nil {
			t.Fatal("invalid image layer accepted")
		}
	}
	if err := os.Remove(filepath.Join(path, strings.TrimPrefix(layer.Digest, evidence.HashPrefix))); err != nil {
		t.Fatal(err)
	}
	if l.image(t.Context(), image(layer)) == nil {
		t.Fatal("missing subject layer accepted")
	}
}

func TestIndependentPairBoundedByGrant(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	g := disclosure.Grant{Scope: disclosure.Scope{Level: disclosure.Original, ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour)}, Expected: evidence.HashBytes([]byte("copy"))}
	digest, err := evidence.HashValue(g)
	if err != nil {
		t.Fatal(err)
	}
	a := Binding{Schema: BindingSchema, Status: "approved", Mode: "synthetic", Pair: Pair{Subject: describe(ImageManifest, []byte("s")), Artifact: describe(ImageManifest, []byte("a")),
		ArtifactType: OriginalType, GrantDigest: digest, CopyDigest: g.Expected}, ValidFrom: g.Scope.ValidFrom, ValidUntil: g.Scope.ValidUntil}
	req := Request{Now: now, Subject: a.Pair.Subject.Digest, Artifact: a.Pair.Artifact.Digest}
	if !a.grants(g) || a.status(req) != "" {
		t.Fatal("valid binding denied")
	}
	later := a
	later.ValidUntil = later.ValidUntil.Add(time.Second)
	if later.grants(g) {
		t.Fatal("extension accepted")
	}
	wrong := a
	wrong.Pair.ArtifactType = SummaryType
	if wrong.grants(g) {
		t.Fatal("wrong level accepted")
	}
	wrong = a
	wrong.Pair.Subject.MediaType = imageIndex
	if wrong.status(req) == "" {
		t.Fatal("different subject type")
	}
	if document([]byte(`{"mediaType":"x","digest":"a","digest":"b","size":1}`), &Descriptor{}) {
		t.Fatal("duplicate binding")
	}
}
