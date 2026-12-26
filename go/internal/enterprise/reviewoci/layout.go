package reviewoci

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/disclosure"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type entry struct {
	Descriptor
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

type imageIndexFile struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType,omitempty"`
	Manifests     []json.RawMessage `json:"manifests"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

type manifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	ArtifactType  string       `json:"artifactType,omitempty"`
	Config        Descriptor   `json:"config"`
	Layers        []Descriptor `json:"layers"`
	Subject       *Descriptor  `json:"subject,omitempty"`
}

type layout struct {
	index imageIndexFile
	blobs *os.Root
}

func openLayout(path string) (*layout, error) {
	r, err := root(path)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	marker, err := regular(r, "oci-layout", 4096, 0)
	var version struct {
		Version string `json:"imageLayoutVersion"`
	}
	if err != nil || !document(marker, &version) || version.Version != "1.0.0" {
		return nil, errInvalid
	}
	raw, err := regular(r, "index.json", maxIndex, 0)
	var index imageIndexFile
	if err != nil || !document(raw, &index) || index.SchemaVersion != 2 ||
		index.MediaType != "" && index.MediaType != imageIndex || len(index.Manifests) == 0 || len(index.Manifests) > 1024 {
		return nil, errInvalid
	}
	b, err := subdir(r, "blobs")
	if err != nil {
		return nil, err
	}
	defer b.Close()
	sha, err := subdir(b, "sha256")
	if err != nil {
		return nil, err
	}
	return &layout{index: index, blobs: sha}, nil
}

// Unrelated descriptors can use other media types. No tag, index order or
// annotation decides which attachment is selected.
func (l *layout) find(digest, kind string) (Descriptor, error) {
	var result Descriptor
	for _, raw := range l.index.Manifests {
		var hint struct {
			Digest string `json:"digest"`
		}
		if json.Unmarshal(raw, &hint) != nil || hint.Digest != digest {
			continue
		}
		var item entry
		if result.Digest != "" || !document(raw, &item) || !item.valid(ImageManifest, maxManifest) ||
			item.ArtifactType != "" && item.ArtifactType != kind {
			return Descriptor{}, errInvalid
		}
		for name := range item.Annotations {
			if name != "org.opencontainers.image.ref.name" {
				return Descriptor{}, errInvalid
			}
		}
		result = item.Descriptor
	}
	if result.Digest == "" {
		return Descriptor{}, errInvalid
	}
	return result, nil
}

func (l *layout) manifest(d Descriptor) (manifest, error) {
	raw, err := blob(l.blobs, d, maxManifest)
	var m manifest
	if err != nil || !document(raw, &m) || m.SchemaVersion != 2 || m.MediaType != ImageManifest || m.Layers == nil {
		return manifest{}, errInvalid
	}
	return m, nil
}

// Verify the subject's local descriptor closure without extracting layers,
// interpreting container settings or starting an image.
func (l *layout) image(ctx context.Context, d Descriptor) error {
	m, err := l.manifest(d)
	if err != nil || m.Subject != nil || m.ArtifactType != "" || !m.Config.valid(imageConfig, 4<<20) || len(m.Layers) > 32 {
		return errInvalid
	}
	data, err := blob(l.blobs, m.Config, 4<<20)
	if err != nil || !json.Valid(data) || bytes.TrimSpace(data)[0] != '{' {
		return errInvalid
	}
	remaining := int64(64 << 20)
	for _, layer := range m.Layers {
		if ctx.Err() != nil {
			return errInvalid
		}
		switch layer.MediaType {
		case "application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.oci.image.layer.v1.tar+zstd":
		default:
			return errInvalid
		}
		if _, err := blob(l.blobs, layer, remaining); err != nil {
			return errInvalid
		}
		remaining -= layer.Size
	}
	return nil
}

type material struct {
	name  string
	limit int64
}

func (m material) media() string {
	return "application/vnd.catchclaw.review-copy." + strings.TrimSuffix(m.name, ".json") + ".v1+json"
}

func materials(g disclosure.Grant) []material {
	if g.Scope.Level == disclosure.Summary {
		return []material{{"summary.json", 64 << 10}}
	}
	list := []material{{"manifest.json", 64 << 10}, {"profile.json", 16 << 20}, {"evidence.json", evidence.MaxBundleBytes}}
	if len(g.Scope.Fields) == 4 {
		list = append(list, material{"semantics.json", 256 << 10})
	}
	return list
}

func (l *layout) retrieve(ctx context.Context, pair Pair, g disclosure.Grant) (map[string][]byte, string) {
	d, err := l.find(pair.Artifact.Digest, pair.ArtifactType)
	if err != nil || d != pair.Artifact {
		return nil, "artifact_descriptor_mismatch"
	}
	m, err := l.manifest(d)
	if err != nil || m.ArtifactType != pair.ArtifactType || m.Subject == nil || *m.Subject != pair.Subject {
		return nil, "artifact_subject_mismatch"
	}
	if m.Config != describe(empty, []byte("{}")) {
		return nil, "artifact_config_invalid"
	}
	if _, err := blob(l.blobs, m.Config, 2); err != nil {
		return nil, "artifact_config_invalid"
	}
	members := materials(g)
	if len(m.Layers) != len(members) {
		return nil, "layers_invalid"
	}
	out := map[string][]byte{}
	for i, spec := range members {
		layer := m.Layers[i]
		if ctx.Err() != nil || !layer.valid(spec.media(), spec.limit) {
			return nil, "layers_invalid"
		}
		raw, err := blob(l.blobs, layer, spec.limit)
		if err != nil {
			return nil, "layer_content_invalid"
		}
		out[spec.name] = raw
	}
	return out, ""
}
