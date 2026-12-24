package acceptance

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type ModelDataset struct {
	Ref     string `json:"ref"`
	Purpose string `json:"purpose"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type ModelInventory struct {
	Model    Release        `json:"model"`
	Datasets []ModelDataset `json:"datasets"`
}

type modelCard16 struct {
	Parameters struct {
		Datasets []struct {
			Ref string `json:"ref"`
		} `json:"datasets"`
	} `json:"modelParameters"`
}

type modelPart struct {
	ID      string `json:"bom-ref"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
	Hashes  []struct {
		Algorithm string `json:"alg"`
		Digest    string `json:"content"`
	} `json:"hashes,omitempty"`
	Data []struct {
		Type string `json:"type"`
	} `json:"data,omitempty"`
	Card       *modelCard16  `json:"modelCard,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

var profileVersion = regexp.MustCompile(`^[0-9]{1,8}(?:[.][0-9]{1,8}){0,3}$`)

// ParseModelBOM16 accepts one model and directly referenced data components.
// CycloneDX does not assign train/evaluation roles by array order. Only an
// explicit local property supplies this additional, operator-defined field.
func ParseModelBOM16(raw []byte) (ModelInventory, error) {
	var doc struct {
		Format     string      `json:"bomFormat"`
		Spec       string      `json:"specVersion"`
		Version    int         `json:"version"`
		Components []modelPart `json:"components"`
	}
	if err := decodeProfile(raw, &doc); err != nil {
		return ModelInventory{}, err
	}
	if doc.Format != "CycloneDX" || doc.Spec != "1.6" || doc.Version < 1 || len(doc.Components) < 1 || len(doc.Components) > MaxProfileEntries {
		return ModelInventory{}, errors.New("expected a bounded CycloneDX 1.6 model profile")
	}
	inv, err := ParseBOM(raw)
	if err != nil || len(inv.Components) != len(doc.Components) {
		return ModelInventory{}, errors.New("distinct model component references required")
	}
	digest := map[string]string{}
	for _, c := range inv.Components {
		digest[c.BOMRef] = c.Properties["digest"]
	}
	var card *modelCard16
	var inventory ModelInventory
	datasets := map[string]ModelDataset{}
	for _, c := range doc.Components {
		if !profileLabel.MatchString(c.ID) || !profileLabel.MatchString(c.Name) ||
			c.Version != "" && !profileVersion.MatchString(c.Version) ||
			len(c.Hashes) > 1 || len(c.Hashes) == 1 && (c.Hashes[0].Algorithm != "SHA-256" || !raw256.MatchString(c.Hashes[0].Digest)) {
			return ModelInventory{}, errors.New("invalid model or dataset identity")
		}
		switch c.Type {
		case "machine-learning-model":
			_, _, v, ok := GenericRelease(c.PURL)
			if !ok || c.Version != "" && c.Version != v || inventory.Model.Ref != "" || len(c.Data)+len(c.Properties) != 0 {
				return ModelInventory{}, errors.New("expected one consistent model release")
			}
			inventory.Model = Release{Ref: c.ID, PURL: c.PURL, Name: c.Name, Version: c.Version, Digest: digest[c.ID]}
			card = c.Card
		case "data":
			if len(c.Data) != 1 || c.Data[0].Type != "dataset" || c.PURL != "" || c.Card != nil || len(c.Properties) > 1 {
				return ModelInventory{}, errors.New("expected a referenced dataset component")
			}
			data := ModelDataset{Ref: c.ID, Version: c.Version, Digest: digest[c.ID]}
			if len(c.Properties) == 1 {
				prop := c.Properties[0]
				if prop.Name != "catchclaw.dataset.purpose" || prop.Value != "training" && prop.Value != "evaluation" {
					return ModelInventory{}, errors.New("unknown dataset purpose")
				}
				data.Purpose = prop.Value
			}
			datasets[c.ID] = data
		default:
			return ModelInventory{}, errors.New("expected model and dataset components only")
		}
	}
	if inventory.Model.Ref == "" {
		return ModelInventory{}, errors.New("model is missing")
	}
	inventory.Datasets = []ModelDataset{}
	if card != nil {
		seen := map[string]bool{}
		if card.Parameters.Datasets == nil || len(card.Parameters.Datasets) > MaxProfileEntries {
			return ModelInventory{}, errors.New("expected local model dataset references")
		}
		for _, link := range card.Parameters.Datasets {
			if !profileLabel.MatchString(link.Ref) || seen[link.Ref] || link.Ref == inventory.Model.Ref {
				return ModelInventory{}, errors.New("invalid or repeated dataset reference")
			}
			seen[link.Ref] = true
			item, found := datasets[link.Ref]
			if !found {
				item.Ref = link.Ref
			}
			inventory.Datasets = append(inventory.Datasets, item)
		}
	}
	slices.SortFunc(inventory.Datasets, func(a, b ModelDataset) int { return strings.Compare(a.Ref, b.Ref) })
	return inventory, nil
}

type syftDocument struct {
	Artifacts []struct {
		ID        string     `json:"id"`
		Name      string     `json:"name"`
		Version   string     `json:"version"`
		Type      string     `json:"type"`
		FoundBy   string     `json:"foundBy"`
		Locations []struct{} `json:"locations"`
		Licenses  []struct{} `json:"licenses"`
		Language  string     `json:"language"`
		CPEs      []struct{} `json:"cpes"`
		PURL      string     `json:"purl"`
	} `json:"artifacts"`
	Relationships []struct {
		Parent string `json:"parent"`
		Child  string `json:"child"`
		Type   string `json:"type"`
	} `json:"artifactRelationships"`
	Files []struct {
		ID       string `json:"id"`
		Location struct {
			Path string `json:"path"`
		} `json:"location"`
		Digests []struct {
			Algorithm string `json:"algorithm"`
			Value     string `json:"value"`
		} `json:"digests"`
	} `json:"files"`
	Source struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		Version  string   `json:"version"`
		Type     string   `json:"type"`
		Metadata struct{} `json:"metadata"`
	} `json:"source"`
	Distro     struct{} `json:"distro"`
	Descriptor struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"descriptor"`
	Schema struct {
		Version string `json:"version"`
		URL     string `json:"url"`
	} `json:"schema"`
}

// ParseSyft16 binds exactly one contained file's digest to a package by
// explicit relationship IDs. Paths are opaque labels and never opened.
func ParseSyft16(raw []byte) ([]Release, error) {
	var doc syftDocument
	if err := decodeProfile(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Schema.Version != "16.1.13" || doc.Schema.URL != "https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-16.1.13.json" ||
		doc.Descriptor.Name != "syft" || !profileLabel.MatchString(doc.Descriptor.Version) ||
		doc.Source.Type != "file" || !profileLabel.MatchString(doc.Source.ID) || !profileLabel.MatchString(doc.Source.Name) ||
		!profileLabel.MatchString(doc.Source.Version) || len(doc.Artifacts) == 0 || len(doc.Artifacts) > MaxProfileEntries ||
		doc.Relationships == nil || doc.Files == nil || len(doc.Files) > MaxProfileEntries || len(doc.Relationships) > MaxProfileEntries {
		return nil, errors.New("expected the bounded Syft JSON 16.1.13 file profile")
	}
	packages := make([]Release, len(doc.Artifacts))
	index := map[string]int{}
	for i, p := range doc.Artifacts {
		_, _, v, ok := GenericRelease(p.PURL)
		if !ok || p.Version != "" && p.Version != v || !profileLabel.MatchString(p.Name) || !profileLabel.MatchString(p.ID) ||
			index[p.ID] != 0 || p.ID == doc.Source.ID || !profileLabel.MatchString(p.Type) || !profileLabel.MatchString(p.FoundBy) ||
			p.Language != "" || p.Locations == nil || p.Licenses == nil || p.CPEs == nil || len(p.Locations)+len(p.Licenses)+len(p.CPEs) != 0 {
			return nil, errors.New("expected a unique Syft package with a literal generic release")
		}
		index[p.ID] = i + 1
		packages[i] = Release{Ref: p.ID, Name: p.Name, PURL: p.PURL, Version: p.Version}
	}
	files := map[string]string{}
	for _, f := range doc.Files {
		path := strings.TrimPrefix(f.Location.Path, "/")
		if !profileLabel.MatchString(f.ID) || files[f.ID] != "" || index[f.ID] != 0 || f.ID == doc.Source.ID ||
			!profileLabel.MatchString(path) || path == f.Location.Path || len(f.Digests) != 1 ||
			f.Digests[0].Algorithm != "sha256" || !raw256.MatchString(f.Digests[0].Value) {
			return nil, errors.New("expected a single flattened Syft file label with SHA256")
		}
		files[f.ID] = evidence.NormalizeDigest(f.Digests[0].Value)
	}
	used := map[string]bool{}
	for _, link := range doc.Relationships {
		i := index[link.Parent] - 1
		if i < 0 || link.Type != "contains" || files[link.Child] == "" || used[link.Child] || packages[i].Digest != "" {
			return nil, errors.New("expected an unambiguous package-to-file relationship")
		}
		used[link.Child] = true
		packages[i].Digest = files[link.Child]
	}
	return packages, nil
}
