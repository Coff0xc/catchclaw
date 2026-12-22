package acceptance

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// BOM formats that can be consumed. CatchClaw reads inventory; it does not
// define a new one.
const (
	FormatCycloneDX = "cyclonedx"
	FormatSPDX      = "spdx"
)

// Property names used to carry AI semantics that standard BOM formats do not
// model. They follow the CycloneDX AI-BOM property style and are documented in
// schemas/ai-bom-mapping.md.
const (
	PropModelID       = "cdx:ai:model:id"
	PropModelProvider = "cdx:ai:model:provider"
	PropSampling      = "cdx:ai:model:sampling"
	PropToolName      = "cdx:ai:tool:name"
	PropToolSchema    = "cdx:ai:tool:schema:digest"
	PropEndpoint      = "cdx:ai:endpoint"
	PropTrustZone     = "cdx:ai:trust-zone"
	PropEgress        = "cdx:ai:egress-class"
)

// Inventory is the parsed result of a BOM document.
type Inventory struct {
	Format       string      `json:"format"`
	SpecVersion  string      `json:"spec_version,omitempty"`
	SerialNumber string      `json:"serial_number,omitempty"`
	Name         string      `json:"name,omitempty"`
	Version      string      `json:"version,omitempty"`
	Components   []Component `json:"components"`
	Pins         []Pin       `json:"pins,omitempty"`
	SourceDigest string      `json:"source_digest,omitempty"`
	Digest       string      `json:"digest"`
	Notes        []string    `json:"notes,omitempty"`
}

type cdxDocument struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Version      int    `json:"version"`
	Metadata     struct {
		Timestamp  string          `json:"timestamp"`
		Component  *cdxComponent   `json:"component"`
		Properties []cdxProperty   `json:"properties"`
		Tools      json.RawMessage `json:"tools"`
	} `json:"metadata"`
	Components   []cdxComponent `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

type cdxComponent struct {
	Type        string `json:"type"`
	BOMRef      string `json:"bom-ref"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	PkgURL      string `json:"purl"`
	Description string `json:"description"`
	Supplier    struct {
		Name string `json:"name"`
	} `json:"supplier"`
	ExternalReferences []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"externalReferences"`
	Properties []cdxProperty `json:"properties"`
	Hashes     []struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	} `json:"hashes"`
	MachineLearning *struct {
		ModelParameters map[string]any `json:"modelParameters"`
		Tasks           []struct {
			StaticData json.RawMessage `json:"staticData"`
		} `json:"tasks"`
	} `json:"machineLearning"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (c cdxComponent) property(name string) string {
	for _, property := range c.Properties {
		if strings.EqualFold(property.Name, name) {
			return property.Value
		}
	}
	return ""
}

func (c cdxComponent) sha256() string {
	for _, hash := range c.Hashes {
		if strings.EqualFold(hash.Alg, "SHA-256") || strings.EqualFold(hash.Alg, "sha256") {
			return normalizeHash(hash.Content)
		}
	}
	return ""
}

func normalizeHash(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || strings.HasPrefix(value, evidence.HashPrefix) {
		return value
	}
	return evidence.HashPrefix + value
}

// LoadBOM reads a CycloneDX or SPDX document and maps it into acceptance
// components and pins.
func LoadBOM(path string) (*Inventory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	inventory, err := ParseBOM(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	inventory.SourceDigest = evidence.HashBytes(data)
	return inventory, nil
}

// ParseBOM dispatches on the document's own format markers.
func ParseBOM(data []byte) (*Inventory, error) {
	var probe struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("%w: only JSON BOM documents are supported (CycloneDX JSON or SPDX JSON): %v", ErrUnsupported, err)
	}
	switch {
	case strings.EqualFold(probe.BOMFormat, "CycloneDX"):
		switch probe.SpecVersion {
		case "", "1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7":
			return parseCycloneDX(data)
		default:
			return nil, fmt.Errorf("%w: CycloneDX specVersion %q (supported inventory versions: 1.0–1.7)", ErrUnsupported, probe.SpecVersion)
		}
	case probe.SPDXVersion != "":
		// Accept the older underscore spelling without changing its inventory digest.
		version := strings.Replace(probe.SPDXVersion, "SPDX_", "SPDX-", 1)
		switch version {
		case "SPDX-2.0", "SPDX-2.1", "SPDX-2.2", "SPDX-2.3":
			return parseSPDX(data, probe.SPDXVersion)
		default:
			return nil, fmt.Errorf("%w: SPDX spdxVersion %q (supported JSON inventory versions: SPDX-2.0–SPDX-2.3)", ErrUnsupported, probe.SPDXVersion)
		}
	}
	return nil, fmt.Errorf("%w: document is neither CycloneDX nor SPDX (bomFormat=%q spdxVersion=%q)",
		ErrUnsupported, probe.BOMFormat, probe.SPDXVersion)
}

func parseCycloneDX(data []byte) (*Inventory, error) {
	var doc cdxDocument
	if err := parseBOMJSON(data, &doc); err != nil {
		return nil, err
	}
	inventory := &Inventory{
		Format:       FormatCycloneDX,
		SpecVersion:  doc.SpecVersion,
		SerialNumber: doc.SerialNumber,
	}
	seen := map[string]struct{}{}
	add := func(component cdxComponent, root bool) {
		entry := mapComponent(component, root)
		if entry.BOMRef == "" {
			entry.BOMRef = entry.Name
		}
		if _, duplicate := seen[entry.BOMRef]; duplicate {
			return
		}
		seen[entry.BOMRef] = struct{}{}
		inventory.Components = append(inventory.Components, entry)
		inventory.Pins = append(inventory.Pins, componentPins(entry, component)...)
	}
	if doc.Metadata.Component != nil {
		inventory.Name = doc.Metadata.Component.Name
		inventory.Version = doc.Metadata.Component.Version
		add(*doc.Metadata.Component, true)
	}
	for _, component := range doc.Components {
		add(component, false)
	}
	sortComponents(inventory)
	digest, err := evidence.HashValue(inventory)
	if err != nil {
		return nil, err
	}
	inventory.Digest = digest
	return inventory, nil
}

func parseBOMJSON(data []byte, target any) error {
	canonical, err := evidence.Canonical(data)
	if err != nil {
		return err
	}
	return json.Unmarshal(canonical, target)
}

func mapComponent(component cdxComponent, root bool) Component {
	entry := Component{
		BOMRef:      component.BOMRef,
		Name:        component.Name,
		Type:        component.Type,
		Version:     component.Version,
		PURL:        component.PkgURL,
		Supplier:    component.Supplier.Name,
		TrustZone:   component.property(PropTrustZone),
		EgressClass: component.property(PropEgress),
	}
	for _, reference := range component.ExternalReferences {
		if strings.EqualFold(reference.Type, "website") && entry.Endpoint == "" {
			entry.Endpoint = reference.URL
		}
	}
	if endpoint := component.property(PropEndpoint); endpoint != "" {
		entry.Endpoint = endpoint
	}
	if digest := component.sha256(); digest != "" {
		if entry.Properties == nil {
			entry.Properties = map[string]string{}
		}
		entry.Properties["digest"] = digest
	}
	if root {
		if entry.Type == "" {
			entry.Type = "application"
		}
	}
	for _, property := range component.Properties {
		if !strings.HasPrefix(property.Name, "cdx:ai:") && !strings.HasPrefix(property.Name, "cdx:ml:") {
			continue
		}
		if entry.Properties == nil {
			entry.Properties = map[string]string{}
		}
		entry.Properties[property.Name] = property.Value
	}
	return entry
}

// componentPins lifts the AI-specific parts of a component into pins, so a later
// change to a model route or a tool schema is detectable instead of invisible.
func componentPins(entry Component, component cdxComponent) []Pin {
	var pins []Pin
	if digest := component.property(PropToolSchema); digest != "" {
		name := component.property(PropToolName)
		if name == "" {
			name = entry.Name
		}
		pins = append(pins, Pin{
			Kind:       "tool_schema",
			Ref:        entry.BOMRef,
			Digest:     normalizeHash(digest),
			Attributes: map[string]string{"tool": name},
		})
	}
	isModel := strings.Contains(strings.ToLower(entry.Type), "machine-learning") ||
		strings.EqualFold(entry.Type, "model") ||
		component.property(PropModelID) != ""
	if isModel {
		attributes := map[string]string{}
		if value := component.property(PropModelID); value != "" {
			attributes["model_id"] = value
		} else if entry.Version != "" {
			attributes["model_id"] = entry.Name + "@" + entry.Version
		} else {
			attributes["model_id"] = entry.Name
		}
		if value := component.property(PropModelProvider); value != "" {
			attributes["provider"] = value
		} else if entry.Supplier != "" {
			attributes["provider"] = entry.Supplier
		}
		if component.MachineLearning != nil && len(component.MachineLearning.ModelParameters) > 0 {
			digest, err := evidence.HashValue(component.MachineLearning.ModelParameters)
			if err == nil {
				attributes["sampling_digest"] = digest
			}
		}
		if value := component.property(PropSampling); value != "" {
			digest, err := evidence.HashValue(value)
			if err == nil {
				attributes["sampling_digest"] = digest
			}
		}
		pins = append(pins, Pin{
			Kind:       "model_identity",
			Ref:        entry.BOMRef,
			Digest:     digestOfAttributes(attributes),
			Attributes: attributes,
		})
	}
	if digest := entry.Properties["digest"]; digest != "" {
		pins = append(pins, Pin{
			Kind:       "artifact",
			Ref:        entry.BOMRef,
			Digest:     digest,
			Attributes: map[string]string{"name": entry.Name},
		})
	}
	return pins
}

func digestOfAttributes(attributes map[string]string) string {
	keys := make([]string, 0, len(attributes))
	for key := range attributes {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+attributes[key])
	}
	return evidence.HashBytes([]byte(strings.Join(parts, "|")))
}

func sortComponents(inventory *Inventory) {
	sort.SliceStable(inventory.Components, func(i, j int) bool {
		return inventory.Components[i].BOMRef < inventory.Components[j].BOMRef
	})
	sort.SliceStable(inventory.Pins, func(i, j int) bool {
		if inventory.Pins[i].Kind != inventory.Pins[j].Kind {
			return inventory.Pins[i].Kind < inventory.Pins[j].Kind
		}
		return inventory.Pins[i].Ref < inventory.Pins[j].Ref
	})
}

// SPDX documents are consumed read-only. Mapping stops at what SPDX actually
// asserts: identity, version, supplier and checksums.
func parseSPDX(data []byte, version string) (*Inventory, error) {
	var doc struct {
		Name              string   `json:"name"`
		DocumentDescribes []string `json:"documentDescribes"`
		Packages          []struct {
			SPDXID   string `json:"SPDXID"`
			Name     string `json:"name"`
			Version  string `json:"versionInfo"`
			Supplier string `json:"supplier"`
			Purpose  string `json:"primaryPackagePurpose"`
			Checks   []struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"checksumValue"`
			} `json:"checksums"`
			Refs []struct {
				ReferenceType string `json:"referenceType"`
				Locator       string `json:"referenceLocator"`
				LegacyLocator string `json:"locator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := parseBOMJSON(data, &doc); err != nil {
		return nil, err
	}
	if strings.TrimSpace(doc.Name) == "" {
		return nil, fmt.Errorf("SPDX inventory requires a document name")
	}
	inventory := &Inventory{Format: FormatSPDX, SpecVersion: version, Name: doc.Name}
	described := map[string]bool{}
	for _, ref := range doc.DocumentDescribes {
		described[ref] = true
	}
	seen := map[string]bool{}
	for _, pkg := range doc.Packages {
		if strings.TrimSpace(pkg.SPDXID) == "" || strings.TrimSpace(pkg.Name) == "" {
			return nil, fmt.Errorf("SPDX package requires SPDXID and name")
		}
		if seen[pkg.SPDXID] {
			return nil, fmt.Errorf("duplicate SPDX package ID %q", pkg.SPDXID)
		}
		seen[pkg.SPDXID] = true
		entry := Component{
			BOMRef:  pkg.SPDXID,
			Name:    pkg.Name,
			Type:    strings.ToLower(pkg.Purpose),
			Version: pkg.Version,
		}
		if entry.Type == "" {
			entry.Type = "library"
		}
		for _, ref := range pkg.Refs {
			if strings.EqualFold(ref.ReferenceType, "purl") {
				entry.PURL = ref.Locator
				if entry.PURL == "" {
					entry.PURL = ref.LegacyLocator
				}
			}
		}
		for _, check := range pkg.Checks {
			if strings.EqualFold(check.Algorithm, "SHA256") {
				if entry.Properties == nil {
					entry.Properties = map[string]string{}
				}
				entry.Properties["digest"] = normalizeHash(check.Value)
			}
		}
		if strings.HasPrefix(pkg.Supplier, "Organization:") {
			entry.Supplier = strings.TrimSpace(strings.TrimPrefix(pkg.Supplier, "Organization:"))
		}
		inventory.Components = append(inventory.Components, entry)
		if digest := entry.Properties["digest"]; digest != "" {
			inventory.Pins = append(inventory.Pins, Pin{
				Kind: "artifact", Ref: entry.BOMRef, Digest: digest,
				Attributes: map[string]string{"name": entry.Name},
			})
		}
		if described[pkg.SPDXID] && inventory.Name == doc.Name {
			inventory.Version = entry.Version
		}
	}
	sortComponents(inventory)
	digest, err := evidence.HashValue(inventory)
	if err != nil {
		return nil, err
	}
	inventory.Digest = digest
	return inventory, nil
}
