package acceptance

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"gopkg.in/yaml.v3"
)

// Overlay is the Assurance Overlay: the semantic layer a BOM deliberately does
// not carry. Trust zone, egress class, whether a human must approve an action,
// and how much the component matters. Without it, acceptance would be reduced to
// "is this package vulnerable", which is the question everyone already answers.
type Overlay struct {
	Schema     string             `json:"schema" yaml:"schema"`
	Subject    OverlaySubject     `json:"subject" yaml:"subject"`
	Components []OverlayComponent `json:"components,omitempty" yaml:"components,omitempty"`
	Pins       []Pin              `json:"pins,omitempty" yaml:"pins,omitempty"`
	Approvals  []Approval         `json:"approvals,omitempty" yaml:"approvals,omitempty"`
	Producers  []ProducerTrust    `json:"producers,omitempty" yaml:"producers,omitempty"`
	Notes      string             `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// OverlaySubject names the release under acceptance.
type OverlaySubject struct {
	Name      string `json:"name" yaml:"name"`
	Version   string `json:"version" yaml:"version"`
	ProductID string `json:"product_id" yaml:"product_id"`
	Release   string `json:"release" yaml:"release"`
}

// OverlayComponent attaches semantics to one or more BOM entries.
type OverlayComponent struct {
	BOMRef           string            `json:"bom_ref" yaml:"bom_ref"`
	Match            string            `json:"match,omitempty" yaml:"match,omitempty"`
	TrustZone        string            `json:"trust_zone,omitempty" yaml:"trust_zone,omitempty"`
	EgressClass      string            `json:"egress_class,omitempty" yaml:"egress_class,omitempty"`
	ApprovalRequired *bool             `json:"approval_required,omitempty" yaml:"approval_required,omitempty"`
	Criticality      string            `json:"criticality,omitempty" yaml:"criticality,omitempty"`
	Endpoint         string            `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	Properties       map[string]string `json:"properties,omitempty" yaml:"properties,omitempty"`
}

// ProducerTrust states who to believe about whose output. An unlisted producer is
// treated as third-party, which caps its conclusions at "supported".
type ProducerTrust struct {
	Name       string `json:"name" yaml:"name"`
	Trust      string `json:"trust" yaml:"trust"`
	AttestedBy string `json:"attested_by,omitempty" yaml:"attested_by,omitempty"`
}

// LoadOverlay reads an overlay written as YAML or JSON.
func LoadOverlay(path string) (*Overlay, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var overlay Overlay
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "{") {
		if err := parseJSON(data, &overlay, path); err != nil {
			return nil, err
		}
	} else if err := yaml.Unmarshal(data, &overlay); err != nil {
		return nil, fmt.Errorf("%s: parse overlay: %w", path, err)
	}
	if overlay.Schema == "" {
		overlay.Schema = OverlaySchema
	}
	if overlay.Schema != OverlaySchema {
		return nil, fmt.Errorf("%w: unsupported overlay schema %q", ErrUnsupported, overlay.Schema)
	}
	return &overlay, nil
}

// Digest is the overlay content hash recorded on the subject.
func (o *Overlay) Digest() string {
	if o == nil {
		return ""
	}
	digest, _ := o.contentDigest()
	return digest
}

func (o Overlay) contentDigest() (string, error) {
	if o.Schema == "" {
		o.Schema = OverlaySchema
	}
	if o.Schema != OverlaySchema {
		return "", fmt.Errorf("%w: unsupported overlay schema %q", ErrUnsupported, o.Schema)
	}
	if err := o.Validate(); err != nil {
		return "", err
	}
	return evidence.HashValue(o)
}

// Validate checks the overlay contract.
func (o Overlay) Validate() error {
	for index, component := range o.Components {
		if component.BOMRef == "" && component.Match == "" {
			return fmt.Errorf("%w: overlay component %d needs bom_ref or match", ErrUnsupported, index+1)
		}
	}
	for index, pin := range o.Pins {
		if pin.Kind == "" || pin.Digest == "" {
			return fmt.Errorf("%w: overlay pin %d needs kind and digest", ErrUnsupported, index+1)
		}
	}
	for index, approval := range o.Approvals {
		if approval.Actor == "" {
			return fmt.Errorf("%w: overlay approval %d needs an actor", ErrUnsupported, index+1)
		}
	}
	return nil
}

// Apply merges overlay semantics into a parsed inventory and produces the
// subject of acceptance.
func (o *Overlay) Apply(inventory *Inventory) (*Subject, error) {
	digest, err := o.contentDigest()
	if err != nil {
		return nil, err
	}
	subject := Subject{
		Name:      o.Subject.Name,
		Version:   o.Subject.Version,
		ProductID: o.Subject.ProductID,
		Release:   o.Subject.Release,
		Pins:      append([]Pin(nil), o.Pins...),
		Approvals: append([]Approval(nil), o.Approvals...),
	}
	components := []Component{}
	if inventory != nil {
		components = append(components, inventory.Components...)
		if subject.Name == "" {
			subject.Name = inventory.Name
		}
		if subject.Version == "" {
			subject.Version = inventory.Version
		}
		subject.BOMDigest = inventory.Digest
		subject.SourceDigest = inventory.SourceDigest
		subject.Pins = append(subject.Pins, inventory.Pins...)
	}
	for index := range components {
		for _, entry := range o.Components {
			if !overlayMatches(entry, components[index]) {
				continue
			}
			mergeComponent(&components[index], entry)
		}
	}
	for _, entry := range o.Components {
		if entry.Match != "" || !hasComponent(components, entry.BOMRef) {
			continue
		}
		// An overlay entry with no BOM counterpart is a declared blind spot: keep
		// it visible as a component so claims still compile against it.
		components = append(components, Component{
			BOMRef:           entry.BOMRef,
			Name:             entry.BOMRef,
			Type:             "declared",
			TrustZone:        entry.TrustZone,
			EgressClass:      entry.EgressClass,
			ApprovalRequired: entry.ApprovalRequired != nil && *entry.ApprovalRequired,
			Criticality:      entry.Criticality,
			Endpoint:         entry.Endpoint,
			Properties:       entry.Properties,
		})
	}
	for index := range components {
		for _, pin := range subject.Pins {
			if pin.Ref != "" && pin.Ref == components[index].BOMRef && pin.Kind == "artifact" {
				if components[index].Properties == nil {
					components[index].Properties = map[string]string{}
				}
				components[index].Properties["digest"] = pin.Digest
			}
		}
	}
	sort.Slice(components, func(i, j int) bool { return components[i].BOMRef < components[j].BOMRef })
	subject.Components = dedupeComponents(components)
	subject.Pins = dedupePins(subject.Pins)
	subject.OverlayDigest = digest
	return &subject, nil
}

func dedupeComponents(components []Component) []Component {
	seen := map[string]struct{}{}
	out := make([]Component, 0, len(components))
	for _, component := range components {
		if _, duplicate := seen[component.BOMRef]; duplicate {
			continue
		}
		seen[component.BOMRef] = struct{}{}
		out = append(out, component)
	}
	return out
}

func dedupePins(pins []Pin) []Pin {
	seen := map[string]struct{}{}
	out := make([]Pin, 0, len(pins))
	for _, pin := range pins {
		key := pin.Kind + "|" + pin.Ref + "|" + pin.Digest
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, pin)
	}
	return out
}

func hasComponent(components []Component, ref string) bool {
	for _, component := range components {
		if component.BOMRef == ref {
			return true
		}
	}
	return false
}

func overlayMatches(entry OverlayComponent, component Component) bool {
	if entry.BOMRef != "" && strings.EqualFold(entry.BOMRef, component.BOMRef) {
		return true
	}
	if entry.Match == "" {
		return false
	}
	ok, err := filepath.Match(strings.ToLower(entry.Match), strings.ToLower(component.Name))
	if err != nil {
		return false
	}
	if ok {
		return true
	}
	ok, err = filepath.Match(strings.ToLower(entry.Match), strings.ToLower(component.BOMRef))
	return err == nil && ok
}

func mergeComponent(target *Component, entry OverlayComponent) {
	if entry.TrustZone != "" {
		target.TrustZone = entry.TrustZone
	}
	if entry.EgressClass != "" {
		target.EgressClass = entry.EgressClass
	}
	if entry.ApprovalRequired != nil {
		target.ApprovalRequired = *entry.ApprovalRequired
	}
	if entry.Criticality != "" {
		target.Criticality = entry.Criticality
	}
	if entry.Endpoint != "" {
		target.Endpoint = entry.Endpoint
	}
	if len(entry.Properties) > 0 {
		if target.Properties == nil {
			target.Properties = map[string]string{}
		}
		for key, value := range entry.Properties {
			target.Properties[key] = value
		}
	}
}

// TrustFor returns the declared trust level for a producer name.
func (o *Overlay) TrustFor(producer string) (string, string, bool) {
	if o == nil {
		return evidence.TrustThird, "", false
	}
	for _, entry := range o.Producers {
		if strings.EqualFold(entry.Name, producer) {
			trust := entry.Trust
			if trust == "" {
				trust = evidence.TrustSecond
			}
			return trust, entry.AttestedBy, true
		}
	}
	return evidence.TrustThird, "", false
}

// OptionsForOverlay turns the overlay's producer table into evidence import
// options. Listing producers is an explicit statement about who to believe, so
// once an overlay declares any producer, an unlisted producer is treated as
// third-party and can never reach "verified" on this machine.
func OptionsForOverlay(overlay *Overlay) EvidenceOptions {
	if overlay == nil || len(overlay.Producers) == 0 {
		return EvidenceOptions{}
	}
	trust := make(map[string]string, len(overlay.Producers))
	for _, entry := range overlay.Producers {
		name := strings.ToLower(strings.TrimSpace(entry.Name))
		if name == "" {
			continue
		}
		level := entry.Trust
		if level == "" {
			level = evidence.TrustSecond
		}
		trust[name] = level
	}
	return EvidenceOptions{TrustFor: trust, DefaultTrust: evidence.TrustThird}
}

// LoadPolicy reads a release policy written as YAML or JSON.
func LoadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var policy Policy
	trimmed := strings.TrimSpace(string(data))
	switch {
	case strings.HasPrefix(trimmed, "{"):
		if err := parseJSON(data, &policy, path); err != nil {
			return nil, err
		}
		if policy.Schema == "" {
			policy.Schema = PolicySchema
		}
	default:
		if err := yaml.Unmarshal(data, &policy); err != nil {
			return nil, fmt.Errorf("%s: parse policy: %w", path, err)
		}
	}
	policy.Normalize()
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	return &policy, nil
}
