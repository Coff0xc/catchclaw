package portable

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// This deliberately narrow profile reads a flat component list and its
// direct dependency graph. Components absent from the graph remain opaque.
type bom struct {
	Format      string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Serial      string `json:"serialNumber"`
	Version     int    `json:"version"`
	Metadata    struct {
		Timestamp  time.Time  `json:"timestamp"`
		Properties []property `json:"properties"`
	} `json:"metadata"`
	Components   []component   `json:"components"`
	Dependencies *[]dependency `json:"dependencies,omitempty"`
}

type component struct {
	Type        string      `json:"type"`
	Ref         string      `json:"bom-ref"`
	Name        string      `json:"name"`
	Version     *string     `json:"version,omitempty"`
	Description *string     `json:"description,omitempty"`
	Properties  *[]property `json:"properties,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

var (
	serialPattern = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// Withhold arbitrary version labels. An unsupported label never becomes
	// a known release solely because a component can be mapped.
	releasePattern = regexp.MustCompile(`^[rv]?[0-9]{1,8}(\.[0-9]{1,8}){0,4}$`)
)

func (p *projection) inventory(ex Export) error {
	var doc bom
	if !strict(ex.Data, &doc) || doc.Format != "CycloneDX" || doc.SpecVersion != "1.6" || !serialPattern.MatchString(doc.Serial) ||
		doc.Version < 1 || len(doc.Components) == 0 || len(doc.Components) > 4096 {
		return fmt.Errorf("invalid CycloneDX 1.6 inventory profile")
	}
	labels, err := selectFields(doc.Metadata.Properties, tenant, region, environment, dataClass)
	if err != nil || !labels.scoped(p.report.Scope) {
		return fmt.Errorf("BOM metadata requires the selected synthetic scope")
	}
	edition := fmt.Sprintf("%s/%d", doc.Serial, doc.Version)
	content := evidence.HashBytes(ex.Data)
	if other, ok := p.editions[edition]; ok && content != other {
		return fmt.Errorf("conflicting BOM revision")
	}
	p.editions[edition] = content
	at := doc.Metadata.Timestamp.UTC()
	components := map[string]catalog.Endpoint{}
	for i, item := range doc.Components {
		if _, dup := components[item.Ref]; dup || strings.HasPrefix(item.Ref, "urn:cdx:") || strings.TrimSpace(item.Name) == "" ||
			!slices.Contains([]string{"application", "framework", "library", "container", "platform", "machine-learning-model", "data"}, item.Type) {
			return fmt.Errorf("components[%d] requires a supported type, name and unique local reference", i)
		}
		var props []property
		if item.Properties != nil {
			props = *item.Properties
		}
		labels, err := selectFields(props, "catchclaw.source_id", "catchclaw.binding_id")
		if err != nil {
			return fmt.Errorf("components[%d]: %w", i, err)
		}
		endpoint, err := labels.endpoint("catchclaw.", item.Ref)
		if err != nil {
			return fmt.Errorf("components[%d]: %w", i, err)
		}
		components[item.Ref] = endpoint
		c := claim{level: "inventory", kind: item.Type, from: endpoint, start: at}
		if item.Version != nil && releasePattern.MatchString(*item.Version) {
			c.version = *item.Version
		}
		if err := p.add(ex, edition+"/"+item.Ref, fmt.Sprintf("/components/%d", i), c); err != nil {
			return err
		}
	}
	if doc.Dependencies == nil {
		return nil
	}
	seen := map[string]bool{}
	for i, row := range *doc.Dependencies {
		from, ok := components[row.Ref]
		if !ok || seen[row.Ref] || row.DependsOn == nil {
			return fmt.Errorf("dependencies[%d] requires a unique declared source and array", i)
		}
		seen[row.Ref] = true
		targets := map[string]bool{}
		for j, ref := range row.DependsOn {
			to, ok := components[ref]
			if !ok || targets[ref] || ref == row.Ref {
				return fmt.Errorf("dependencies[%d] requires distinct declared targets", i)
			}
			targets[ref] = true
			c := claim{level: "potential", kind: "depends_on", from: from, to: to, start: at}
			path := fmt.Sprintf("/dependencies/%d/dependsOn/%d", i, j)
			if err := p.add(ex, edition+"/"+row.Ref+"/"+ref, path, c); err != nil {
				return err
			}
		}
	}
	return nil
}
