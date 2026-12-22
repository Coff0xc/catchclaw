package acceptance_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
)

func TestBOMInventoryFormats(t *testing.T) {
	examples, _ := loadAcceptanceExamples(t)
	for _, test := range []struct {
		file, format, version string
	}{
		{"bom.cdx.json", acceptance.FormatCycloneDX, "1.5"},
		{"bom.spdx.json", acceptance.FormatSPDX, "SPDX-2.3"},
	} {
		t.Run(test.file, func(t *testing.T) {
			got, err := acceptance.LoadBOM(filepath.Join(examples, test.file))
			if err != nil {
				t.Fatal(err)
			}
			if got.Format != test.format || got.SpecVersion != test.version || len(got.Components) == 0 || got.SourceDigest == "" || got.Digest == "" {
				t.Fatalf("unexpected inventory: %+v", got)
			}
			if test.format == acceptance.FormatSPDX {
				component := got.Components[0]
				if got.Version != "1.2.0" || component.BOMRef != "SPDXRef-CRM" || component.Supplier != "Example Engineering" ||
					component.PURL != "pkg:generic/crm-connector@1.2.0" || component.Type != "application" {
					t.Fatalf("SPDX mapping = %+v", component)
				}
				if len(got.Pins) != 1 || got.Pins[0].Ref != component.BOMRef || got.Pins[0].Digest != component.Properties["digest"] {
					t.Fatalf("SPDX digest pins = %+v", got.Pins)
				}
			}
		})
	}
}

func TestLegacySPDXSpelling(t *testing.T) {
	examples, _ := loadAcceptanceExamples(t)
	raw, err := os.ReadFile(filepath.Join(examples, "bom.spdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	standard, err := acceptance.ParseBOM(raw)
	if err != nil {
		t.Fatal(err)
	}
	legacy := strings.Replace(string(raw), "SPDX-2.3", "SPDX_2.3", 1)
	legacy = strings.Replace(legacy, "referenceLocator", "locator", 1)
	got, err := acceptance.ParseBOM([]byte(legacy))
	if err != nil {
		t.Fatal(err)
	}
	if got.SpecVersion != "SPDX_2.3" || !reflect.DeepEqual(got.Components, standard.Components) {
		t.Fatalf("legacy SPDX mapping = %+v", got)
	}
}

func TestBOMVersionAndShapeDiagnostics(t *testing.T) {
	for _, test := range []struct {
		name, body, detail string
		unsupported        bool
	}{
		{"SPDX", `{"spdxVersion":"SPDX-3.0"}`, `SPDX spdxVersion "SPDX-3.0"`, true},
		{"CycloneDX", `{"bomFormat":"CycloneDX","specVersion":"2.0"}`, `CycloneDX specVersion "2.0"`, true},
		{"SPDX missing package ID", `{"spdxVersion":"SPDX-2.3","name":"test","packages":[{"name":"package"}]}`, "requires SPDXID and name", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := acceptance.ParseBOM([]byte(test.body))
			if err == nil || !strings.Contains(err.Error(), test.detail) || errors.Is(err, acceptance.ErrUnsupported) != test.unsupported {
				t.Fatalf("error = %v, want %s", err, test.detail)
			}
		})
	}
}
