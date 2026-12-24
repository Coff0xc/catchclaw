package acceptance

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// These opt-in profiles add evidence needed for cross-export comparisons.
// ParseBOM and legacy evidence imports keep their existing output and digests.
const (
	MaxProfileBytes   = 2 << 20
	MaxProfileEntries = 256
)

var (
	spdxNamespace = regexp.MustCompile(`^https?://[A-Za-z0-9][A-Za-z0-9._:/-]{1,191}$`)
	profileLabel  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	profilePURL   = regexp.MustCompile(`^pkg:generic/([a-z0-9][a-z0-9._-]{0,62})/([a-z0-9][a-z0-9._-]{0,62})@([0-9]+(?:[.][0-9]+){0,3})$`)
	raw256        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	rawSHA1       = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

func decodeProfile(raw []byte, dst any) error {
	if len(raw) > MaxProfileBytes || !utf8.Valid(raw) || bytes.Count(raw, []byte("{")) > 8192 ||
		bytes.Count(raw, []byte("[")) > 4096 || bytes.Count(raw, []byte(",")) > 32768 {
		return errors.New("profile exceeds bounded UTF-8 JSON limits")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || !json.Valid(raw) {
		return errors.New("unsupported or malformed profile fields")
	}
	supplied, e1 := evidence.HashJSON(raw)
	typed, e2 := evidence.HashValue(dst)
	if e1 != nil || e2 != nil || supplied != typed {
		return errors.New("use one exact profile with no duplicate, folded or omitted fields")
	}
	return nil
}

// GenericRelease recognizes only literal generic package URLs with an
// explicit namespace, name and numeric release. It never resolves aliases.
func GenericRelease(purl string) (publisher, name, version string, ok bool) {
	if len(purl) > 200 {
		return "", "", "", false
	}
	match := profilePURL.FindStringSubmatch(purl)
	if len(match) != 4 || len(match[3]) > 32 {
		return "", "", "", false
	}
	return match[1], match[2], match[3], true
}

type Release struct {
	Ref     string `json:"ref"`
	PURL    string `json:"purl"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type PackageChecksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"checksumValue"`
}

type SPDXPackage struct {
	Release
	Checksums []PackageChecksum `json:"checksums"`
}

// Non-identity SPDX metadata is accepted only under named fields. None of
// this descriptive text, file data or relationship content is projected.
type spdxPackage23 struct {
	ID         string            `json:"SPDXID"`
	Name       string            `json:"name"`
	Version    string            `json:"versionInfo,omitempty"`
	Checksums  []PackageChecksum `json:"checksums,omitempty"`
	References []struct {
		Category string `json:"referenceCategory"`
		Type     string `json:"referenceType"`
		Locator  string `json:"referenceLocator"`
	} `json:"externalRefs,omitempty"`
	Copyright    string   `json:"copyrightText,omitempty"`
	Description  string   `json:"description,omitempty"`
	Location     string   `json:"downloadLocation"`
	Analyzed     *bool    `json:"filesAnalyzed,omitempty"`
	Homepage     string   `json:"homepage,omitempty"`
	License      string   `json:"licenseConcluded,omitempty"`
	Declared     string   `json:"licenseDeclared,omitempty"`
	LicenseInfo  []string `json:"licenseInfoFromFiles,omitempty"`
	Originator   string   `json:"originator,omitempty"`
	FileName     string   `json:"packageFileName,omitempty"`
	Verification *struct {
		Value string `json:"packageVerificationCodeValue"`
	} `json:"packageVerificationCode,omitempty"`
	Purpose  string   `json:"primaryPackagePurpose,omitempty"`
	Files    []string `json:"hasFiles,omitempty"`
	Supplier string   `json:"supplier,omitempty"`
	Summary  string   `json:"summary,omitempty"`
}

// ParseSPDX23 retains each declared SHA1 or SHA256 checksum. Only SHA256
// is eligible for matching a deployment. No digest is computed from a name.
func ParseSPDX23(raw []byte) ([]SPDXPackage, error) {
	var doc struct {
		ID      string `json:"SPDXID"`
		Version string `json:"spdxVersion"`
		Created struct {
			At             time.Time `json:"created"`
			Creators       []string  `json:"creators"`
			LicenseVersion string    `json:"licenseListVersion,omitempty"`
		} `json:"creationInfo"`
		Name      string          `json:"name"`
		License   string          `json:"dataLicense"`
		Describes []string        `json:"documentDescribes,omitempty"`
		Namespace string          `json:"documentNamespace"`
		Packages  []spdxPackage23 `json:"packages"`
		Files     []struct {
			ID           string            `json:"SPDXID"`
			Checksums    []PackageChecksum `json:"checksums"`
			Copyright    string            `json:"copyrightText,omitempty"`
			Contributors []string          `json:"fileContributors,omitempty"`
			Name         string            `json:"fileName"`
			Types        []string          `json:"fileTypes,omitempty"`
			Comments     string            `json:"licenseComments,omitempty"`
			License      string            `json:"licenseConcluded,omitempty"`
			Info         []string          `json:"licenseInfoInFiles,omitempty"`
			Notice       string            `json:"noticeText,omitempty"`
		} `json:"files,omitempty"`
		Relationships []struct {
			Name    string `json:"spdxElementId"`
			Type    string `json:"relationshipType"`
			Related string `json:"relatedSpdxElement"`
			Comment string `json:"comment"`
		} `json:"relationships,omitempty"`
	}
	if err := decodeProfile(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Version != "SPDX-2.3" {
		return nil, fmt.Errorf("%w: strict SPDX inventory supports SPDX-2.3 JSON", ErrUnsupported)
	}
	if doc.ID != "SPDXRef-DOCUMENT" || doc.License != "CC0-1.0" || !spdxNamespace.MatchString(doc.Namespace) || doc.Created.At.IsZero() || len(doc.Created.Creators) == 0 ||
		len(doc.Created.Creators) > 16 || len(doc.Files) > MaxProfileEntries || len(doc.Relationships) > MaxProfileEntries ||
		len(doc.Packages) == 0 || len(doc.Packages) > MaxProfileEntries {
		return nil, errors.New("invalid SPDX 2.3 document or package count")
	}
	inventory, err := ParseBOM(raw)
	if err != nil {
		return nil, errors.New("invalid SPDX package identity")
	}
	byID := map[string]Component{}
	for _, c := range inventory.Components {
		byID[c.BOMRef] = c
	}
	result := make([]SPDXPackage, 0, len(doc.Packages))
	for _, p := range doc.Packages {
		c := byID[p.ID]
		if c.Name != p.Name || !profileLabel.MatchString(p.ID) || !strings.HasPrefix(p.ID, "SPDXRef-") ||
			len(p.Name) > 128 || len(p.Version) > 128 || len(p.Checksums) > 2 || len(p.References) > 1 || p.Location == "" {
			return nil, errors.New("invalid SPDX package or unsupported checksum set")
		}
		if len(p.References) == 1 {
			x := p.References[0]
			if _, _, version, ok := GenericRelease(c.PURL); !ok || x.Type != "purl" || x.Category != "PACKAGE-MANAGER" ||
				p.Version != "" && version != p.Version {
				return nil, errors.New("SPDX package requires one consistent generic release")
			}
		}
		seen := map[string]bool{}
		for _, sum := range p.Checksums {
			valid := sum.Algorithm == "SHA256" && raw256.MatchString(sum.Value) ||
				sum.Algorithm == "SHA1" && rawSHA1.MatchString(sum.Value)
			if seen[sum.Algorithm] || !valid {
				return nil, errors.New("expected unique lowercase SHA1 or SHA256 checksums")
			}
			seen[sum.Algorithm] = true
		}
		result = append(result, SPDXPackage{Release: Release{Ref: p.ID, Name: c.Name, Version: c.Version, PURL: c.PURL, Digest: c.Properties["digest"]},
			Checksums: append([]PackageChecksum{}, p.Checksums...)})
	}
	return result, nil
}
