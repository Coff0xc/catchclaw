package acceptance

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	StatementV1       = "https://in-toto.io/Statement/v1"
	BuildProvenanceV1 = "https://slsa.dev/provenance/v1"
	VEXContext02      = "https://openvex.dev/ns/v0.2.0"
)

var profileURI = regexp.MustCompile(`^(?:urn:[a-z0-9-]+:|https://)[A-Za-z0-9][A-Za-z0-9._:/-]{1,191}$`)

type StatementSubject struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

type StatementProjection struct {
	PredicateType string             `json:"predicate_type"`
	Subjects      []StatementSubject `json:"subjects"`
	// RawPredicate is retained by the caller for unsupported predicates.
	// It is deliberately excluded from the projected evidence view.
	RawPredicate json.RawMessage    `json:"-"`
	Builder      string             `json:"builder,omitempty"`
	BuildType    string             `json:"build_type,omitempty"`
	Target       string             `json:"target,omitempty"`
	Materials    []StatementSubject `json:"materials,omitempty"`
}

type buildV1 struct {
	Definition struct {
		Type       string `json:"buildType"`
		Parameters struct {
			Target string `json:"target"`
		} `json:"externalParameters"`
		Dependencies []struct {
			URI    string `json:"uri"`
			Digest struct {
				SHA256 string `json:"sha256"`
			} `json:"digest"`
		} `json:"resolvedDependencies"`
	} `json:"buildDefinition"`
	Run struct {
		Builder struct {
			ID string `json:"id"`
		} `json:"builder"`
	} `json:"runDetails"`
}

// ParseStatementV1 separates every subject. Only the explicit SLSA build
// predicate is interpreted. No statement supplies its own trust decision.
func ParseStatementV1(raw []byte) (StatementProjection, error) {
	var doc struct {
		Type          string          `json:"_type"`
		PredicateType string          `json:"predicateType"`
		Subjects      []subjectEntry  `json:"subject"`
		Predicate     json.RawMessage `json:"predicate"`
	}
	if err := decodeProfile(raw, &doc); err != nil {
		return StatementProjection{}, err
	}
	if doc.Type != StatementV1 || !profileURI.MatchString(doc.PredicateType) || len(doc.Subjects) == 0 ||
		len(doc.Subjects) > MaxProfileEntries || len(doc.Predicate) == 0 || len(doc.Predicate) > 128<<10 || doc.Predicate[0] != '{' {
		return StatementProjection{}, errors.New("expected an in-toto v1 statement with SHA256 subjects")
	}
	out := StatementProjection{PredicateType: doc.PredicateType, RawPredicate: bytes.Clone(doc.Predicate)}
	for _, subject := range doc.Subjects {
		if !profileLabel.MatchString(subject.Name) || len(subject.Digest) != 1 || !raw256.MatchString(subject.Digest["sha256"]) {
			return StatementProjection{}, errors.New("expected a named statement subject with one SHA256 digest")
		}
		out.Subjects = append(out.Subjects, StatementSubject{Name: subject.Name, Digest: evidence.NormalizeDigest(subject.Digest["sha256"])})
	}
	if doc.PredicateType != BuildProvenanceV1 {
		return out, nil
	}
	var b buildV1
	if err := decodeProfile(doc.Predicate, &b); err != nil {
		return StatementProjection{}, err
	}
	if !profileURI.MatchString(b.Run.Builder.ID) || !profileURI.MatchString(b.Definition.Type) ||
		!profileLabel.MatchString(b.Definition.Parameters.Target) || len(b.Definition.Dependencies) > MaxProfileEntries ||
		b.Definition.Dependencies == nil {
		return StatementProjection{}, errors.New("expected a bounded build predicate and explicit material list")
	}
	out.Builder, out.BuildType, out.Target = b.Run.Builder.ID, b.Definition.Type, b.Definition.Parameters.Target
	for _, m := range b.Definition.Dependencies {
		if !profileURI.MatchString(m.URI) || !raw256.MatchString(m.Digest.SHA256) {
			return StatementProjection{}, errors.New("malformed build material")
		}
		out.Materials = append(out.Materials, StatementSubject{Name: m.URI, Digest: evidence.NormalizeDigest(m.Digest.SHA256)})
	}
	return out, nil
}

type ProductStatement struct {
	Advisory string `json:"advisory"`
	PURL     string `json:"purl"`
	Status   string `json:"status"`
	Basis    string `json:"basis,omitempty"`
}

type VEXProjection struct {
	ID        string             `json:"id"`
	Version   int                `json:"version"`
	Author    string             `json:"author"`
	Timestamp time.Time          `json:"timestamp"`
	Products  []ProductStatement `json:"products"`
}

type vexStatement struct {
	Vulnerability struct {
		Name string `json:"name"`
	} `json:"vulnerability"`
	Products []struct {
		ID string `json:"@id"`
	} `json:"products"`
	Status        string `json:"status"`
	Justification string `json:"justification,omitempty"`
	Impact        string `json:"impact_statement,omitempty"`
	Action        string `json:"action_statement,omitempty"`
}

func (s vexStatement) basis() (string, bool) {
	switch s.Status {
	case "fixed", "under_investigation":
		return "", s.Justification == "" && s.Impact == "" && s.Action == ""
	case "affected":
		return s.Action, profileLabel.MatchString(s.Action) && s.Justification == "" && s.Impact == ""
	case "not_affected":
		if s.Action != "" {
			return "", false
		}
		if s.Impact != "" {
			return s.Impact, s.Justification == "" && profileLabel.MatchString(s.Impact)
		}
		return s.Justification, slices.Contains([]string{"component_not_present", "vulnerable_code_not_present",
			"vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary",
			"inline_mitigations_already_exist"}, s.Justification)
	}
	return "", false
}

// ParseOpenVEX02 expands the complete product list, including conflicting
// assertions. A vendor status is external evidence only.
func ParseOpenVEX02(raw []byte) (VEXProjection, error) {
	var doc struct {
		Context    string         `json:"@context"`
		ID         string         `json:"@id"`
		Author     string         `json:"author"`
		Timestamp  time.Time      `json:"timestamp"`
		Version    int            `json:"version"`
		Statements []vexStatement `json:"statements"`
	}
	if err := decodeProfile(raw, &doc); err != nil {
		return VEXProjection{}, err
	}
	if doc.Context != VEXContext02 || !profileURI.MatchString(doc.ID) || !profileLabel.MatchString(doc.Author) ||
		doc.Timestamp.IsZero() || doc.Timestamp.Location() != time.UTC || doc.Version < 1 ||
		len(doc.Statements) == 0 || len(doc.Statements) > MaxProfileEntries {
		return VEXProjection{}, errors.New("expected a bounded, versioned OpenVEX 0.2.0 document")
	}
	out := VEXProjection{ID: doc.ID, Version: doc.Version, Author: doc.Author, Timestamp: doc.Timestamp}
	for _, s := range doc.Statements {
		basis, valid := s.basis()
		if !valid || !profileLabel.MatchString(s.Vulnerability.Name) || len(s.Products) == 0 ||
			len(s.Products)+len(out.Products) > MaxProfileEntries {
			return VEXProjection{}, errors.New("invalid statement, justification, action or product count")
		}
		for _, product := range s.Products {
			if _, _, _, ok := GenericRelease(product.ID); !ok {
				return VEXProjection{}, errors.New("expected a versioned generic product identifier")
			}
			out.Products = append(out.Products, ProductStatement{Advisory: s.Vulnerability.Name, PURL: product.ID, Status: s.Status, Basis: basis})
		}
	}
	slices.SortFunc(out.Products, func(a, b ProductStatement) int {
		return strings.Compare(a.Advisory+"/"+a.PURL+"/"+a.Status+"/"+a.Basis, b.Advisory+"/"+b.PURL+"/"+b.Status+"/"+b.Basis)
	})
	return out, nil
}
