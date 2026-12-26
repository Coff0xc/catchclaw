// Package reviewoci binds an already permitted synthetic review copy to
// one local OCI image manifest. It never follows a tag or remote URL.
package reviewoci

import (
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/disclosure"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"strings"
	"time"
)

const (
	BindingSchema = "catchclaw.oci-review-binding/v1"
	ResultSchema  = "catchclaw.oci-review/v1"
	ImageManifest = "application/vnd.oci.image.manifest.v1+json"
	OriginalType  = "application/vnd.catchclaw.review-copy.original.v1"
	SummaryType   = "application/vnd.catchclaw.review-copy.summary.v1"
	imageIndex    = "application/vnd.oci.image.index.v1+json"
	imageConfig   = "application/vnd.oci.image.config.v1+json"
	empty         = "application/vnd.oci.empty.v1+json"
	maxManifest   = 256 << 10
	maxIndex      = 1 << 20
)

type Descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

func hash(value string) bool { return evidence.IsHash(value) && strings.TrimSpace(value) == value }

func (d Descriptor) valid(media string, limit int64) bool {
	return d.MediaType == media && hash(d.Digest) && d.Size > 0 && d.Size <= limit
}

func describe(media string, data []byte) Descriptor {
	return Descriptor{MediaType: media, Digest: evidence.HashBytes(data), Size: int64(len(data))}
}

// Pair is a proposal until an independent receiver approves the exact
// object and attachment descriptors, copy bytes and copy grant together.
type Pair struct {
	Subject      Descriptor `json:"subject"`
	Artifact     Descriptor `json:"artifact"`
	ArtifactType string     `json:"artifactType"`
	GrantDigest  string     `json:"grant_digest"`
	CopyDigest   string     `json:"copy_digest"`
}

type Binding struct {
	Schema     string    `json:"schema"`
	Status     string    `json:"status"`
	Mode       string    `json:"mode"`
	Pair       Pair      `json:"pair"`
	ValidFrom  time.Time `json:"valid_from"`
	ValidUntil time.Time `json:"valid_until"`
	RevokedAt  time.Time `json:"revoked_at,omitzero"`
}

// The caller selects immutable identities independently of the store.
type Request struct {
	Layout, Subject, Artifact, Binding, Dir string
	Grant, Recipient, Operator, Origin      string
	Now                                     time.Time
}

type Proposal struct {
	Pair     Pair   `json:"pair"`
	Manifest string `json:"manifest_bytes"`
}

type Result struct {
	Schema   string    `json:"schema"`
	State    string    `json:"state"`
	Reason   string    `json:"reason"`
	Ceiling  string    `json:"ceiling"`
	Proposal *Proposal `json:"proposal,omitempty"`
}

func (r Result) ExitCode() int {
	switch r.State {
	case "reproduced":
		return 0
	case "delivery_only", "different", "proposed":
		return 2
	default:
		return 1
	}
}

func denied(reason string) Result {
	return Result{Schema: ResultSchema, State: "rejected", Reason: reason, Ceiling: "none"}
}

func (b Binding) status(req Request) string {
	p := b.Pair
	if b.Schema != BindingSchema || b.Mode != "synthetic" || b.Status != "approved" || b.ValidFrom.IsZero() || !b.ValidFrom.Before(b.ValidUntil) ||
		!p.Subject.valid(ImageManifest, maxManifest) || !p.Artifact.valid(ImageManifest, maxManifest) || p.Subject.Digest == p.Artifact.Digest ||
		!hash(p.GrantDigest) || !hash(p.CopyDigest) || (p.ArtifactType != OriginalType && p.ArtifactType != SummaryType) {
		return "binding_invalid"
	}
	if p.Subject.Digest != req.Subject || p.Artifact.Digest != req.Artifact {
		return "binding_mismatch"
	}
	if req.Now.Before(b.ValidFrom) || !req.Now.Before(b.ValidUntil) || !b.RevokedAt.IsZero() && !req.Now.Before(b.RevokedAt) {
		return "binding_inactive"
	}
	return ""
}

func artifactType(level string) string {
	if level == disclosure.Original {
		return OriginalType
	}
	if level == disclosure.Summary {
		return SummaryType
	}
	return ""
}

func (b Binding) grants(g disclosure.Grant) bool {
	digest, err := evidence.HashValue(g)
	return err == nil && digest == b.Pair.GrantDigest && b.Pair.CopyDigest == g.Expected &&
		b.Pair.ArtifactType == artifactType(g.Scope.Level) && !b.ValidFrom.Before(g.Scope.ValidFrom) &&
		!b.ValidUntil.After(g.Scope.ValidUntil) && (g.RevokedAt.IsZero() || !b.ValidUntil.After(g.RevokedAt))
}
