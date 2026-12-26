package profilereview

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

// Check returns no case-level information until all recipient and
// material checks have succeeded. A reproduced rejection is still a
// successful reproduction. This function does not run a release gate.
func Check(ctx context.Context, req Request) Result {
	return check(ctx, req, nil)
}

func check(ctx context.Context, req Request, supplied map[string][]byte) Result {
	dir, err := localPath(req.Dir)
	if err != nil {
		return reject("directory_invalid")
	}
	raw, err := external(req.Policy, dir, maxNotes)
	var policy Policy
	if err != nil || !document(raw, &policy) {
		return reject("policy_invalid")
	}
	if reason := policy.status(req.Now); reason != "" {
		return reject(reason)
	}
	key, err := external(req.Trust, dir, maxKey)
	if err != nil {
		return reject("trust_unavailable")
	}
	trusted, err := attestation.ParsePublicPEM(key)
	if err != nil || trusted.KeyID != policy.KeyID || trusted.Principal != policy.Principal {
		return reject("wrong_key")
	}

	root, err := openDirectory(dir)
	if err != nil {
		return reject("directory_invalid")
	}
	defer root.Close()
	var files map[string][]byte
	if supplied == nil {
		files, err = contents(root)
	} else {
		files, err = snapshot(supplied)
	}
	if err != nil {
		return reject("directory_invalid")
	}
	if files[profileName] == nil {
		return reject("profile_unavailable")
	}
	p, err := signedProfile(files[profileName])
	if err != nil {
		return reject("invalid_profile")
	}
	verification, err := attestation.VerifyProfile(p, *trusted)
	if err != nil || !verification.Valid || !verification.Trusted || verification.SelfSigned || verification.KeyID != policy.KeyID {
		return reject("wrong_key")
	}
	if p.ProfileID != policy.ProfileID || p.PlanID != policy.PlanID || p.Subject.ProductID != policy.ProductID || p.Subject.Name != policy.SubjectName {
		return reject("wrong_scope")
	}
	at, err := time.Parse(time.RFC3339Nano, p.GeneratedAt)
	if err != nil || at.After(req.Now) {
		return reject("invalid_time")
	}
	if files[manifestName] == nil {
		return partial("manifest_unavailable")
	}
	var m manifest
	if evidence.HashBytes(files[manifestName]) != policy.ManifestDigest || !document(files[manifestName], &m) || !m.valid() {
		return reject("invalid_manifest")
	}
	if evidence.HashBytes(files[profileName]) != m.Profile {
		return reject("invalid_profile")
	}
	if data := files[bundleName]; data != nil && evidence.HashBytes(data) != m.Bundle {
		return reject("evidence_mismatch")
	}
	if data := files[semanticName]; data != nil && (m.Semantics == "" || evidence.HashBytes(data) != m.Semantics) {
		return reject("snapshot_mismatch")
	}

	if req.Plan == "" {
		return partial("plan_unavailable")
	}
	raw, err = external(req.Plan, dir, maxProfile)
	if errors.Is(err, os.ErrNotExist) {
		return partial("plan_unavailable")
	}
	if err != nil {
		return reject("plan_mismatch")
	}
	plan, err := matchingPlan(raw, p)
	if err != nil {
		return reject("plan_mismatch")
	}
	if files[bundleName] == nil {
		return partial("evidence_unavailable")
	}
	b, err := matchingBundle(files[bundleName], p)
	if err != nil {
		return reject("evidence_mismatch")
	}
	var before *acceptance.SemanticSnapshot
	if m.Semantics != "" {
		if files[semanticName] == nil {
			return partial("snapshot_unavailable")
		}
		before, err = matchingSnapshot(files[semanticName], p)
		if err != nil {
			return reject("snapshot_mismatch")
		}
	}
	if reason := mappingStatus(b, policy.PromptfooMapDigest); reason != "" {
		if reason == "map_unavailable" {
			return partial(reason)
		}
		return reject(reason)
	}
	if policy.ReviewerVersion != buildinfo.Version || p.Tool.Name != "catchclaw" || p.Tool.Version != policy.PublisherVersion || p.Tool.Version != buildinfo.Version {
		return partial("version_unsupported")
	}
	if len(p.Challenges) > 0 || len(p.Drift) > 0 {
		return partial("gate_material")
	}
	registry := verifier.NewRegistry()
	for _, c := range plan.Claims {
		for _, spec := range c.Verifiers {
			if _, err := registry.Build(spec); err != nil {
				return partial("verifier_unavailable")
			}
		}
	}
	if ctx.Err() != nil {
		return partial("interrupted")
	}
	// Approval expiry belongs to the signed run's time. The operator's
	// present-day grant was checked independently using req.Now above.
	opts := acceptance.Options{Now: at, TrialBudget: p.TrialBudget, Seed: p.Seed}
	replay, snapshot, err := acceptance.BuildProfileWithSemantics(ctx, plan, b, registry, opts, p.Tool)
	if ctx.Err() != nil {
		return partial("interrupted")
	}
	if err != nil || replay.CheckIntegrity() != nil {
		return reject("replay_invalid")
	}
	return compare(p, replay, before, snapshot)
}

// A valid producer archive cannot grant itself its control mapping.
// The acceptance engine then rechecks every bound observation against
// this map and its pinned reduced projection.
func mappingStatus(b *evidence.Bundle, pin string) string {
	found := false
	used := false
	for _, item := range b.Items {
		switch item.Attributes["mode"] {
		case "promptfoo-assertion":
			used = true
		case "promptfoo-map":
			if found || item.Payload == nil {
				return "map_mismatch"
			}
			found = true
			var record struct {
				Map json.RawMessage `json:"map"`
			}
			var spec struct {
				ObservationsDigest string `json:"observations_digest"`
			}
			if json.Unmarshal(item.Payload.Inline, &record) != nil || json.Unmarshal(record.Map, &spec) != nil {
				return "map_mismatch"
			}
			digest, err := evidence.HashJSON(record.Map)
			if err != nil || digest != item.Attributes["map_digest"] || pin != "" && digest != pin {
				return "map_mismatch"
			}
			if !evidence.IsHash(spec.ObservationsDigest) {
				return "map_unavailable"
			}
		}
	}
	if used != found || pin != "" && !found {
		return "map_mismatch"
	}
	if found && pin == "" {
		return "map_unavailable"
	}
	return ""
}
