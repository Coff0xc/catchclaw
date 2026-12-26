package disclosure

import (
	"context"
	"path/filepath"
	"reflect"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Prepare computes only a proposed copy digest. It cannot write a copy
// or produce a grant. Approval is a separate, trusted operator action.
func Prepare(ctx context.Context, r Request) Result { return review(ctx, r, "prepare") }

// Create writes a new copy only after reproducing the original review
// and matching the receiver, scope and exact independently approved bytes.
func Create(ctx context.Context, r Request) Result { return review(ctx, r, "create") }

// Check verifies the delivery. Only an original can invoke a new replay.
func Check(ctx context.Context, r Request) Result { return review(ctx, r, "check") }

func permission(req Request, dir, operation string) (Grant, string) {
	var g Grant
	if operation == "prepare" {
		if req.Grant != "" || !control(req.Scope, dir, &g.Scope) {
			return Grant{}, "invalid_scope"
		}
	} else {
		if req.Scope != "" || !control(req.Grant, dir, &g) || g.Schema != GrantSchema || g.Status != "approved" || !evidence.IsHash(g.Expected) {
			return Grant{}, "invalid_grant"
		}
		if !g.RevokedAt.IsZero() && !req.Now.Before(g.RevokedAt) {
			return Grant{}, "revoked"
		}
	}
	var dst Recipient
	if !control(req.Recipient, dir, &dst) {
		return Grant{}, "wrong_recipient"
	}
	return g, g.Scope.validate(req.Now, dst)
}

func verified(ctx context.Context, req Request, s Scope, ref string, supplied files) (files, string, string) {
	var origin Origin
	if !control(req.Origin, req.Dir, &origin) || origin.Schema != OriginSchema || origin.Tenant != s.Tenant ||
		origin.Region != s.Region || origin.Purpose != s.Purpose || origin.Manifest != s.Manifest || origin.Policy != s.Policy {
		return nil, "", "source_mismatch"
	}
	operator, err := local(req.Operator)
	if err != nil || inside(req.Dir, operator) {
		return nil, "", "invalid_operator"
	}
	policy := filepath.Join(operator, "policy.json")
	var p profilereview.Policy
	if !control(policy, req.Dir, &p) {
		return nil, "", "invalid_operator"
	}
	digest, err := evidence.HashValue(p)
	if err != nil || digest != s.Policy || p.ManifestDigest != s.Manifest ||
		s.ValidFrom.Before(p.ValidFrom) || s.ValidUntil.After(p.ValidUntil) ||
		!p.RevokedAt.IsZero() && s.ValidUntil.After(p.RevokedAt) {
		return nil, "", "source_mismatch"
	}
	replay := supplied.replay(ctx, profilereview.Request{Dir: req.Dir, Policy: policy, Plan: filepath.Join(operator, "plan.json"),
		Trust: filepath.Join(operator, "trust.pem"), Now: req.Now})
	if ctx.Err() != nil {
		return nil, "", "interrupted"
	}
	if replay.ProfileID != p.ProfileID || (replay.State != profilereview.Reproduced && replay.State != profilereview.Different) {
		return nil, "", "source_unverified"
	}
	var output files
	if s.Level == Original {
		output, err = supplied.original(req.Dir, s)
	} else {
		output, err = project(ref, replay)
	}
	if err != nil {
		return nil, "", "source_mismatch"
	}
	var current profilereview.Policy
	var location Origin
	if !control(policy, req.Dir, &current) || !reflect.DeepEqual(current, p) || !control(req.Origin, req.Dir, &location) || location != origin {
		return nil, "", "source_mismatch"
	}
	return output, replay.State, ""
}

func review(ctx context.Context, req Request, operation string) Result {
	return reviewFrom(ctx, req, operation, nil)
}

func reviewFrom(ctx context.Context, req Request, operation string, load Loader) Result {
	started := time.Now()
	if (operation == "create") != (req.Out != "") {
		return denied("usage")
	}
	dir, err := local(req.Dir)
	if err != nil {
		return denied("invalid_directory")
	}
	req.Dir = dir
	grant, why := permission(req, dir, operation)
	if why != "" {
		return denied(why)
	}
	if ctx.Err() != nil {
		return denied("interrupted")
	}
	scope := grant.Scope
	ref, err := evidence.HashValue(scope)
	if err != nil {
		return denied("invalid_scope")
	}
	var supplied files
	if load != nil {
		supplied, err = authorizedFiles(ctx, dir, grant, ref, load)
		if err != nil {
			return denied("copy_mismatch")
		}
	}
	var payload files
	var state string
	if operation == "check" && scope.Level == Summary {
		if req.Operator != "" || req.Origin != "" {
			return denied("usage")
		}
		payload, err = supplied.read(dir, []string{"summary.json"})
		if err != nil || !validSummary(ref, payload["summary.json"]) {
			return denied("copy_mismatch")
		}
		state = "delivery_only"
	} else {
		payload, state, why = verified(ctx, req, scope, ref, supplied)
		if why != "" {
			return denied(why)
		}
	}
	digest, err := payload.digest(ref)
	if err != nil {
		return denied("copy_mismatch")
	}
	if ctx.Err() != nil {
		return denied("interrupted")
	}
	// Re-read approval immediately before publishing. A long source
	// replay cannot extend a time window or outlive a revocation.
	req.Now = req.Now.Add(time.Since(started))
	finalGrant, why := permission(req, dir, operation)
	if why != "" {
		return denied(why)
	}
	if !reflect.DeepEqual(grant, finalGrant) {
		return denied("invalid_grant")
	}
	out := Result{Schema: ResultSchema, Digest: digest}
	if operation == "prepare" {
		out.State, out.Reason = "prepared", "approval_required"
		return out
	}
	if digest != grant.Expected {
		return denied("copy_mismatch")
	}
	if operation == "create" {
		dst, err := local(req.Out)
		operator, opErr := local(req.Operator)
		if err != nil || opErr != nil || inside(dir, dst) || inside(operator, dst) {
			return denied("output_unavailable")
		}
		if why = publish(ctx, dst, payload, writeMember); why != "" {
			return denied(why)
		}
		out.State, out.Reason = "created", "created_"+scope.Level
		return out
	}
	out.State, out.Reason = state, state
	return out
}
