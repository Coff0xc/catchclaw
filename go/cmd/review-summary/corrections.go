package main

import (
	"errors"
	"flag"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/reviewsummary"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/challenge"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const correctionUsage = `
Strict correction review additionally uses --baseline-bundle FILE and --challenge FILE.
  --prepare-review NEW_DRAFT
  --confirm-review DRAFT --correction-trust PUBLIC.pem --review-key PRIVATE.pem --review-out NEW_REVIEW
  --challenge-review REVIEW --correction-trust PUBLIC.pem
The exit code always describes the gate. A reviewed correction still requires a release decision.`

type corrections struct {
	baselineBundle, draft, confirm, privateKey, output string
	reviews, pins                                      list
}

func (c *corrections) register(f *flag.FlagSet) {
	f.StringVar(&c.baselineBundle, "baseline-bundle", "", "normalized original evidence")
	f.StringVar(&c.draft, "prepare-review", "", "new unsigned correction draft")
	f.StringVar(&c.confirm, "confirm-review", "", "previously reviewed draft to confirm")
	f.StringVar(&c.privateKey, "review-key", "", "private correction reviewer key")
	f.StringVar(&c.output, "review-out", "", "new signed review")
	f.Var(&c.reviews, "challenge-review", "signed correction review, repeatable")
	f.Var(&c.pins, "correction-trust", "independently pinned reviewer public key, repeatable")
}

func (c corrections) active() bool {
	return c.baselineBundle != "" || c.draft != "" || c.confirm != "" || c.privateKey != "" || c.output != "" || len(c.reviews)+len(c.pins) != 0
}

func (c corrections) validate(strict bool, count int) error {
	if !c.active() {
		return nil
	}
	signing := c.privateKey != "" || c.output != "" || c.confirm != ""
	if !strict || count == 0 || len(c.pins) > reviewsummary.MaxKeys ||
		(signing || c.draft != "") && (count != 1 || len(c.reviews) != 0 || c.baselineBundle == "") ||
		signing && (c.privateKey == "" || c.output == "" || c.confirm == "" || c.draft != "" || len(c.pins) != 1) {
		return errors.New("invalid correction arguments")
	}
	return nil
}

func (c corrections) load(req *reviewsummary.Request, candidate string) bool {
	// Decode the literal bundle first. A file reference must be rejected
	// before validation can attempt to resolve it on the receiving host.
	req.Inputs.Bundle = &evidence.Bundle{}
	if !document(candidate, evidence.MaxBundleBytes, req.Inputs.Bundle) {
		return false
	}
	if c.baselineBundle != "" {
		req.BaselineBundle = &evidence.Bundle{}
		if !document(c.baselineBundle, evidence.MaxBundleBytes, req.BaselineBundle) {
			return false
		}
	}
	var ok bool
	req.CorrectionTrust, ok = keys(c.pins)
	if !ok {
		return false
	}
	for _, path := range c.reviews {
		var r challenge.Review
		if !document(path, 32<<10, &r) {
			return false
		}
		req.Reviews = append(req.Reviews, r)
	}
	return true
}

type artifact struct {
	path  string
	value any
}

func (a *artifact) save() bool {
	raw, err := evidence.MarshalCanonical(a.value)
	return err == nil && publish(a.path, append(raw, '\n'))
}

func (c corrections) prepare(req *reviewsummary.Request) (*artifact, error) {
	if c.draft != "" {
		delta, err := reviewsummary.PrepareCorrection(*req)
		if err != nil {
			return nil, err
		}
		return &artifact{c.draft, delta}, nil
	}
	if c.confirm == "" {
		return nil, nil
	}
	var draft challenge.Correction
	if !document(c.confirm, 32<<10, &draft) || !regular(c.privateKey, 16<<10) {
		return nil, errors.New("invalid_confirmation_inputs")
	}
	key, err := attestation.LoadPrivate(c.privateKey)
	if err != nil {
		return nil, errors.New("invalid_review_key")
	}
	signed, err := reviewsummary.SignCorrection(*req, draft, key)
	if err != nil {
		return nil, err
	}
	req.Reviews = []challenge.Review{*signed}
	return &artifact{c.output, signed}, nil
}
