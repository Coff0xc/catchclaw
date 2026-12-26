package reviewoci

import (
	"context"
	"encoding/json"
	"reflect"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/disclosure"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Plan constructs the exact proposed manifest for a permitted local copy.
// It does not create a grant, publish an attachment or modify the layout.
func Plan(ctx context.Context, req Request) Result { return evaluate(ctx, req, true) }

// Check retrieves only the receiver-pinned pair. It verifies the permitted
// bytes in memory and never treats OCI discovery as authority.
func Check(ctx context.Context, req Request) Result { return evaluate(ctx, req, false) }

func (req *Request) normalize(planning bool) bool {
	var ok bool
	req.Layout, ok = local(req.Layout)
	if !ok || !hash(req.Subject) || req.Now.IsZero() || req.Grant == "" || req.Recipient == "" {
		return false
	}
	if planning {
		req.Dir, ok = local(req.Dir)
		if !ok || req.Binding != "" || req.Artifact != "" || !separate(req.Layout, req.Dir) || !separate(req.Dir, req.Layout) {
			return false
		}
	} else if !hash(req.Artifact) || req.Binding == "" || req.Dir != "" || req.Subject == req.Artifact {
		return false
	}
	for _, name := range []string{req.Grant, req.Recipient, req.Origin, req.Operator, req.Binding} {
		if !separate(req.Layout, name) || planning && !separate(req.Dir, name) {
			return false
		}
	}
	return true
}

func evaluate(ctx context.Context, req Request, planning bool) Result {
	start := time.Now()
	if !req.normalize(planning) {
		return denied("invalid_request")
	}
	var bound Binding
	var problem string
	if !planning {
		bound, problem = approved(req)
		if problem != "" {
			return denied(problem)
		}
	}
	var candidate *Proposal
	load := func(ctx context.Context, g disclosure.Grant) (map[string][]byte, error) {
		if !planning && !bound.grants(g) {
			problem = "grant_mismatch"
			return nil, errInvalid
		}
		store, err := openLayout(req.Layout)
		if err != nil {
			problem = "layout_invalid"
			return nil, errInvalid
		}
		defer store.blobs.Close()
		subject, err := store.find(req.Subject, "")
		if err != nil || !planning && subject != bound.Pair.Subject || store.image(ctx, subject) != nil {
			problem = "subject_invalid"
			return nil, errInvalid
		}
		var data map[string][]byte
		if planning {
			data, candidate, problem = propose(ctx, req.Dir, subject, g)
		} else {
			data, problem = store.retrieve(ctx, bound.Pair, g)
		}
		if problem != "" {
			return nil, errInvalid
		}
		return data, nil
	}
	receiver := disclosure.Request{Dir: req.Layout, Grant: req.Grant, Recipient: req.Recipient, Operator: req.Operator, Origin: req.Origin, Now: req.Now}
	checked := disclosure.CheckSource(ctx, receiver, load)
	if ctx.Err() != nil {
		return denied("interrupted")
	}
	if problem != "" {
		return denied(problem)
	}
	if checked.State != "reproduced" && checked.State != "different" && checked.State != "delivery_only" {
		return denied("review_denied")
	}
	if planning {
		if candidate == nil || checked.Digest != candidate.Pair.CopyDigest {
			return denied("copy_mismatch")
		}
		return Result{Schema: ResultSchema, State: "proposed", Reason: "independent_binding_required", Ceiling: "proposal_only", Proposal: candidate}
	}
	req.Now = req.Now.Add(time.Since(start))
	current, why := approved(req)
	if why != "" || !reflect.DeepEqual(current, bound) || checked.Digest != bound.Pair.CopyDigest {
		return denied("binding_changed")
	}
	ceiling := "historical_replay_only"
	if checked.State == "delivery_only" {
		ceiling = "delivery_only"
	}
	return Result{Schema: ResultSchema, State: checked.State, Reason: checked.State, Ceiling: ceiling}
}

func propose(ctx context.Context, path string, subject Descriptor, g disclosure.Grant) (map[string][]byte, *Proposal, string) {
	dir, err := root(path)
	if err != nil {
		return nil, nil, "copy_mismatch"
	}
	defer dir.Close()
	d, err := dir.Open(".")
	if err != nil {
		return nil, nil, "copy_mismatch"
	}
	defer d.Close()
	members := materials(g)
	names, err := d.Readdirnames(len(members) + 1)
	if err != nil || len(names) != len(members) {
		return nil, nil, "copy_mismatch"
	}
	m := manifest{SchemaVersion: 2, MediaType: ImageManifest, ArtifactType: artifactType(g.Scope.Level), Config: describe(empty, []byte("{}")), Subject: &subject}
	out := map[string][]byte{}
	for _, spec := range members {
		raw, err := regular(dir, spec.name, spec.limit, 0)
		if err != nil || ctx.Err() != nil {
			return nil, nil, "copy_mismatch"
		}
		out[spec.name] = raw
		m.Layers = append(m.Layers, describe(spec.media(), raw))
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, nil, "copy_mismatch"
	}
	digest, err := evidence.HashValue(g)
	if err != nil {
		return nil, nil, "grant_mismatch"
	}
	proposal := &Proposal{Manifest: string(raw), Pair: Pair{Subject: subject, Artifact: describe(ImageManifest, raw),
		ArtifactType: m.ArtifactType, GrantDigest: digest, CopyDigest: g.Expected}}
	return out, proposal, ""
}
