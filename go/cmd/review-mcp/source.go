package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const resourceURI = "catchclaw://review/summary"

type summary struct {
	Schema    string `json:"schema"`
	State     string `json:"state"`
	Reason    string `json:"reason"`
	Ceiling   string `json:"ceiling"`
	Authority string `json:"authority"`
}

// Pins are process configuration supplied by the receiver. They cannot be
// replaced through client metadata, a URI or by changing the files in place.
// The existing verifier separately validates their meaning on every read.
type pins struct {
	policy, trust, profile string
	from, until            time.Time
}

type source struct {
	req   profilereview.Request
	fixed pins
	now   func() time.Time
}

func newSource(req profilereview.Request, now func() time.Time) source {
	s := source{req: req, now: now}
	s.fixed = s.pins()
	return s
}

// Inspect only the receiver's two fixed, bounded regular files. Never
// resolve paths supplied by an RPC or read an archive member as authority.
func controlFile(dir, name string, limit int64) []byte {
	rel, err := filepath.Rel(dir, name)
	if err != nil || rel == "." || filepath.IsLocal(rel) {
		return nil
	}
	for parent := filepath.Dir(name); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return nil
		}
		if parent == filepath.Dir(parent) {
			break
		}
	}
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return nil
	}
	defer root.Close()
	base := filepath.Base(name)
	info, err := root.Lstat(base)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil
	}
	file, err := root.Open(base)
	if err != nil {
		return nil
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil
	}
	after, err := root.Lstat(base)
	if err != nil || !os.SameFile(info, after) || after.Size() != info.Size() || !info.ModTime().Equal(after.ModTime()) {
		return nil
	}
	return raw
}

func (s source) pins() pins {
	grant := controlFile(s.req.Dir, s.req.Policy, 256<<10)
	key := controlFile(s.req.Dir, s.req.Trust, 16<<10)
	var p profilereview.Policy
	if len(key) == 0 || json.Unmarshal(grant, &p) != nil {
		return pins{}
	}
	end := p.ValidUntil
	if !p.RevokedAt.IsZero() && p.RevokedAt.Before(end) {
		end = p.RevokedAt
	}
	return pins{policy: evidence.HashBytes(grant), trust: evidence.HashBytes(key), profile: p.ProfileID,
		from: p.ValidFrom.UTC(), until: end.UTC()}
}

func (s source) active(at time.Time) bool {
	p := s.fixed
	return p.policy != "" && evidence.IsHash(p.profile) && !at.IsZero() && !at.Before(p.from) && at.Before(p.until) && p == s.pins()
}

func (s source) read(ctx context.Context) (summary, bool) {
	req := s.req
	req.Now = s.now().UTC()
	if ctx.Err() != nil || !s.active(req.Now) {
		return summary{}, false
	}
	result := profilereview.Check(ctx, req)
	end := s.now().UTC()
	if ctx.Err() != nil || end.Before(req.Now) || !s.active(end) {
		return summary{}, false
	}
	// Partial verification deliberately includes no historical identifiers.
	// A completed replay must belong to the startup authorization as well.
	if result.State != profilereview.SignatureOnly && result.ProfileID != s.fixed.profile {
		return summary{}, false
	}
	return project(result)
}

// No identifiers, digests, receipt details, producer text, diagnostic
// strings or candidate decisions are part of the wire representation.
func project(r profilereview.Result) (summary, bool) {
	if r.Schema != profilereview.ResultSchema {
		return summary{}, false
	}
	out := summary{Schema: "catchclaw.review-resource/v1", State: r.State, Ceiling: "historical_replay_only", Authority: "none"}
	switch r.State {
	case profilereview.Reproduced:
		if r.Reason != "consistent" {
			return summary{}, false
		}
		out.Reason = "consistent"
	case profilereview.Different:
		if r.Reason != "differences_found" {
			return summary{}, false
		}
		out.Reason = "differences_found"
	case profilereview.SignatureOnly:
		out.Ceiling = "signature_only"
		switch r.Reason {
		case "manifest_unavailable", "plan_unavailable", "evidence_unavailable", "snapshot_unavailable", "map_unavailable":
			out.Reason = "materials_incomplete"
		case "version_unsupported", "gate_material", "verifier_unavailable":
			out.Reason = "replay_unavailable"
		default:
			return summary{}, false
		}
	default:
		return summary{}, false
	}
	return out, true
}
