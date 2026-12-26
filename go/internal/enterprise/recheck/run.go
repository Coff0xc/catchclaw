package recheck

import (
	"context"
	"errors"
	"os"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

const maxBytes = ingest.MaxInputBytes

type counted struct {
	acceptance.Verifier
	calls *int
}

func (v counted) Verify(ctx context.Context, q acceptance.Request) (acceptance.Verdict, error) {
	(*v.calls)++
	return v.Verifier.Verify(ctx, q)
}

func (c candidate) full(ctx context.Context) (*acceptance.Profile, int, error) {
	calls := 0
	builtins := verifier.NewRegistry()
	instrumented := acceptance.NewRegistry()
	for _, name := range builtins.Types() {
		instrumented.Register(name, func(spec acceptance.VerifierSpec) (acceptance.Verifier, error) {
			v, err := builtins.Build(spec)
			if err != nil {
				return nil, err
			}
			return counted{v, &calls}, nil
		})
	}
	opts := acceptance.Options{Now: c.pins.At, EnforceIntegrity: true}
	p, err := acceptance.BuildProfile(ctx, c.plan, &c.bundle, instrumented, opts, c.pins.Verifier)
	if err != nil {
		return nil, calls, err
	}
	if p.CheckIntegrity() != nil || calls == 0 {
		return nil, calls, errors.New("native verification failed")
	}
	return p, calls, nil
}

// Run reads current operator inputs independently of the delivery. A nil
// state runs only the native full path. Compare runs a separate, explicitly
// counted uncached evaluation and refuses to publish a mismatch.
func Run(ctx context.Context, receiverPath string, raw []byte, state *os.Root, compare bool) (Report, error) {
	if state == nil && compare {
		return Report{}, errors.New("comparison requires a reusable state directory")
	}
	r, err := loadReceiver(receiverPath)
	if err != nil {
		return Report{}, err
	}
	var in Input
	if err := decode(raw, &in); err != nil {
		return Report{}, err
	}
	if in.Schema != InputSchema || in.Mode != synthetic || len(in.Requests) == 0 || len(in.Requests) > maxRows {
		return Report{}, errors.New("bounded synthetic requests required")
	}
	seen := map[string]bool{}
	for _, q := range in.Requests {
		if !reference(q.BindingID) || seen[q.BindingID] {
			return Report{}, errors.New("unique binding IDs required per batch")
		}
		seen[q.BindingID] = true
	}
	out := Report{Schema: ReportSchema, Mode: synthetic, Scope: r.Scope, At: r.At, Now: r.Now}
	for _, q := range in.Requests {
		if err := ctx.Err(); err != nil {
			return Report{}, err
		}
		result, err := r.assess(ctx, state, q, compare)
		if err != nil {
			return Report{}, err
		}
		switch result.Status {
		case "hit":
			out.Hits++
		case "miss":
			out.Misses++
		case "denied":
			out.Denied++
		}
		out.VerifierCalls += result.VerifierCalls
		out.ComparisonCalls += result.ComparisonCalls
		out.Results = append(out.Results, result)
	}
	return out, nil
}

func (r receiver) assess(ctx context.Context, state *os.Root, q Request, compare bool) (Result, error) {
	c, deny, err := r.prepare(q)
	if err != nil {
		return Result{}, err
	}
	row := Result{BindingID: q.BindingID, Reasons: []string{}}
	var slot string
	switch {
	case deny != "":
		row.Status, row.Reasons = "denied", []string{deny}
	case state == nil:
		row.Status, row.Reasons = "full", []string{"reuse_disabled"}
	default:
		slot, err = c.slot()
		if err != nil {
			return Result{}, err
		}
		row.Profile, row.Reasons = r.lookup(state, slot, c)
		if c.stale {
			row.Profile = nil
			row.Reasons = append(row.Reasons, "evidence_stale")
		}
		if row.Profile == nil {
			row.Status = "miss"
		} else {
			row.Status, row.Reasons = "hit", []string{"current_match"}
		}
	}
	if row.Status == "miss" || row.Status == "full" {
		row.Profile, row.VerifierCalls, err = c.full(ctx)
		if err != nil {
			return Result{}, err
		}
	}
	if compare {
		if err := r.compare(ctx, q, &row); err != nil {
			return Result{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if row.Status == "miss" {
		if err := r.publish(state, slot, c, *row.Profile); err != nil {
			return Result{}, err
		}
	}
	return row, nil
}

func (r receiver) compare(ctx context.Context, q Request, row *Result) error {
	check, reason, err := r.prepare(q)
	if err != nil {
		return err
	}
	match := false
	if reason != "" {
		match = row.Status == "denied" && row.Profile == nil && slices.Equal(row.Reasons, []string{reason})
	} else {
		profile, calls, err := check.full(ctx)
		if err != nil {
			return err
		}
		row.ComparisonCalls = calls
		want, err := evidence.HashValue(profile)
		if err != nil {
			return err
		}
		got, err := evidence.HashValue(row.Profile)
		if err != nil {
			return err
		}
		match = want == got
	}
	if !match {
		return errors.New("receiver result differs from fresh native verification")
	}
	row.FullMatch = &match
	return nil
}
