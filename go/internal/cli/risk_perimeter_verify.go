package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

func runRiskPerimeterVerify(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk perimeter-verify", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	f := addPerimeterFlags(set)
	changePath := set.String("change", "", "Local synthetic change record")
	points := addRiskCheckpoints(set)
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *changePath == "" || f.endpoint == "" || points.BeforeAt.IsZero() {
		return errors.New("risk perimeter-verify requires --change, --endpoint and --before-at")
	}
	q, policy, batches, err := f.load()
	if err != nil {
		return err
	}
	raw, err := readRiskFile(*changePath)
	if err != nil {
		return fmt.Errorf("read ingress change: %w", err)
	}
	var change perimeter.Change
	if err := ingest.DecodeDocument(raw, &change); err != nil {
		return fmt.Errorf("decode ingress change: %w", err)
	}
	report, err := perimeter.Verify(q, *points, change, policy, batches)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}

func addRiskCheckpoints(set *flag.FlagSet) *sourceview.Checkpoints {
	points := new(sourceview.Checkpoints)
	for _, point := range []struct {
		name, description string
		destination       *time.Time
	}{
		{"before-at", "Baseline effective cutoff (RFC3339)", &points.BeforeAt},
		{"before-known-at", "Baseline availability cutoff (RFC3339), defaults to --before-at", &points.BeforeKnownAt},
		{"follow-at", "Recurrence observation cutoff (RFC3339)", &points.FollowAt},
		{"follow-known-at", "Recurrence availability cutoff (RFC3339), defaults to --follow-at", &points.FollowKnownAt},
	} {
		set.Func(point.name, point.description, func(value string) error {
			parsed, err := time.Parse(time.RFC3339, value)
			if err == nil {
				*point.destination = parsed
			}
			return err
		})
	}
	return points
}
