package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

func runRiskBehavior(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk behavior", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	flags := addRiskQueryFlags(set)
	task := set.String("task", "", "Root task instance ID")
	known := set.String("known-at", "", "Source collection cutoff (RFC3339), defaults to --at")
	indexed := set.Bool("index", true, "Use the derived historical packet index")
	compare := set.Bool("compare-full", false, "Verify the behavior report against full packet replay")
	stats := set.Bool("history-stats", false, "Report historical loading decisions to stderr")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *task == "" {
		return errors.New("risk behavior requires --task and scope flags")
	}
	var knownAt time.Time
	if *known != "" {
		var err error
		knownAt, err = time.Parse(time.RFC3339, *known)
		if err != nil {
			return fmt.Errorf("parse source collection cutoff: %w", err)
		}
	}
	query, policy, root, err := flags.open(true)
	if err != nil {
		return err
	}
	defer root.Close()
	cutoff := knownAt
	if cutoff.IsZero() {
		cutoff = query.At
	}
	packets, selection, err := ingest.LoadPacketsAt(root, policy, query.Region, query.Scope, cutoff, *indexed)
	if err != nil {
		return err
	}
	report, err := verification.AnalyzeBehavior(context.Background(), query, knownAt, *task, policy, packets)
	if err != nil {
		return err
	}
	if *compare {
		fullPackets, err := ingest.LoadPacketsAudited(root, policy, query.Region, query.Scope)
		if err != nil {
			return err
		}
		full, err := verification.AnalyzeBehavior(context.Background(), query, knownAt, *task, policy, fullPackets)
		if err != nil {
			return err
		}
		field, err := behaviorReportDifference(report, full)
		if err != nil {
			return err
		}
		if field != "" {
			report = full
			selectFullAfterMismatch(root, policy, query.Scope, cutoff, field, &selection, fullPackets)
		}
	}
	if *stats || *compare {
		if err := json.NewEncoder(diagnostics).Encode(selection); err != nil {
			return err
		}
	}
	return json.NewEncoder(output).Encode(report)
}

func behaviorReportDifference(left, right verification.BehaviorReport) (string, error) {
	a, err := json.Marshal(left)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(right)
	if err != nil || bytes.Equal(a, b) {
		return "", err
	}
	var leftFields, rightFields map[string]json.RawMessage
	if err := errors.Join(json.Unmarshal(a, &leftFields), json.Unmarshal(b, &rightFields)); err != nil {
		return "", err
	}
	fields := make([]string, 0, len(rightFields))
	for field := range rightFields {
		fields = append(fields, field)
	}
	slices.Sort(fields)
	for _, field := range fields {
		if !bytes.Equal(leftFields[field], rightFields[field]) {
			return field, nil
		}
	}
	return "task_report", nil
}
