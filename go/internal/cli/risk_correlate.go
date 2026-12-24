package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func runRiskCorrelate(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk correlate", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	flags := addRiskQueryFlags(set)
	indexed := set.Bool("index", true, "Use the derived historical packet index")
	rebuild := set.Bool("rebuild-index", false, "Rebuild the packet index from authorized source packets")
	compare := set.Bool("compare-full", false, "Verify the query against full packet replay")
	comparePolicy := set.String("compare-policy", "", "Compare with a second policy on the same authorized packets")
	stats := set.Bool("history-stats", false, "Report historical loading decisions to stderr")
	reuseRows := set.Bool("reuse-decisions", false, "Reuse derived rows with identical evidence and rules")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 {
		return errors.New("unexpected activity correlation arguments")
	}
	query, policy, root, err := flags.open(true)
	if err != nil {
		return err
	}
	defer root.Close()
	if *rebuild {
		if _, err := ingest.RebuildPacketIndex(root, policy, query.Region); err != nil {
			return fmt.Errorf("rebuild packet index: %w", err)
		}
	}
	batches, selection, err := ingest.LoadPacketsAt(root, policy, query.Region, query.Scope, query.At, *indexed)
	if err != nil {
		return err
	}
	var reuse *verification.ActivityReuse
	if *reuseRows && (!*indexed || selection.Mode == "indexed") {
		reuse, err = verification.OpenActivityReuse(root, policy, query)
		if err != nil {
			return err
		}
	}
	report, err := correlateRiskActivity(query, policy, batches, reuse)
	if err != nil {
		return err
	}
	var fullPackets []ingest.Batch
	if *compare || *comparePolicy != "" {
		fullPackets, err = ingest.LoadPacketsAudited(root, policy, query.Region, query.Scope)
		if err != nil {
			return err
		}
	}
	if *compare {
		full, err := correlateRiskActivity(query, policy, fullPackets, nil)
		if err != nil {
			return err
		}
		field, err := correlationDifference(report, full)
		if err != nil {
			return err
		}
		if field != "" {
			report = full
			selectFullAfterMismatch(root, policy, query.Scope, query.At, field, &selection, fullPackets)
			if reuse != nil {
				if err := reuse.Discard(); err != nil {
					return fmt.Errorf("discard mismatched activity rows: %w", err)
				}
				reuse = nil
			}
		}
	}
	var reuseStats *verification.ReuseStats
	if reuse != nil {
		current := reuse.Stats()
		reuseStats = &current
		if err := reuse.Save(); err != nil {
			reuseStats.Input = "publication_failed"
		}
	}
	if *stats || *compare {
		if err := json.NewEncoder(diagnostics).Encode(struct {
			ingest.PacketSelection
			Reuse *verification.ReuseStats `json:"reuse,omitempty"`
		}{selection, reuseStats}); err != nil {
			return err
		}
	}
	if *comparePolicy != "" {
		if err := compareRiskActivityPolicies(query, policy, fullPackets, *comparePolicy, diagnostics); err != nil {
			return err
		}
	}
	return json.NewEncoder(output).Encode(report)
}

func selectFullAfterMismatch(root *os.Root, policy ingest.Policy, scope ingest.Scope, at time.Time, field string, selection *ingest.PacketSelection, replay []ingest.Batch) {
	reason := "query_mismatch_at_" + field
	if selection.Mode == "indexed" {
		if err := ingest.QuarantinePacketIndex(root, policy, scope, at, field, *selection, replay); err != nil {
			reason += "_quarantine_write_failed"
		}
	}
	selection.Mode, selection.Reason = "full", reason
}

func compareRiskActivityPolicies(query inventory.Query, policy ingest.Policy, batches []ingest.Batch, alternatePath string, diagnostics io.Writer) error {
	raw, err := readRiskFile(alternatePath)
	if err != nil {
		return err
	}
	alternate, err := ingest.ParsePolicy(raw)
	if err != nil {
		return err
	}
	if alternate.TenantID != query.TenantID || alternate.Region != query.Region ||
		alternate.DataClass != policy.DataClass || alternate.Purpose != policy.Purpose ||
		!slices.ContainsFunc(alternate.Sources, func(source ingest.Source) bool { return source.Scope == query.Scope }) {
		return errors.New("alternate policy must authorize the same query scope and data class")
	}
	if err := ingest.ReauthorizePackets(batches, alternate, query.Region); err != nil {
		return fmt.Errorf("alternate policy cannot use the same evidence: %w", err)
	}
	left, err := correlateRiskActivity(query, policy, batches, nil)
	if err != nil {
		return err
	}
	right, err := correlateRiskActivity(query, alternate, batches, nil)
	if err != nil {
		return err
	}
	field, err := correlationDifference(left, right)
	if err != nil {
		return err
	}
	refs := make([]string, 0, len(batches))
	for _, batch := range batches {
		refs = append(refs, batch.Run.RunID+"/"+batch.Run.InputDigest)
	}
	slices.Sort(refs)
	scopeDigest, err := evidence.HashValue(refs)
	if err != nil {
		return err
	}
	before, err := evidence.HashValue(policy)
	if err != nil {
		return err
	}
	after, err := evidence.HashValue(alternate)
	if err != nil {
		return err
	}
	return json.NewEncoder(diagnostics).Encode(struct {
		Evidence   string `json:"same_packet_set_ref"`
		Policy     string `json:"policy_ref"`
		Alternate  string `json:"alternate_policy_ref"`
		Difference string `json:"first_differing_field,omitempty"`
	}{scopeDigest, before, after, field})
}

func correlateRiskActivity(query inventory.Query, policy ingest.Policy, batches []ingest.Batch, reuse *verification.ActivityReuse) (verification.ActivityReport, error) {
	catalog, err := inventory.At(query, policy.Sources, batches)
	if err != nil {
		return verification.ActivityReport{}, err
	}
	config, err := exposure.Assess(context.Background(), catalog, policy.Sources, batches, nil)
	if err != nil {
		return verification.ActivityReport{}, err
	}
	return verification.CorrelateWithReuse(catalog, config, policy.Sources, batches, reuse)
}

func correlationDifference(left, right verification.ActivityReport) (string, error) {
	same := func(a, b any) (bool, error) {
		aa, err := json.Marshal(a)
		if err != nil {
			return false, err
		}
		bb, err := json.Marshal(b)
		return err == nil && bytes.Equal(aa, bb), err
	}
	parts := []struct {
		field string
		a, b  any
	}{
		{"schema", left.Schema, right.Schema}, {"mode", left.Mode, right.Mode},
		{"tenant_id", left.TenantID, right.TenantID}, {"region", left.Region, right.Region},
		{"scope", left.Scope, right.Scope}, {"at", left.At, right.At},
		{"effective_configuration", left.Effective, right.Effective},
		{"coverage", left.Coverage, right.Coverage},
		{"activity.length", len(left.Activity), len(right.Activity)},
	}
	for _, part := range parts {
		equal, err := same(part.a, part.b)
		if err != nil || !equal {
			return part.field, err
		}
	}
	for i := range left.Activity {
		equal, err := same(left.Activity[i], right.Activity[i])
		if err != nil || !equal {
			return fmt.Sprintf("activity[%d]", i), err
		}
	}
	return "", nil
}
