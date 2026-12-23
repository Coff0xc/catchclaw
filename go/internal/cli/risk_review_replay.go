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

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/review"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type reviewReplayResult struct {
	Schema          string            `json:"schema"`
	Scope           risk.Scope        `json:"scope"`
	ManifestRef     string            `json:"manifest_ref"`
	At              time.Time         `json:"at"`
	TaskID          string            `json:"task_id,omitempty"`
	KnownAt         *time.Time        `json:"known_at,omitempty"`
	State           string            `json:"state"`
	Reason          string            `json:"reason_code"`
	BuildMatch      bool              `json:"build_matches"`
	VerifiedMembers []string          `json:"verified_members"`
	MissingMembers  []string          `json:"missing_members"`
	ResultRef       string            `json:"result_ref,omitempty"`
	Computed        json.RawMessage   `json:"computed,omitempty"`
	Summary         map[string]string `json:"summary"`
}

func runRiskReviewReplay(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk review replay", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	archivePath := set.String("bundle", "", "Offline review ZIP archive")
	policyPath := set.String("policy", "", "Independently managed local reviewer policy")
	requireMatch := set.Bool("require-match", false, "Fail unless the offline replay matches the recorded result")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *archivePath == "" || *policyPath == "" {
		return errors.New("review replay requires --bundle and --policy")
	}
	data, err := readRiskFile(*policyPath)
	if err != nil {
		return err
	}
	policy, err := ingest.ParsePolicy(data)
	if err != nil {
		return err
	}
	archive, err := review.Open(*archivePath, policy, time.Now())
	if err != nil {
		return err
	}
	result, err := replayReviewArchive(archive, policy)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(output).Encode(result); err != nil {
		return err
	}
	if *requireMatch && result.State != "matched" {
		return fmt.Errorf("offline review comparison did not match: %s", result.Reason)
	}
	return nil
}

func replayReviewArchive(archive review.Archive, policy ingest.Policy) (reviewReplayResult, error) {
	manifest := archive.Manifest
	if !slices.Equal(manifest.RuleSets, reviewRuleSets(manifest.TaskID)) {
		return reviewReplayResult{}, fmt.Errorf("offline review rule set is unavailable in this build")
	}
	build, err := review.CurrentBuild(Version)
	if err != nil {
		return reviewReplayResult{}, err
	}
	result := reviewReplayResult{Schema: "catchclaw.offline-review-result/v1", Scope: manifest.Scope, ManifestRef: archive.Ref, At: manifest.At,
		TaskID: manifest.TaskID, KnownAt: manifest.KnownAt,
		BuildMatch: build.Executable == manifest.Build.Executable, VerifiedMembers: archive.Verified, MissingMembers: archive.Missing,
		State: "partial", Reason: "required_evidence_missing"}
	expectedName := review.CRMResultFile
	if manifest.TaskID != "" {
		expectedName = review.BehaviorResultFile
	}
	if slices.ContainsFunc(archive.Missing, func(name string) bool { return name != expectedName }) {
		result.Summary = reviewSummary(result.State)
		return result, nil
	}
	query := inventory.Query{TenantID: manifest.Scope.TenantID, Region: manifest.Scope.Region, At: manifest.At,
		Scope: ingest.Scope{Environment: manifest.Scope.Environment, Connector: manifest.Scope.Connector}}
	batches, err := replayPackets(archive, policy, query)
	if err != nil {
		return result, err
	}
	var computed any
	if manifest.TaskID == "" {
		computed, err = replayCRM(archive, query, policy, batches)
	} else {
		computed, err = verification.AnalyzeBehavior(context.Background(), query, reviewSourceCutoff(manifest), manifest.TaskID, policy, batches)
	}
	if err != nil {
		return result, err
	}
	result.Computed, err = evidence.CanonicalValue(computed)
	if err != nil {
		return result, err
	}
	result.ResultRef = evidence.HashBytes(result.Computed)
	if data := archive.Members[expectedName]; len(data) > 0 {
		expected, err := evidence.Canonical(data)
		if err != nil {
			return result, fmt.Errorf("invalid recorded review result: %w", err)
		}
		result.State, result.Reason = "mismatch", "replayed_result_differs"
		if bytes.Equal(result.Computed, expected) {
			result.State, result.Reason = "matched", "replayed_result_matches"
		}
	} else {
		result.Reason = "recorded_comparison_missing"
	}
	result.Summary = reviewSummary(result.State)
	return result, nil
}

func replayCRM(archive review.Archive, query inventory.Query, policy ingest.Policy, batches []ingest.Batch) (verification.Record, error) {
	manifest := archive.Manifest
	var material reviewCase
	if err := ingest.DecodeDocument(archive.Members[review.CaseFile], &material); err != nil {
		return verification.Record{}, err
	}
	if material.Baseline.Scope != manifest.Scope || material.Baseline.ID != material.Plan.CaseID || material.Baseline.Revision != material.Plan.CaseRevision {
		return verification.Record{}, fmt.Errorf("review case is outside its archived plan or scope")
	}
	if material.Change.ExecutorRef == manifest.Disclosure.RecipientRef {
		return verification.Record{}, fmt.Errorf("the change executor cannot be the independent review recipient")
	}
	record, err := evaluateRiskVerification(material.Plan, material.Change, material.Baseline, material.Baseline, query, policy, batches)
	if err != nil {
		return verification.Record{}, err
	}
	return record, record.Validate()
}

func replayPackets(archive review.Archive, policy ingest.Policy, query inventory.Query) ([]ingest.Batch, error) {
	work, err := os.MkdirTemp("", "catchclaw-review-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	root, err := os.OpenRoot(work)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	packets := make(map[string]review.Entry, len(archive.Manifest.Disclosure.RunRefs))
	for _, entry := range archive.Manifest.Entries {
		if entry.RunRef == "" {
			continue
		}
		data, exists := archive.Members[entry.Name]
		if !exists {
			return nil, fmt.Errorf("declared review packet is unavailable")
		}
		if err := root.WriteFile(entry.Name, data, 0o600); err != nil {
			return nil, err
		}
		packets[entry.RunRef] = entry
	}
	batches, err := ingest.LoadPackets(root, policy, query.Region, query.Scope)
	if err != nil {
		return nil, err
	}
	if len(batches) != len(packets) {
		return nil, fmt.Errorf("review packets do not match the authorized scope")
	}
	for _, batch := range batches {
		entry := packets[batch.Run.RunID]
		manifest := archive.Manifest
		if entry.SourceID != batch.Run.SourceID || !reviewEvidenceFormat(manifest.TaskID, batch.Run.Format) || !ingest.VisibleAt(batch.Run, reviewSourceCutoff(manifest)) {
			return nil, fmt.Errorf("review packet differs from its declared source or cutoff")
		}
	}
	return batches, nil
}

func reviewSummary(state string) map[string]string {
	switch state {
	case "matched":
		return map[string]string{"en": "Independent replay matches the recorded result.", "zh-Hans": "独立复算结果与归档记录一致。"}
	case "mismatch":
		return map[string]string{"en": "Independent replay differs from the recorded result.", "zh-Hans": "独立复算结果与归档记录不同。"}
	default:
		return map[string]string{"en": "The available members passed integrity checks. The comparison is incomplete.", "zh-Hans": "现有材料通过完整性检查，复核对照仍缺证据。"}
	}
}
