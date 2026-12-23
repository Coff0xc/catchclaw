package cli

import (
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
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ledger"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/review"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

type reviewCase struct {
	Plan     remediation.Plan           `json:"plan"`
	Change   verification.ChangeReceipt `json:"change"`
	Baseline risk.Case                  `json:"baseline"`
}

func runRiskReview(args []string, out, diagnostics io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "pack":
			return runRiskReviewPack(args[1:], out, diagnostics)
		case "replay":
			return runRiskReviewReplay(args[1:], out, diagnostics)
		}
	}
	return errors.New("usage: catchclaw risk review <pack|replay> [flags]")
}

func runRiskReviewPack(args []string, out, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk review pack", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	flags := addRiskQueryFlags(set)
	planPath := set.String("plan", "", "Archived change plan")
	changePath := set.String("change", "", "Scoped synthetic change receipt")
	taskID := set.String("task", "", "Root task for behavior review")
	known := set.String("known-at", "", "Behavior source collection cutoff (RFC3339)")
	disclosurePath := set.String("disclosure", "", "Scoped authorization and explicitly disclosed run references")
	outputPath := set.String("out", "", "New offline ZIP archive")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *disclosurePath == "" || *outputPath == "" {
		return errors.New("review pack requires --disclosure and --out")
	}
	if (*taskID == "" && (*planPath == "" || *changePath == "" || *known != "")) || (*taskID != "" && (*planPath != "" || *changePath != "")) {
		return errors.New("review pack requires either --plan and --change, or --task with optional --known-at")
	}
	query, policy, root, err := flags.open(true)
	if err != nil {
		return err
	}
	defer root.Close()
	var disclosure review.Disclosure
	if err := readRiskDocument(*disclosurePath, &disclosure); err != nil {
		return fmt.Errorf("read disclosure: %w", err)
	}
	scope := risk.ScopeFor(query)
	if disclosure.Schema != review.DisclosureSchema || disclosure.Scope != scope || disclosure.AuthorizationRef == "" ||
		disclosure.RecipientRef == "" || disclosure.RecipientRef != policy.ReviewerFor(query.Scope) || !disclosure.RetainUntil.After(time.Now()) ||
		len(disclosure.RunRefs) == 0 {
		return errors.New("review pack requires active authorization and a configured recipient for this scope")
	}
	build, err := review.CurrentBuild(Version)
	if err != nil {
		return err
	}
	manifest := review.Manifest{Schema: review.Schema, Scope: scope, DataClass: "synthetic", At: query.At, Build: build,
		Disclosure: disclosure, TaskID: *taskID, RuleSets: reviewRuleSets(*taskID)}
	if *known != "" {
		knownAt, err := time.Parse(time.RFC3339, *known)
		if err != nil {
			return fmt.Errorf("parse review source collection cutoff: %w", err)
		}
		utc := knownAt.UTC()
		manifest.KnownAt = &utc
	}
	batches, members, err := disclosedPackets(root, policy, query, manifest)
	if err != nil {
		return err
	}
	for _, source := range policy.Sources {
		if source.Scope == query.Scope && reviewEvidenceFormat(manifest.TaskID, source.Schema) {
			manifest.Sources = append(manifest.Sources, source)
		}
	}
	if manifest.TaskID == "" {
		manifest.Summary, err = packReviewCase(*planPath, *changePath, root, query, policy, manifest, batches, members)
	} else {
		var taskReport verification.BehaviorReport
		taskReport, err = verification.AnalyzeBehavior(context.Background(), query, reviewSourceCutoff(manifest), manifest.TaskID, policy, batches)
		if err == nil {
			manifest.Summary = behaviorReviewSummary(taskReport.Decision)
			err = addReviewJSON(members, review.BehaviorResultFile, taskReport)
		}
	}
	if err != nil {
		return err
	}
	sealed, err := review.Write(*outputPath, manifest, members)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(sealed)
}

func packReviewCase(planPath, changePath string, root *os.Root, query inventory.Query, policy ingest.Policy, manifest review.Manifest,
	batches []ingest.Batch, members map[string]review.Material) (map[string]string, error) {
	material, err := readReviewCase(planPath, changePath, root, manifest.Scope)
	if err != nil {
		return nil, err
	}
	if material.Change.ExecutorRef == manifest.Disclosure.RecipientRef {
		return nil, errors.New("the change executor cannot be the independent review recipient")
	}
	record, err := evaluateRiskVerification(material.Plan, material.Change, material.Baseline, material.Baseline, query, policy, batches)
	if err != nil {
		return nil, err
	}
	if err := addReviewJSON(members, review.CaseFile, material); err != nil {
		return nil, err
	}
	if err := addReviewJSON(members, review.CRMResultFile, record); err != nil {
		return nil, err
	}
	return reviewRecordSummary(record.Decision), nil
}

func readReviewCase(planPath, changePath string, root *os.Root, scope risk.Scope) (reviewCase, error) {
	var material reviewCase
	if err := readRiskDocument(planPath, &material.Plan); err != nil {
		return material, fmt.Errorf("read archived plan: %w", err)
	}
	if err := readRiskDocument(changePath, &material.Change); err != nil {
		return material, fmt.Errorf("read archived change: %w", err)
	}
	if material.Plan.Scope != scope || material.Change.Scope != scope {
		return material, fmt.Errorf("archived plan and change must match the disclosure scope")
	}
	book, err := ledger.Open(root, scope)
	if err != nil {
		return material, err
	}
	_, history, err := book.History(material.Plan.CaseID)
	if err != nil {
		return material, err
	}
	index := slices.IndexFunc(history, func(event ledger.CaseEvent) bool { return event.Seq == material.Plan.CaseRevision })
	if index < 0 || material.Plan.At.Before(history[index].At) {
		return material, fmt.Errorf("archived plan has no matching case baseline")
	}
	material.Baseline = history[index].After
	return material, nil
}

func disclosedPackets(root *os.Root, policy ingest.Policy, query inventory.Query, manifest review.Manifest) ([]ingest.Batch, map[string]review.Material, error) {
	all, err := ingest.LoadPackets(root, policy, query.Region, query.Scope)
	if err != nil {
		return nil, nil, err
	}
	byRef := make(map[string]ingest.Batch, len(all))
	for _, batch := range all {
		byRef[batch.Run.RunID] = batch
	}
	refs := manifest.Disclosure.RunRefs
	batches := make([]ingest.Batch, 0, len(refs))
	members := make(map[string]review.Material, len(refs)+2)
	cutoff := reviewSourceCutoff(manifest)
	for _, ref := range refs {
		batch, exists := byRef[ref]
		name := review.PacketName(ref)
		if _, duplicate := members[name]; duplicate || !exists || !ingest.VisibleAt(batch.Run, cutoff) || !reviewEvidenceFormat(manifest.TaskID, batch.Run.Format) {
			return nil, nil, fmt.Errorf("disclosed run %q is duplicate, unavailable or outside this replay", ref)
		}
		data, err := json.Marshal(batch)
		if err != nil {
			return nil, nil, err
		}
		members[name] = review.Material{Data: data, RunRef: ref, SourceID: batch.Run.SourceID}
		batches = append(batches, batch)
	}
	return batches, members, nil
}

func reviewEvidenceFormat(task, format string) bool {
	switch format {
	case ingest.DirectorySchema, ingest.TasksSchema, ingest.PermissionsSchema:
		return true
	case ingest.ToolCallsSchema, ingest.ApprovalsSchema, ingest.BusinessSchema:
		return task == ""
	case ingest.BehaviorTasksSchema, ingest.BehaviorGrantsSchema, ingest.BehaviorInvocationsSchema, ingest.BehaviorLedgerSchema:
		return task != ""
	default:
		return false
	}
}

func reviewRuleSets(task string) []string {
	if task == "" {
		return []string{verification.RecordSchema}
	}
	return []string{verification.BehaviorReportSchema, verification.BehaviorRuleRevision}
}

func reviewSourceCutoff(manifest review.Manifest) time.Time {
	if manifest.KnownAt != nil {
		return *manifest.KnownAt
	}
	return manifest.At
}

func addReviewJSON(members map[string]review.Material, name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	members[name] = review.Material{Data: data}
	return nil
}

func reviewRecordSummary(decision string) map[string]string {
	switch decision {
	case "ready_to_close":
		return map[string]string{"en": "The recorded independent checks support a closure recommendation.", "zh-Hans": "归档的独立复核结果支持关单建议。"}
	case "failed":
		return map[string]string{"en": "A required verification check failed.", "zh-Hans": "至少一项必要复核未通过。"}
	default:
		return map[string]string{"en": "The recorded verification requires more evidence.", "zh-Hans": "归档的复核结论仍需补证。"}
	}
}

func behaviorReviewSummary(decision string) map[string]string {
	switch decision {
	case "satisfied":
		return map[string]string{"en": "The recorded evidence supports the task authorization.", "zh-Hans": "归档证据支持任务符合授权。"}
	case "violated":
		return map[string]string{"en": "The recorded task effects exceeded authorization.", "zh-Hans": "归档的任务效果超出了授权。"}
	case "business_failed":
		return map[string]string{"en": "The business system reported an unsuccessful operation.", "zh-Hans": "业务系统报告该操作未成功。"}
	default:
		return map[string]string{"en": "The recorded task requires more evidence.", "zh-Hans": "归档的任务结论仍需补证。"}
	}
}
