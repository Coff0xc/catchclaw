package cli

import (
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
	disclosurePath := set.String("disclosure", "", "Scoped authorization and explicitly disclosed run references")
	outputPath := set.String("out", "", "New offline ZIP archive")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *planPath == "" || *changePath == "" || *disclosurePath == "" || *outputPath == "" {
		return errors.New("review pack requires --plan, --change, --disclosure and --out")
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
	material, err := readReviewCase(*planPath, *changePath, root, scope)
	if err != nil {
		return err
	}
	if material.Change.ExecutorRef == disclosure.RecipientRef {
		return errors.New("the change executor cannot be the independent review recipient")
	}
	batches, members, err := disclosedPackets(root, policy, query, disclosure.RunRefs)
	if err != nil {
		return err
	}
	record, err := evaluateRiskVerification(material.Plan, material.Change, material.Baseline, material.Baseline, query, policy, batches)
	if err != nil {
		return err
	}
	if err := addReviewJSON(members, review.CaseFile, material); err != nil {
		return err
	}
	if err := addReviewJSON(members, review.CRMResultFile, record); err != nil {
		return err
	}
	build, err := review.CurrentBuild(Version)
	if err != nil {
		return err
	}
	manifest := review.Manifest{Schema: review.Schema, Scope: scope, DataClass: "synthetic", At: query.At, Build: build,
		Disclosure: disclosure, RuleSets: []string{verification.RecordSchema}, Summary: reviewRecordSummary(record.Decision)}
	for _, source := range policy.Sources {
		if source.Scope == query.Scope && crmEvidenceFormat(source.Schema) {
			manifest.Sources = append(manifest.Sources, source)
		}
	}
	sealed, err := review.Write(*outputPath, manifest, members)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(sealed)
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

func disclosedPackets(root *os.Root, policy ingest.Policy, query inventory.Query, refs []string) ([]ingest.Batch, map[string]review.Material, error) {
	all, err := ingest.LoadPackets(root, policy, query.Region, query.Scope)
	if err != nil {
		return nil, nil, err
	}
	byRef := make(map[string]ingest.Batch, len(all))
	for _, batch := range all {
		byRef[batch.Run.RunID] = batch
	}
	batches := make([]ingest.Batch, 0, len(refs))
	members := make(map[string]review.Material, len(refs)+2)
	for _, ref := range refs {
		batch, exists := byRef[ref]
		name := review.PacketName(ref)
		if _, duplicate := members[name]; duplicate || !exists || !ingest.VisibleAt(batch.Run, query.At) || !crmEvidenceFormat(batch.Run.Format) {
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

func crmEvidenceFormat(format string) bool {
	switch format {
	case ingest.DirectorySchema, ingest.TasksSchema, ingest.PermissionsSchema, ingest.ToolCallsSchema, ingest.ApprovalsSchema, ingest.BusinessSchema:
		return true
	default:
		return false
	}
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
