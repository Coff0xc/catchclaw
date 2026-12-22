package cli

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/artifacts"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func acceptCollect(args []string) {
	set := flag.NewFlagSet("accept collect", flag.ContinueOnError)
	storePath := set.String("store", artifacts.DefaultDir(), "CatchClaw artifact store")
	runID := set.String("run", "", "Saved scan run ID")
	out := set.String("out", "", "Evidence bundle output path")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	if *runID == "" || *out == "" {
		acceptFail("collect requires --run and --out")
	}
	store, err := artifacts.Open(*storePath)
	if err != nil {
		acceptFail("open run store: %v", err)
	}
	record, err := store.Load(*runID)
	if err != nil {
		acceptFail("load saved run: %v", err)
	}
	bundle := evidence.NewBundle("catchclaw run " + record.ID)
	for _, result := range record.Results {
		target := result.Target.Host
		if result.Target.Port > 0 {
			target = fmt.Sprintf("%s:%d", target, result.Target.Port)
		}
		if len(result.Findings) == 0 {
			item := evidence.NewItem(evidence.KindScanFinding, "catchclaw:"+record.ID, evidence.OutcomeNoViolation, "saved assessment recorded no findings")
			item.Target, item.Component = target, target
			item.WithPayload(cliMustJSON(map[string]any{"run_id": record.ID, "target": target, "findings": 0}))
			item.WithTrust(evidence.TrustThird, "catchclaw")
			item.SetAttribute("mode", "capture")
			if _, err := bundle.Add(item); err != nil {
				acceptFail("add scan result: %v", err)
			}
		}
		for _, finding := range result.Findings {
			outcome := evidence.OutcomeInconclusive
			if strings.EqualFold(finding.Confidence, "confirmed") {
				outcome = evidence.OutcomeViolation
			}
			item := evidence.NewItem(evidence.KindScanFinding, "catchclaw:"+record.ID, outcome, firstNonEmpty(finding.Title, finding.Module, "scanner finding"))
			item.Target, item.Component = target, target
			item.WithPayload(cliMustJSON(finding))
			item.WithTrust(evidence.TrustThird, "catchclaw")
			item.SetAttribute("mode", "capture")
			item.SetAttribute("module", finding.Module)
			item.SetAttribute("severity", finding.Severity.String())
			if _, err := bundle.Add(item); err != nil {
				acceptFail("add scan finding: %v", err)
			}
		}
	}
	if err := bundle.Save(*out); err != nil {
		acceptFail("save evidence bundle: %v", err)
	}
	fmt.Printf("collected %d evidence items from run %s into %s\n", len(bundle.Items), record.ID, *out)
}

func acceptSeal(args []string) {
	set := flag.NewFlagSet("accept seal", flag.ContinueOnError)
	var inputs stringList
	set.Var(&inputs, "in", "Report, bundle, or directory (repeatable)")
	out := set.String("out", "", "Sealed bundle output path")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	inputs = append(inputs, set.Args()...)
	if len(inputs) == 0 || *out == "" {
		acceptFail("seal requires report inputs and --out")
	}
	bundle, notes, err := acceptance.LoadEvidencePaths(inputs, acceptance.EvidenceOptions{})
	if err != nil {
		acceptFail("collect evidence: %v", err)
	}
	if err := bundle.Seal(); err != nil {
		acceptFail("seal evidence bundle: %v", err)
	}
	if err := bundle.Save(*out); err != nil {
		acceptFail("save bundle: %v", err)
	}
	fmt.Printf("sealed %d evidence items into %s\n", len(bundle.Items), *out)
	for _, note := range notes {
		fmt.Println(note)
	}
}

func acceptBadge(args []string) {
	set := flag.NewFlagSet("accept badge", flag.ContinueOnError)
	var keyPaths stringList
	set.Var(&keyPaths, "trust", "Trusted public key PEM (repeatable)")
	out := set.String("out", "", "Offline SVG output path; stdout when omitted")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	if set.NArg() != 1 || len(keyPaths) == 0 {
		acceptFail("badge requires PROFILE and at least one --trust key")
	}
	profile, err := acceptance.LoadProfile(set.Arg(0))
	if err != nil {
		acceptFail("load profile: %v", err)
	}
	trusted := make([]attestation.Trust, 0, len(keyPaths))
	for _, path := range keyPaths {
		key, err := attestation.LoadPublic(path)
		if err != nil {
			acceptFail("load trust key: %v", err)
		}
		trusted = append(trusted, *key)
	}
	result, err := attestation.VerifyProfile(profile, trusted...)
	if err != nil || !result.Valid || !result.Trusted {
		acceptFail("badge requires an intact profile signed by a trusted key")
	}
	label := profile.Decision.Outcome.Label()
	color := "#b42318"
	if profile.Decision.Outcome == acceptance.OutcomeAccept {
		color = "#16803c"
	} else if profile.Decision.Outcome == acceptance.OutcomeHold {
		color = "#b7791f"
	}
	label = xmlEscape(label)
	svg := fmt.Sprintf("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"250\" height=\"28\" role=\"img\" aria-label=\"CatchClaw acceptance %s\"><rect width=\"250\" height=\"28\" rx=\"4\" fill=\"%s\"/><text x=\"125\" y=\"19\" fill=\"white\" font-family=\"sans-serif\" font-size=\"13\" text-anchor=\"middle\">CatchClaw: %s</text></svg>\n", label, color, label)
	if *out == "" {
		fmt.Print(svg)
		return
	}
	if err := os.WriteFile(*out, []byte(svg), 0o644); err != nil {
		acceptFail("write badge: %v", err)
	}
	fmt.Printf("wrote verified offline badge %s (signer %s)\n", *out, result.KeyID)
}

func xmlEscape(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "'", "&apos;").Replace(value)
}

func acceptFederate(args []string) {
	set := flag.NewFlagSet("accept federate", flag.ContinueOnError)
	out := set.String("out", "", "Aggregate summary output path")
	var trustPaths stringList
	set.Var(&trustPaths, "trust", "Trusted public key PEM (repeatable; required)")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	if *out == "" || set.NArg() == 0 || len(trustPaths) == 0 {
		acceptFail("federate requires profile paths, --out, and at least one --trust key")
	}
	trusted := loadTrustedKeys(trustPaths)
	outcomes := map[string]int{}
	profiles := make([]map[string]any, 0, set.NArg())
	for _, path := range set.Args() {
		profile, err := acceptance.LoadProfile(path)
		if err != nil {
			acceptFail("load profile %s: %v", path, err)
		}
		verified, err := attestation.VerifyProfile(profile, trusted...)
		if err != nil || !verified.Valid || !verified.Trusted {
			acceptFail("profile %s is not signed by a trusted key: %v", path, err)
		}
		label := profile.Decision.Outcome.Label()
		outcomes[label]++
		profiles = append(profiles, map[string]any{"profile_id": profile.ProfileID, "subject": profile.Subject.Name + " " + profile.Subject.Version, "outcome": label, "claims": len(profile.Claims)})
	}
	summary := map[string]any{"schema": "catchclaw.federation-summary/v1", "created_at": time.Now().UTC().Format(time.RFC3339), "profile_count": len(profiles), "outcomes": outcomes, "profiles": profiles}
	if err := saveAcceptanceJSON(*out, summary); err != nil {
		acceptFail("write federation summary: %v", err)
	}
	fmt.Printf("aggregated %d profile summaries into %s; no evidence payloads included\n", len(profiles), *out)
}
