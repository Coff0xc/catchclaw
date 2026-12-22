package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/challenge"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/drift"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

type stringList []string

func (values *stringList) String() string { return strings.Join(*values, ",") }
func (values *stringList) Set(value string) error {
	*values = append(*values, value)
	return nil
}

func flagsFirst(args []string, set *flag.FlagSet) []string {
	flags := make([]string, 0, len(args))
	positionals := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if !strings.HasPrefix(argument, "-") || argument == "-" {
			positionals = append(positionals, argument)
			continue
		}
		nameValue := strings.TrimLeft(argument, "-")
		name, _, hasValue := strings.Cut(nameValue, "=")
		definition := set.Lookup(name)
		if definition == nil {
			flags = append(flags, argument)
			continue
		}
		flags = append(flags, argument)
		boolFlag, isBool := definition.Value.(interface{ IsBoolFlag() bool })
		if hasValue || (isBool && boolFlag.IsBoolFlag()) {
			continue
		}
		if index+1 < len(args) {
			index++
			flags = append(flags, args[index])
		}
	}
	return append(flags, positionals...)
}

func runAccept(args []string) {
	if len(args) == 0 {
		acceptUsage()
		os.Exit(1)
	}
	switch args[0] {
	case "init":
		acceptInit(args[1:])
	case "run":
		acceptRun(args[1:])
	case "show":
		acceptShow(args[1:])
	case "gate":
		acceptGate(args[1:])
	case "keygen":
		acceptKeygen(args[1:])
	case "sign":
		acceptSign(args[1:])
	case "verify":
		acceptVerify(args[1:])
	case "challenge":
		acceptChallenge(args[1:])
	case "collect":
		acceptCollect(args[1:])
	case "seal":
		acceptSeal(args[1:])
	case "badge":
		acceptBadge(args[1:])
	case "federate":
		acceptFederate(args[1:])
	case "help", "-h", "--help":
		acceptUsage()
	default:
		acceptFail("unknown subcommand %q", args[0])
	}
}

func acceptUsage() {
	fmt.Print("Usage: catchclaw accept <COMMAND> [FLAGS]\n\nCommands: init, run, show, gate, keygen, sign, verify, challenge, collect, seal, badge, federate\n")
}

func acceptFail(format string, values ...any) {
	fmt.Fprintf(os.Stderr, "catchclaw accept: "+format+"\n", values...)
	os.Exit(1)
}

func saveAcceptanceJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

func printAcceptanceJSON(value any) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		acceptFail("encode output: %v", err)
	}
	_, _ = os.Stdout.Write(append(data, '\n'))
}

func acceptInit(args []string) {
	set := flag.NewFlagSet("accept init", flag.ContinueOnError)
	bomPath := set.String("bom", "", "CycloneDX or SPDX inventory")
	overlayPath := set.String("overlay", "", "Assurance Overlay YAML or JSON")
	policyPath := set.String("policy", "", "Acceptance policy YAML or JSON")
	name := set.String("name", "", "Subject name when no overlay is supplied")
	version := set.String("version", "", "Subject version when no overlay is supplied")
	out := set.String("out", "plan.json", "Plan output path")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	if *policyPath == "" {
		acceptFail("init requires --policy")
	}
	var inventory *acceptance.Inventory
	var err error
	if *bomPath != "" {
		inventory, err = acceptance.LoadBOM(*bomPath)
		if err != nil {
			acceptFail("load BOM: %v", err)
		}
	}
	var subject acceptance.Subject
	if *overlayPath != "" {
		overlay, loadErr := acceptance.LoadOverlay(*overlayPath)
		if loadErr != nil {
			acceptFail("load overlay: %v", loadErr)
		}
		subjectValue, applyErr := overlay.Apply(inventory)
		if applyErr != nil {
			acceptFail("apply overlay: %v", applyErr)
		}
		subject = *subjectValue
	} else {
		subject = acceptance.Subject{Name: *name, Version: *version}
		if inventory != nil {
			subject.Name = firstNonEmpty(subject.Name, inventory.Name)
			subject.Version = firstNonEmpty(subject.Version, inventory.Version)
			subject.Components, subject.Pins = inventory.Components, inventory.Pins
			subject.BOMDigest, subject.SourceDigest = inventory.Digest, inventory.SourceDigest
		}
	}
	policy, err := acceptance.LoadPolicy(*policyPath)
	if err != nil {
		acceptFail("load policy: %v", err)
	}
	plan, err := acceptance.Compile(subject, *policy)
	if err != nil {
		acceptFail("compile plan: %v", err)
	}
	if err := plan.SavePlan(*out); err != nil {
		acceptFail("save plan: %v", err)
	}
	fmt.Printf("compiled %d claims for %s %s into %s\n", len(plan.Claims), plan.Subject.Name, plan.Subject.Version, *out)
	for _, skipped := range plan.Skipped {
		fmt.Printf("skipped rule %s: %s\n", skipped.RuleID, skipped.Reason)
	}
}

func acceptRun(args []string) {
	set := flag.NewFlagSet("accept run", flag.ContinueOnError)
	planPath := set.String("plan", "", "Compiled acceptance plan")
	overlayPath := set.String("overlay", "", "Assurance Overlay for producer trust")
	var reports stringList
	set.Var(&reports, "reports", "Evidence report file or directory (repeatable)")
	out := set.String("out", "", "Profile output path")
	jsonOutput := set.Bool("json", false, "Emit profile JSON")
	trials := set.Int("trials", 0, "Maximum trial budget")
	seed := set.String("seed", "", "Trial seed metadata")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	if *planPath == "" {
		acceptFail("run requires --plan")
	}
	plan, err := acceptance.LoadPlan(*planPath)
	if err != nil {
		acceptFail("load plan: %v", err)
	}
	importOptions := acceptance.EvidenceOptions{}
	if *overlayPath != "" {
		overlay, loadErr := acceptance.LoadOverlay(*overlayPath)
		if loadErr != nil {
			acceptFail("load overlay: %v", loadErr)
		}
		importOptions = acceptance.OptionsForOverlay(overlay)
	}
	bundle, notes, err := acceptance.LoadEvidencePaths(reports, importOptions)
	if err != nil {
		acceptFail("load evidence: %v", err)
	}
	bundle.Subject = plan.Subject.Name + " " + plan.Subject.Version
	profile, err := acceptance.BuildProfile(context.Background(), plan, bundle, verifier.NewRegistry(), acceptance.Options{TrialBudget: *trials, Seed: *seed}, acceptance.Tool{Name: "catchclaw", Version: buildinfo.Version})
	if err != nil {
		acceptFail("evaluate plan: %v", err)
	}
	for _, note := range notes {
		fmt.Fprintln(os.Stderr, "evidence:", note)
	}
	if *out != "" {
		if err := profile.SaveProfile(*out); err != nil {
			acceptFail("save profile: %v", err)
		}
	}
	if *jsonOutput {
		printAcceptanceJSON(profile)
	} else {
		fmt.Print(profile.Explain())
	}
	if profile.Decision.Outcome != acceptance.OutcomeAccept {
		os.Exit(2)
	}
}

func acceptShow(args []string) {
	set := flag.NewFlagSet("accept show", flag.ContinueOnError)
	explain := set.Bool("explain", true, "Render reviewer explanation")
	jsonOutput := set.Bool("json", false, "Emit profile JSON")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	if set.NArg() != 1 {
		acceptFail("show requires one profile path")
	}
	profile, err := acceptance.LoadProfile(set.Arg(0))
	if err != nil {
		acceptFail("load profile: %v", err)
	}
	if err := profile.CheckIntegrity(); err != nil {
		acceptFail("profile integrity: %v", err)
	}
	if *jsonOutput {
		printAcceptanceJSON(profile)
	} else if *explain {
		fmt.Print(profile.Explain())
	} else {
		fmt.Printf("%s %s %s\n", profile.Subject.Name, profile.Subject.Version, profile.Decision.Outcome.Label())
	}
}

func acceptGate(args []string) {
	set := flag.NewFlagSet("accept gate", flag.ContinueOnError)
	baselinePath := set.String("baseline", "", "Previously accepted profile")
	bundlePath := set.String("bundle", "", "Candidate evidence bundle")
	var trustPaths stringList
	set.Var(&trustPaths, "trust", "Trusted public key PEM (repeatable)")
	var challengePaths stringList
	set.Var(&challengePaths, "challenge", "Challenge JSON file (repeatable)")
	out := set.String("out", "", "Gate report output path")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	if set.NArg() != 1 {
		acceptFail("gate requires one candidate profile path")
	}
	profile, err := acceptance.LoadProfile(set.Arg(0))
	if err != nil {
		acceptFail("load profile: %v", err)
	}
	if err := profile.CheckIntegrity(); err != nil {
		acceptFail("profile integrity: %v", err)
	}
	trusted := loadTrustedKeys(trustPaths)
	verifyProfileForGate(profile, trusted)
	var baseline *acceptance.Profile
	var findings []acceptance.DriftFinding
	var bundle *evidence.Bundle
	if *baselinePath != "" {
		baseline, err = acceptance.LoadProfile(*baselinePath)
		if err != nil {
			acceptFail("load baseline: %v", err)
		}
		if err := baseline.CheckIntegrity(); err != nil {
			acceptFail("baseline integrity: %v", err)
		}
		verifyProfileForGate(baseline, trusted)
	}
	if *bundlePath != "" {
		bundle, err = evidence.LoadBundle(*bundlePath)
		if err != nil {
			acceptFail("load evidence bundle: %v", err)
		}
	}
	if baseline != nil {
		report, compareErr := drift.Compare(baseline, profile, bundle)
		if compareErr != nil {
			acceptFail("compare baseline: %v", compareErr)
		}
		findings = report.Findings
	}
	challenges := make([]acceptance.Challenge, 0, len(challengePaths))
	for _, path := range challengePaths {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			acceptFail("read challenge: %v", readErr)
		}
		var item acceptance.Challenge
		if err := json.Unmarshal(data, &item); err != nil {
			acceptFail("decode challenge: %v", err)
		}
		if item.Signature != nil {
			verified, err := attestation.Verify(&item, trusted...)
			if err != nil || !verified.Valid || (len(trusted) > 0 && !verified.Trusted) {
				acceptFail("challenge %s has an invalid signature: %v", path, err)
			}
		} else {
			acceptFail("challenge %s is unsigned", path)
		}
		challenges = append(challenges, item)
	}
	report, err := acceptance.Gate(profile, findings, challenges, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		acceptFail("evaluate gate: %v", err)
	}
	if *out != "" {
		if err := saveAcceptanceJSON(*out, report); err != nil {
			acceptFail("save gate report: %v", err)
		}
	}
	for _, line := range report.Explain {
		fmt.Println(line)
	}
	if report.Final.Outcome != acceptance.OutcomeAccept {
		os.Exit(2)
	}
}

func acceptKeygen(args []string) {
	set := flag.NewFlagSet("accept keygen", flag.ContinueOnError)
	privatePath := set.String("private", "", "Private key output path")
	publicPath := set.String("public", "", "Public key output path")
	principal := set.String("principal", "", "Key owner label")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	if *privatePath == "" {
		acceptFail("keygen requires --private")
	}
	key, err := attestation.Generate(*principal)
	if err != nil {
		acceptFail("generate key: %v", err)
	}
	if err := key.SavePrivate(*privatePath); err != nil {
		acceptFail("save private key: %v", err)
	}
	if *publicPath != "" {
		if err := key.SavePublic(*publicPath); err != nil {
			acceptFail("save public key: %v", err)
		}
	}
	fmt.Printf("generated %s\n", key.KeyID)
}

func acceptSign(args []string) {
	set := flag.NewFlagSet("accept sign", flag.ContinueOnError)
	keyPath := set.String("key", "", "Ed25519 private key")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	if set.NArg() != 1 || *keyPath == "" {
		acceptFail("sign requires PROFILE and --key")
	}
	profile, err := acceptance.LoadProfile(set.Arg(0))
	if err != nil {
		acceptFail("load profile: %v", err)
	}
	if err := profile.CheckIntegrity(); err != nil {
		acceptFail("profile integrity: %v", err)
	}
	key, err := attestation.LoadPrivate(*keyPath)
	if err != nil {
		acceptFail("load private key: %v", err)
	}
	if err := attestation.Sign(profile, key); err != nil {
		acceptFail("sign profile: %v", err)
	}
	if err := profile.SaveProfile(set.Arg(0)); err != nil {
		acceptFail("save signed profile: %v", err)
	}
	fmt.Printf("signed profile %s with %s\n", profile.ProfileID, key.KeyID)
}

func acceptVerify(args []string) {
	set := flag.NewFlagSet("accept verify", flag.ContinueOnError)
	var keyPaths stringList
	set.Var(&keyPaths, "trust", "Trusted public key PEM (repeatable)")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	if set.NArg() != 1 {
		acceptFail("verify requires one profile or bundle path")
	}
	trusted := make([]attestation.Trust, 0, len(keyPaths))
	for _, path := range keyPaths {
		key, err := attestation.LoadPublic(path)
		if err != nil {
			acceptFail("load trust key: %v", err)
		}
		trusted = append(trusted, *key)
	}
	profile, profileErr := acceptance.LoadProfile(set.Arg(0))
	if profileErr == nil {
		result, err := attestation.VerifyProfile(profile, trusted...)
		if err != nil {
			acceptFail("verify profile: %v", err)
		}
		printAcceptanceJSON(result)
		if !result.Valid || (len(trusted) > 0 && !result.Trusted) {
			os.Exit(2)
		}
		return
	}
	bundle, err := evidence.LoadBundle(set.Arg(0))
	if err != nil {
		acceptFail("input is neither a profile nor valid bundle: %v", profileErr)
	}
	if err := bundle.Validate(); err != nil {
		acceptFail("bundle integrity: %v", err)
	}
	printAcceptanceJSON(bundle.Summarize())
}

func acceptChallenge(args []string) {
	set := flag.NewFlagSet("accept challenge", flag.ContinueOnError)
	profilePath := set.String("profile", "", "Published acceptance profile")
	claimID := set.String("claim", "", "Claim ID to re-evaluate")
	var reports stringList
	set.Var(&reports, "reports", "Challenge evidence file or directory (repeatable)")
	fixturePath := set.String("fixture", "", "Published challenge fixture YAML or JSON")
	actor := set.String("actor", "anonymous", "Challenger label")
	signKey := set.String("sign-key", "", "Optional private key for signed challenge")
	out := set.String("out", "", "Challenge output path")
	set.SetOutput(os.Stderr)
	args = flagsFirst(args, set)
	if err := set.Parse(args); err != nil {
		os.Exit(2)
	}
	if *profilePath == "" && set.NArg() == 1 {
		*profilePath = set.Arg(0)
	}
	if *profilePath == "" {
		acceptFail("challenge requires a profile path")
	}
	profile, err := acceptance.LoadProfile(*profilePath)
	if err != nil {
		acceptFail("load profile: %v", err)
	}
	verifyProfileForGate(profile, nil)
	if err := profile.CheckIntegrity(); err != nil {
		acceptFail("profile integrity: %v", err)
	}
	var expectation *challenge.Expectation
	if *fixturePath != "" {
		fixture, err := challenge.LoadFixture(*fixturePath)
		if err != nil {
			acceptFail("load fixture: %v", err)
		}
		if *claimID == "" {
			*claimID = fixture.ClaimID
		}
		if len(reports) == 0 {
			evidencePath, pathErr := fixture.EvidencePath()
			if pathErr != nil {
				acceptFail("resolve fixture evidence: %v", pathErr)
			}
			if evidencePath != "" {
				reports = append(reports, evidencePath)
			}
		}
		expectation = fixture.Expect
		if *actor == "anonymous" && fixture.Actor != "" {
			*actor = fixture.Actor
		}
	}
	if *claimID == "" {
		acceptFail("challenge requires --claim or fixture claim_id")
	}
	bundle, _, err := acceptance.LoadEvidencePaths(reports, acceptance.EvidenceOptions{})
	if err != nil {
		acceptFail("load evidence: %v", err)
	}
	result, err := challenge.Run(context.Background(), profile, *claimID, bundle, challenge.Options{Actor: *actor, FixturePath: *fixturePath, Expectation: expectation})
	if err != nil {
		acceptFail("run challenge: %v", err)
	}
	if *signKey != "" {
		key, err := attestation.LoadPrivate(*signKey)
		if err != nil {
			acceptFail("load private key: %v", err)
		}
		if err := attestation.Sign(result, key); err != nil {
			acceptFail("sign challenge: %v", err)
		}
	}
	if *out != "" {
		if err := saveAcceptanceJSON(*out, result); err != nil {
			acceptFail("save challenge: %v", err)
		}
	} else {
		printAcceptanceJSON(result)
	}
}

func loadTrustedKeys(paths []string) []attestation.Trust {
	trusted := make([]attestation.Trust, 0, len(paths))
	for _, path := range paths {
		key, err := attestation.LoadPublic(path)
		if err != nil {
			acceptFail("load trust key %s: %v", path, err)
		}
		trusted = append(trusted, *key)
	}
	return trusted
}

func verifyProfileForGate(profile *acceptance.Profile, trusted []attestation.Trust) {
	result, err := attestation.VerifyProfile(profile, trusted...)
	if err != nil || !result.Valid || (len(trusted) > 0 && !result.Trusted) {
		acceptFail("gate requires a valid profile signature from a trusted key when --trust is supplied: %v", err)
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func cliMustJSON(value any) []byte {
	data, err := json.Marshal(value)
	if err != nil {
		acceptFail("encode evidence: %v", err)
	}
	return data
}
