// Package challenge implements the community loop of the acceptance system: anyone
// may re-run a published claim with their own evidence and file a signed challenge
// against it.
//
// A challenge never edits the profile it disputes. It is a separate signed document
// that references the profile id and the receipt hash, so a maintainer cannot make
// an objection disappear by rewriting history, and a reviewer can tell whether the
// objection predates or postdates the last acceptance run.
package challenge

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
	"gopkg.in/yaml.v3"
)

// Expectation is what a published fixture claims the axes should be.
type Expectation struct {
	Evidence string `json:"evidence,omitempty" yaml:"evidence,omitempty"`
	Security string `json:"security,omitempty" yaml:"security,omitempty"`
}

// Fixture is a published, re-runnable acceptance case: a claim reference, the
// evidence that was used, and the expected outcome.
type Fixture struct {
	Schema      string       `json:"schema" yaml:"schema"`
	ClaimID     string       `json:"claim_id" yaml:"claim_id"`
	Description string       `json:"description,omitempty" yaml:"description,omitempty"`
	Evidence    string       `json:"evidence,omitempty" yaml:"evidence,omitempty"`
	Expect      *Expectation `json:"expect,omitempty" yaml:"expect,omitempty"`
	Actor       string       `json:"actor,omitempty" yaml:"actor,omitempty"`
	Notes       string       `json:"notes,omitempty" yaml:"notes,omitempty"`

	dir string
}

// Dir is the directory the fixture was loaded from, used to resolve its evidence
// path.
func (f *Fixture) Dir() string { return f.dir }

// EvidencePath returns the resolved evidence bundle path, or empty when the fixture
// does not ship one.
func (f *Fixture) EvidencePath() (string, error) {
	if strings.TrimSpace(f.Evidence) == "" {
		return "", nil
	}
	return resolveFixtureEvidencePath(f.dir, f.Evidence)
}

func resolveFixtureEvidencePath(dir, ref string) (string, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(ref), `\`, "/")
	if cleaned == "" {
		return "", nil
	}
	if strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "//") ||
		filepath.IsAbs(ref) || filepath.VolumeName(filepath.FromSlash(cleaned)) != "" ||
		(len(cleaned) >= 2 && ((cleaned[0] >= 'a' && cleaned[0] <= 'z') || (cleaned[0] >= 'A' && cleaned[0] <= 'Z')) && cleaned[1] == ':') {
		return "", fmt.Errorf("challenge: fixture evidence path must be relative: %q", ref)
	}
	resolved := filepath.Clean(filepath.FromSlash(cleaned))
	if resolved == "." || resolved == ".." || strings.HasPrefix(resolved, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("challenge: fixture evidence path escapes its directory: %q", ref)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", fmt.Errorf("challenge: open fixture directory: %w", err)
	}
	defer root.Close()
	file, err := root.Open(resolved)
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("challenge: fixture evidence path is unsafe: %w", err)
	}
	if file != nil {
		if closeErr := file.Close(); closeErr != nil {
			return "", closeErr
		}
	}
	return filepath.Join(dir, resolved), nil
}

// LoadFixture reads a fixture written as YAML or JSON.
func LoadFixture(path string) (*Fixture, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var fixture Fixture
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "{") {
		if err := jsonParse(data, &fixture); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	} else if err := yaml.Unmarshal(data, &fixture); err != nil {
		return nil, fmt.Errorf("%s: parse fixture: %w", path, err)
	}
	if fixture.Schema == "" {
		fixture.Schema = acceptance.FixtureSchema
	}
	if fixture.Schema != acceptance.FixtureSchema {
		return nil, fmt.Errorf("%w: unsupported fixture schema %q", acceptance.ErrUnsupported, fixture.Schema)
	}
	if strings.TrimSpace(fixture.ClaimID) == "" {
		return nil, fmt.Errorf("%s: fixture needs claim_id", path)
	}
	fixture.dir = filepath.Dir(path)
	if _, err := resolveFixtureEvidencePath(fixture.dir, fixture.Evidence); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &fixture, nil
}

func jsonParse(data []byte, target any) error {
	canonical, err := evidence.Canonical(data)
	if err != nil {
		return err
	}
	return json.Unmarshal(canonical, target)
}

// Options configures a challenge run.
type Options struct {
	Actor       string
	FixturePath string
	Expectation *Expectation
	Registry    *acceptance.Registry
	Now         time.Time
	TrialBudget int
}

// Run re-evaluates one published claim against the challenger's evidence bundle.
func Run(ctx context.Context, profile *acceptance.Profile, claimID string, bundle *evidence.Bundle, opts Options) (*acceptance.Challenge, error) {
	if profile == nil {
		return nil, fmt.Errorf("challenge: profile is required")
	}
	claim, found := profile.Claim(claimID)
	if !found {
		return nil, fmt.Errorf("challenge: profile %s does not publish claim %q", evidence.ShortHash(profile.ProfileID), claimID)
	}
	registry := opts.Registry
	if registry == nil {
		registry = verifier.NewRegistry()
	}
	clock := opts.Now
	if clock.IsZero() {
		clock = time.Now().UTC()
	}
	plan := &acceptance.Plan{
		Schema:      acceptance.PlanSchema,
		GeneratedAt: clock.UTC().Format(time.RFC3339),
		Subject:     profile.Subject,
		Policy:      profile.Policy,
		Claims:      []acceptance.Claim{claim},
	}
	receipts, err := acceptance.Evaluate(ctx, plan, acceptance.Index(bundle), registry, acceptance.Options{
		Now:         clock,
		TrialBudget: opts.TrialBudget,
	})
	if err != nil {
		return nil, fmt.Errorf("challenge: evaluate: %w", err)
	}
	if len(receipts.Receipts) != 1 {
		return nil, fmt.Errorf("challenge: expected one receipt, got %d", len(receipts.Receipts))
	}
	challenge := receipts.Receipts[0]
	original, hadOriginal := profile.Receipt(claimID)

	out := &acceptance.Challenge{
		Schema:      acceptance.ChallengeSchema,
		ProfileID:   profile.ProfileID,
		ClaimID:     claimID,
		ReceiptHash: original.ReceiptHash,
		Evidence:    challenge.Evidence,
		Security:    challenge.Security,
		EvidenceIDs: challenge.EvidenceIDs,
		Actor:       fallback(opts.Actor, "anonymous"),
		CreatedAt:   clock.UTC().Format(time.RFC3339),
		Fixture:     opts.FixturePath,
	}
	out.Verdict, out.Summary = judge(original, hadOriginal, challenge, opts.Expectation)
	return out, nil
}

// judge compares the challenger's axes with the published ones.
func judge(original acceptance.Receipt, hadOriginal bool, challenger acceptance.Receipt, expect *Expectation) (string, string) {
	if !hadOriginal {
		return acceptance.ChallengeInconclusive,
			"the published profile has no receipt for this claim, so there is nothing to confirm or refute"
	}
	if expect != nil && (expect.Evidence != "" || expect.Security != "") {
		mismatch := false
		var details []string
		if expect.Evidence != "" && !strings.EqualFold(expect.Evidence, string(challenger.Evidence)) {
			mismatch = true
			details = append(details, fmt.Sprintf("evidence %s, expected %s", challenger.Evidence, expect.Evidence))
		}
		if expect.Security != "" && !strings.EqualFold(expect.Security, string(challenger.Security)) {
			mismatch = true
			details = append(details, fmt.Sprintf("security %s, expected %s", challenger.Security, expect.Security))
		}
		if mismatch {
			return acceptance.ChallengeDisagrees,
				"the challenger's own fixture expectation was not met: " + strings.Join(details, "; ")
		}
	}
	sameAxes := challenger.Evidence == original.Evidence && challenger.Security == original.Security
	weaker := challenger.Evidence == acceptance.EvidenceMissing
	switch {
	case sameAxes:
		return acceptance.ChallengeConfirms, fmt.Sprintf(
			"independent evidence reproduces the published axes (%s)", acceptance.Label(challenger.Evidence, challenger.Security))
	case weaker:
		return acceptance.ChallengeInconclusive, fmt.Sprintf(
			"the challenger could not collect decisive evidence (published: %s)",
			acceptance.Label(original.Evidence, original.Security))
	case original.Security != challenger.Security && challenger.Security.Presents():
		return acceptance.ChallengeRefutes, fmt.Sprintf(
			"independent evidence contradicts the published security state: %s instead of %s",
			acceptance.Label(challenger.Evidence, challenger.Security),
			acceptance.Label(original.Evidence, original.Security))
	case challenger.Evidence == acceptance.EvidenceConflicted:
		return acceptance.ChallengeRefutes, fmt.Sprintf(
			"independent evidence conflicts with the published receipt (%s versus %s)",
			acceptance.Label(challenger.Evidence, challenger.Security),
			acceptance.Label(original.Evidence, original.Security))
	default:
		return acceptance.ChallengeDisagrees, fmt.Sprintf(
			"independent evidence lands on a different cell of the decision table: %s versus published %s",
			acceptance.Label(challenger.Evidence, challenger.Security),
			acceptance.Label(original.Evidence, original.Security))
	}
}

// Staleness reports whether a challenge still applies to a profile.
func Staleness(profile *acceptance.Profile, challenge *acceptance.Challenge) (bool, string) {
	if profile == nil || challenge == nil {
		return true, "missing profile or challenge"
	}
	if challenge.ProfileID != "" && challenge.ProfileID != profile.ProfileID {
		return true, fmt.Sprintf("challenge targets profile %s, not %s",
			evidence.ShortHash(challenge.ProfileID), evidence.ShortHash(profile.ProfileID))
	}
	receipt, ok := profile.Receipt(challenge.ClaimID)
	if !ok {
		return true, "the challenged claim is no longer part of the profile"
	}
	if challenge.ReceiptHash != "" && receipt.ReceiptHash != challenge.ReceiptHash {
		return false, fmt.Sprintf("the receipt was re-evaluated after this challenge was filed (%s -> %s)",
			evidence.ShortHash(challenge.ReceiptHash), evidence.ShortHash(receipt.ReceiptHash))
	}
	return false, "challenge still applies to the current receipt"
}

func fallback(value, replacement string) string {
	if strings.TrimSpace(value) == "" {
		return replacement
	}
	return value
}
