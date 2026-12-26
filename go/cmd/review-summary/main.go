// Command review-summary emits a bounded summary of a newly computed local
// gate. It neither publishes a comment nor reads a gate report from a PR.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/reviewsummary"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/attestation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const usage = "review-summary --profile FILE --trust PUBLIC.pem [--challenge FILE] [--reviewer-trust PUBLIC.pem] [--markdown-out NEW_FILE]\nStrict mode also requires --strict --authorization FILE --plan FILE --baseline FILE --bundle FILE [--overlay FILE] and all input public keys via --trust." + correctionUsage
const maxProfile = 16 << 20

type list []string

func (l *list) String() string { return "" }
func (l *list) Set(path string) error {
	if path == "" || len(*l) >= reviewsummary.MaxChallenges {
		return errors.New("invalid file list")
	}
	*l = append(*l, path)
	return nil
}

type options struct {
	corrections                                                         corrections
	candidate, baseline, plan, bundle, overlay, authorization, markdown string
	keys, reviewers, challenges                                         list
	strict                                                              bool
}

func (o *options) parse(args []string) error {
	flags := flag.NewFlagSet("review-summary", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&o.candidate, "profile", "", "signed candidate")
	flags.StringVar(&o.markdown, "markdown-out", "", "new summary file")
	flags.Var(&o.keys, "trust", "publisher public key, repeatable")
	flags.Var(&o.reviewers, "reviewer-trust", "local challenge public key, repeatable")
	flags.Var(&o.challenges, "challenge", "signed challenge, repeatable")
	flags.BoolVar(&o.strict, "strict", false, "check pinned release inputs")
	flags.StringVar(&o.authorization, "authorization", "", "release authorization")
	flags.StringVar(&o.baseline, "baseline", "", "pinned baseline profile")
	flags.StringVar(&o.plan, "plan", "", "compiled plan")
	flags.StringVar(&o.bundle, "bundle", "", "candidate bundle")
	flags.StringVar(&o.overlay, "overlay", "", "actual plan overlay")
	o.corrections.register(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || o.candidate == "" || len(o.keys) == 0 ||
		len(o.keys) > reviewsummary.MaxKeys || len(o.reviewers) > reviewsummary.MaxKeys {
		return errors.New("expected signed inputs and trust")
	}
	if o.strict {
		if o.authorization == "" || o.plan == "" || o.baseline == "" || o.bundle == "" || len(o.reviewers) > 0 {
			return errors.New("strict review requires all pinned inputs")
		}
	} else if o.authorization != "" || o.plan != "" || o.baseline != "" || o.bundle != "" || o.overlay != "" {
		return errors.New("strict review required")
	}
	return o.corrections.validate(o.strict, len(o.challenges))
}

func local(path string) bool {
	return path != "" && !strings.HasPrefix(path, `\\`) && !strings.HasPrefix(path, "//") && !strings.Contains(path, "://")
}

func regular(path string, max int64) bool {
	if !local(path) {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= max
}

func document(path string, max int64, dest any) bool {
	if !regular(path, max) {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) > max || !utf8.Valid(raw) || bytes.Count(raw, []byte("{")) > 65536 ||
		bytes.Count(raw, []byte("[")) > 65536 || bytes.Count(raw, []byte(",")) > 262144 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dest) != nil || !json.Valid(raw) {
		return false
	}
	original, a := evidence.HashJSON(raw)
	parsed, b := evidence.HashValue(dest)
	return a == nil && b == nil && original == parsed
}

func keys(paths list) ([]attestation.Trust, bool) {
	var trusted []attestation.Trust
	for _, path := range paths {
		if !regular(path, 16<<10) {
			return nil, false
		}
		key, err := attestation.LoadPublic(path)
		if err != nil {
			return nil, false
		}
		trusted = append(trusted, *key)
	}
	return trusted, true
}

func (o options) load(req *reviewsummary.Request, at time.Time) bool {
	in := &req.Inputs
	in.At = at.UTC()
	var ok bool
	in.Trusted, ok = keys(o.keys)
	if !ok {
		return false
	}
	req.ReviewerTrust, ok = keys(o.reviewers)
	if !ok {
		return false
	}
	in.Candidate = &acceptance.Profile{}
	if !document(o.candidate, maxProfile, in.Candidate) {
		return false
	}
	for _, file := range o.challenges {
		var c acceptance.Challenge
		if !document(file, 128<<10, &c) {
			return false
		}
		in.Challenges = append(in.Challenges, c)
	}
	if !o.strict {
		return true
	}
	req.Authorization = &attestation.ReleaseAuthorization{}
	in.Baseline = &acceptance.Profile{}
	in.Plan = &acceptance.Plan{}
	if !document(o.authorization, 1<<20, req.Authorization) || !document(o.baseline, maxProfile, in.Baseline) ||
		!document(o.plan, maxProfile, in.Plan) || in.Plan.Validate() != nil || !regular(o.bundle, evidence.MaxBundleBytes) {
		return false
	}
	var err error
	if o.corrections.active() {
		if !o.corrections.load(req, o.bundle) {
			return false
		}
	} else if in.Bundle, err = evidence.LoadBundle(o.bundle); err != nil {
		return false
	}
	if o.overlay != "" {
		if !regular(o.overlay, 1<<20) {
			return false
		}
		in.Overlay, err = acceptance.LoadOverlay(o.overlay)
	}
	return err == nil
}

func publish(path string, data []byte) bool {
	if !local(path) {
		return false
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	n, writeErr := f.Write(data)
	closeErr := f.Close()
	return writeErr == nil && closeErr == nil && n == len(data)
}

func run(args []string, out, diagnostic io.Writer, at time.Time) int {
	var o options
	if err := o.parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(out, usage)
			return 0
		}
		fmt.Fprintln(diagnostic, usage)
		return 1
	}
	var req reviewsummary.Request
	if !o.load(&req, at) {
		fmt.Fprintln(diagnostic, "Cannot load bounded local review inputs.")
		return 1
	}
	artifact, err := o.corrections.prepare(&req)
	if err != nil {
		fmt.Fprintln(diagnostic, "Cannot prepare correction.", err)
		return 1
	}
	result, err := reviewsummary.Evaluate(req)
	if err != nil {
		fmt.Fprintln(diagnostic, "Review verification or gate recomputation failed.")
		return 1
	}
	if artifact != nil && !artifact.save() {
		fmt.Fprintln(diagnostic, "A new writable local correction file is required.")
		return 1
	}
	if o.markdown != "" && !publish(o.markdown, result.Markdown) {
		fmt.Fprintln(diagnostic, "A new writable local Markdown output is required.")
		return 1
	}
	if n, err := out.Write(result.JSON); err != nil || n != len(result.JSON) {
		return 1
	}
	if !result.Accepted {
		return 2
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now().UTC())) }
