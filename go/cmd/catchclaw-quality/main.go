// Command catchclaw-quality replays a local synthetic detection-quality corpus
// through the authorized asset classification path and reports a candidate gate.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/detectionquality"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

var errGateFailed = errors.New("detection quality gate failed")

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, output, diagnostics io.Writer) error {
	flags := flag.NewFlagSet("catchclaw-quality", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	corpusPath := flags.String("corpus", "", "local synthetic corpus JSON (default embedded benchmark)")
	labelsPath := flags.String("labels", "", "local independently labeled JSON (default embedded benchmark)")
	review := flags.Bool("review", false, "evaluate versioned inventory evidence-review items")
	limits := detectionquality.DefaultThresholds()
	flags.Float64Var(&limits.MinPrecision, "min-precision", limits.MinPrecision, "minimum precision for each sufficient class")
	flags.Float64Var(&limits.MinRecall, "min-recall", limits.MinRecall, "minimum recall for each sufficient class")
	flags.Float64Var(&limits.MinSourceCoverage, "min-source-coverage", limits.MinSourceCoverage, "minimum fraction of registered sources received")
	flags.IntVar(&limits.MaxKnownAbstentions, "max-known-abstentions", limits.MaxKnownAbstentions, "maximum abstentions on sufficient labels")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || (*corpusPath == "") != (*labelsPath == "") {
		return errors.New("provide both --corpus and --labels, or use the embedded synthetic benchmark")
	}
	corpus, labels := detectionquality.BuiltInCorpus()
	if *review {
		corpus, labels = detectionquality.BuiltInReviewCorpus()
	}
	if *corpusPath != "" {
		var err error
		corpus, err = readLocal(*corpusPath)
		if err != nil {
			return err
		}
		labels, err = readLocal(*labelsPath)
		if err != nil {
			return err
		}
	}
	if *review {
		report, err := detectionquality.EvaluateReview(corpus, labels, limits)
		return writeReport(output, report, report.Passed, err)
	}
	report, err := detectionquality.Evaluate(corpus, labels, limits)
	return writeReport(output, report, report.Passed, err)
}

func writeReport(output io.Writer, report any, passed bool, err error) error {
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return err
	}
	if !passed {
		return errGateFailed
	}
	return nil
}

func readLocal(path string) ([]byte, error) {
	if strings.Contains(path, "://") || strings.HasPrefix(path, "//") || strings.HasPrefix(path, `\\`) {
		return nil, errors.New("quality documents must be local regular files")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > ingest.MaxInputBytes {
		return nil, errors.New("quality document is unavailable or exceeds the local limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("quality document is unavailable")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("quality document changed while opening")
	}
	return ingest.ReadBounded(f)
}
