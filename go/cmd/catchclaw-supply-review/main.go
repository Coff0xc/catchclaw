// Command catchclaw-supply-review evaluates operator-authorized local
// component inventory, independent deployed versions and vendor statements.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr, time.Now); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, output, diagnostics io.Writer, clock func() time.Time) error {
	flags := flag.NewFlagSet("catchclaw-supply-review", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	demo := flags.Bool("demo", false, "run the embedded synthetic advisory review")
	registrationPath := flags.String("registration", "", "local approved review registration JSON")
	evidencePath := flags.String("evidence", "", "local inventory, deployment and advisory evidence JSON")
	format := flags.String("format", "json", "report format: json or html")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *demo && (*registrationPath != "" || *evidencePath != "") ||
		!*demo && (*registrationPath == "" || *evidencePath == "") {
		return errors.New("choose --demo or --registration FILE --evidence FILE")
	}
	if *format != "json" && *format != "html" {
		return errors.New("choose --format json or --format html")
	}
	registration, evidence := supply.PatchReviewSample()
	now := clock().UTC()
	if !*demo {
		var err error
		registration, err = readLocal(*registrationPath)
		if err != nil {
			return err
		}
		if err := supply.ValidatePatchRegistration(registration, now); err != nil {
			return err
		}
		evidence, err = readLocal(*evidencePath)
		if err != nil {
			return err
		}
	}
	report, err := supply.EvaluatePatchReview(registration, evidence, now)
	if err != nil {
		return err
	}
	if *format == "html" {
		return renderHTML(output, report)
	}
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

func readLocal(path string) ([]byte, error) {
	if strings.Contains(path, "://") || strings.HasPrefix(path, "//") || strings.HasPrefix(path, `\\`) {
		return nil, errors.New("supply review requires local regular files")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > ingest.MaxInputBytes {
		return nil, errors.New("supply review file unavailable or exceeds size limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("supply review file unavailable")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("supply review file changed while opening")
	}
	return ingest.ReadBounded(f)
}
