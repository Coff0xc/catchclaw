// Command catchclaw-perimeter-review reconciles previously supplied,
// authorized local asset, gateway and independent observation evidence.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/localreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr, time.Now); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, output, diagnostics io.Writer, clock func() time.Time) error {
	flags := flag.NewFlagSet("catchclaw-perimeter-review", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	demo := flags.Bool("demo", false, "run the embedded synthetic posture review")
	registrationPath := flags.String("registration", "", "local approved perimeter review registration JSON")
	evidencePath := flags.String("evidence", "", "local asset, gateway and independent observation evidence JSON")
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
	registration, evidence := perimeter.PostureReviewSample()
	now := clock().UTC()
	if !*demo {
		var err error
		registration, err = localreview.ReadFile(*registrationPath)
		if err != nil {
			return err
		}
		if err := perimeter.ValidatePostureRegistration(registration, now); err != nil {
			return err
		}
		evidence, err = localreview.ReadFile(*evidencePath)
		if err != nil {
			return err
		}
	}
	report, err := perimeter.EvaluatePostureReview(registration, evidence, now)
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
