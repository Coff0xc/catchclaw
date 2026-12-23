// Command pilot-report compares local labels and read-only observation metadata.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/pilot"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, out, diagnostics io.Writer) error {
	if len(args) > 0 && args[0] == "field" {
		return runField(args[1:], out, diagnostics, time.Now().UTC())
	}
	fs := flag.NewFlagSet("pilot-report", flag.ContinueOnError)
	fs.SetOutput(diagnostics)
	labelPath := fs.String("labels", "", "frozen label document")
	observationPath := fs.String("observations", "", "paired observation metadata")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *labelPath == "" || *observationPath == "" || fs.NArg() != 0 {
		return fmt.Errorf("--labels and --observations are required")
	}
	var labels pilot.Labels
	labelRaw, err := readDocument(*labelPath, &labels)
	if err != nil {
		return err
	}
	var observations pilot.Observations
	if _, err := readDocument(*observationPath, &observations); err != nil {
		return err
	}
	labelDigest, err := evidence.HashJSON(labelRaw)
	if err != nil {
		return err
	}
	report, err := pilot.Compare(labels, labelDigest, observations)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

func readDocument(path string, target any) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := ingest.ReadBounded(f)
	if err != nil {
		return nil, err
	}
	return raw, ingest.DecodeDocument(raw, target)
}
