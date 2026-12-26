// Command recheck compares signed local receipt reuse with native acceptance.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/recheck"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "recheck:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("recheck", flag.ContinueOnError)
	flags.SetOutput(stderr)
	initDir := flags.String("init", "", "create a new synthetic receiver directory with disposable signing keys")
	sample := flags.Bool("sample", false, "print the baseline synthetic request")
	scenario := flags.String("scenario", "", "print a synthetic request by name")
	receiver := flags.String("receiver", "", "independent receiver JSON file")
	state := flags.String("state", "", "existing private directory for disposable results")
	input := flags.String("input", "", "request JSON file or - for stdin")
	full := flags.Bool("full", false, "run native full evaluation without reading or writing state")
	compare := flags.Bool("compare", false, "also run and count an independent full evaluation")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if *initDir != "" || *sample || *scenario != "" {
		if flags.NFlag() != 1 {
			return errors.New("initialization and samples must be requested separately")
		}
		if *initDir != "" {
			return recheck.Init(*initDir)
		}
		if *sample {
			*scenario = "default"
		}
		raw, err := recheck.Scenario(*scenario)
		if err != nil {
			return err
		}
		_, err = stdout.Write(append(raw, '\n'))
		return err
	}
	if *input == "" || *receiver == "" || *receiver == "-" || (*state != "") == *full || *compare && *full {
		return errors.New("expected --receiver FILE --input FILE and either --state DIR [--compare] or --full")
	}
	if *input != "-" {
		f, err := os.Open(*input)
		if err != nil {
			return err
		}
		defer f.Close()
		stdin = f
	}
	data, err := ingest.ReadBounded(stdin)
	if err != nil {
		return err
	}
	var root *os.Root
	if *state != "" {
		root, err = os.OpenRoot(*state)
		if err != nil {
			return err
		}
		defer root.Close()
	}
	result, err := recheck.Run(context.Background(), *receiver, data, root, *compare)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
