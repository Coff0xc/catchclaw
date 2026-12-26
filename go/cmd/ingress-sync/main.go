// Command ingress-sync receives authorized synthetic ingress exports offline.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/feedsync"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "ingress-sync:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("ingress-sync", flag.ContinueOnError)
	flags.SetOutput(stderr)
	sample := flags.Bool("sample", false, "print the default synthetic exercise")
	scenario := flags.String("scenario", "", "print a named synthetic exercise")
	part := flags.String("part", "", "print input (default), contract or delivery for the exercise")
	input := flags.String("input", "", "input JSON file or - for stdin")
	state := flags.String("state", "", "existing private state directory for offline deliveries")
	contract := flags.String("contract", "", "receiver contract file, required with --state")
	at := flags.String("at", "", "receiver effective cutoff in RFC3339, required with --state")
	known := flags.String("known-at", "", "receiver knowledge cutoff in RFC3339, required with --state")
	legacy := flags.Bool("perimeter", false, "emit the native ingress-risk report of a complete stateless replay")
	workload := flags.String("workload", "", "independent local synthetic workload broker directory, requires persistent sync")
	status := flags.Bool("status-only", false, "require an ingress.status lease, empty delivery and unchanged source cutoffs")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	specified := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "workload" {
			specified = true
		}
	})
	if (specified || *status) && (*workload == "" || *workload == "-") {
		return errors.New("expected an independent --workload directory")
	}
	persist := *state != "" || *contract != "" || *at != "" || *known != "" || specified
	if *sample || *scenario != "" {
		if *sample && *scenario != "" || persist || *input != "" || *legacy {
			return errors.New("choose exactly one exercise or an input file")
		}
		if *sample {
			*scenario = "default"
		}
		if *part == "" {
			*part = "input"
		}
		raw, err := feedsync.ScenarioPart(*scenario, *part)
		if err != nil {
			return err
		}
		_, err = stdout.Write(append(raw, '\n'))
		return err
	}
	if *input == "" || *part != "" {
		return errors.New("use --sample, --scenario NAME or --input FILE")
	}
	if persist && (*state == "" || *contract == "" || *contract == "-" || *at == "" || *known == "" || *legacy) {
		return errors.New("persistent sync requires --state DIR --contract FILE --input DELIVERY --at TIME --known-at TIME")
	}
	raw, err := readInput(*input, stdin)
	if err != nil {
		if specified {
			return errors.New("protected delivery unavailable")
		}
		return err
	}
	var result feedsync.Report
	if persist {
		effective, e := time.Parse(time.RFC3339Nano, *at)
		if e != nil {
			return errors.New("invalid receiver --at cutoff")
		}
		available, e := time.Parse(time.RFC3339Nano, *known)
		if e != nil {
			return errors.New("invalid receiver --known-at cutoff")
		}
		root, e := os.OpenRoot(*state)
		if e != nil {
			if specified {
				return errors.New("protected state unavailable")
			}
			return e
		}
		defer root.Close()
		if specified {
			readContract := func() ([]byte, error) { return readInput(*contract, stdin) }
			event, failure := feedsync.ReceiveProtected(root, readContract, raw, effective, available, *workload, *status, stdout)
			if json.NewEncoder(stderr).Encode(event) != nil {
				return errors.New("protected outcome logging failed")
			}
			return failure
		}
		policy, e := readInput(*contract, stdin)
		if e != nil {
			return e
		}
		result, err = feedsync.Sync(root, policy, raw, effective, available)
	} else {
		result, err = feedsync.Evaluate(raw)
	}
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if *legacy {
		if result.State != "complete" {
			return errors.New("incomplete source windows require the full sync report")
		}
		return enc.Encode(result.Perimeter)
	}
	return enc.Encode(result)
}

func readInput(name string, stdin io.Reader) ([]byte, error) {
	if name == "-" {
		return ingest.ReadBounded(stdin)
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ingest.ReadBounded(f)
}
