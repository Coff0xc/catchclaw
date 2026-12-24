package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func runRisk(args []string, output, diagnostics io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "import":
			return runRiskImport(args[1:], output, diagnostics)
		case "inventory":
			return runRiskInventory(args[1:], output, diagnostics)
		case "assess":
			return runRiskAssess(args[1:], output, diagnostics)
		case "show":
			return runRiskShow(args[1:], output, diagnostics)
		case "plan":
			return runRiskPlan(args[1:], output, diagnostics)
		case "correlate":
			return runRiskCorrelate(args[1:], output, diagnostics)
		case "behavior":
			return runRiskBehavior(args[1:], output, diagnostics)
		case "stream":
			return runRefundStream(args[1:], output, diagnostics)
		case "perimeter":
			return runRiskPerimeter(args[1:], output, diagnostics)
		case "perimeter-verify":
			return runRiskPerimeterVerify(args[1:], output, diagnostics)
		case "supply":
			return runRiskSupply(args[1:], output, diagnostics)
		case "supply-verify":
			return runRiskSupplyVerify(args[1:], output, diagnostics)
		case "workbench":
			return runRiskWorkbench(args[1:], output, diagnostics)
		case "verify":
			return runRiskVerify(args[1:], output, diagnostics)
		case "review":
			return runRiskReview(args[1:], output, diagnostics)
		}
	}
	return errors.New("usage: catchclaw risk <import|inventory|assess|show|plan|correlate|behavior|stream|perimeter|perimeter-verify|supply|supply-verify|workbench|verify|review> [flags]")
}

func runRiskImport(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk import", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	policyPath := set.String("policy", "", "Operator-managed import policy")
	source := set.String("source", "", "Registered source ID")
	region := set.String("region", "", "Authorized destination region")
	input := set.String("input", "", "Local synthetic export")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *policyPath == "" || *source == "" || *region == "" || *input == "" {
		return errors.New("risk import requires --policy, --source, --region and --input")
	}
	config, err := readRiskFile(*policyPath)
	if err != nil {
		return fmt.Errorf("read import policy: %w", err)
	}
	policy, err := ingest.ParsePolicy(config)
	if err != nil {
		return err
	}
	route, err := policy.Authorize(*source, *region)
	if err != nil {
		return err
	}
	data, err := readRiskFile(*input)
	if err != nil {
		return fmt.Errorf("read local export: %w", err)
	}
	batch, err := ingest.Normalize(route, data, time.Now())
	if err != nil {
		return err
	}
	root, err := openRiskOutput(*policyPath, policy)
	if err != nil {
		return fmt.Errorf("open configured output directory: %w", err)
	}
	defer root.Close()
	file, replayed, err := ingest.Publish(root, batch)
	if err != nil {
		return fmt.Errorf("publish normalized batch: %w", err)
	}
	status := "imported"
	if replayed {
		status = "replayed"
	}
	return json.NewEncoder(output).Encode(struct {
		RunID        string `json:"run_id"`
		Completeness string `json:"completeness"`
		Status       string `json:"status"`
		Packet       string `json:"packet"`
		Observations int    `json:"observations"`
	}{batch.Run.RunID, batch.Run.Completeness, status, file, len(batch.Observations)})
}

func openRiskOutput(policyPath string, policy ingest.Policy) (*os.Root, error) {
	dir := policy.OutputDir
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(filepath.Dir(policyPath), dir)
	}
	return os.OpenRoot(dir)
}

func readRiskFile(name string) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	return ingest.ReadBounded(file)
}
