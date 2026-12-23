package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

type riskQueryFlags struct {
	policy, region, environment, connector, at string
}

func addRiskQueryFlags(set *flag.FlagSet) *riskQueryFlags {
	q := addRiskScopeFlags(set)
	set.StringVar(&q.at, "at", "", "Observation cutoff (RFC3339)")
	return q
}

func addRiskScopeFlags(set *flag.FlagSet) *riskQueryFlags {
	q := new(riskQueryFlags)
	set.StringVar(&q.policy, "policy", "", "Operator-managed import policy")
	set.StringVar(&q.region, "region", "", "Authorized local region")
	set.StringVar(&q.environment, "environment", "", "Deployment environment")
	set.StringVar(&q.connector, "connector", "", "Scoped connector")
	return q
}

func (q *riskQueryFlags) open(withCutoff bool) (inventory.Query, ingest.Policy, *os.Root, error) {
	var query inventory.Query
	if q.policy == "" || q.region == "" || q.environment == "" || q.connector == "" {
		return query, ingest.Policy{}, nil, errors.New("query requires --policy, --region, --environment and --connector")
	}
	if withCutoff {
		if q.at == "" {
			return query, ingest.Policy{}, nil, errors.New("query requires an --at cutoff")
		}
		at, err := time.Parse(time.RFC3339, q.at)
		if err != nil {
			return query, ingest.Policy{}, nil, fmt.Errorf("parse observation cutoff: %w", err)
		}
		query.At = at.UTC()
	}
	data, err := readRiskFile(q.policy)
	if err != nil {
		return query, ingest.Policy{}, nil, err
	}
	policy, err := ingest.ParsePolicy(data)
	if err != nil {
		return query, policy, nil, err
	}
	if q.region != policy.Region || policy.DataClass != "synthetic" || policy.Purpose != "risk_assessment" {
		return query, policy, nil, errors.New("query is outside the configured synthetic risk-assessment route")
	}
	query.TenantID, query.Region = policy.TenantID, q.region
	query.Scope = ingest.Scope{Environment: q.environment, Connector: q.connector}
	for _, source := range policy.Sources {
		if source.Scope == query.Scope {
			root, err := openRiskOutput(q.policy, policy)
			return query, policy, root, err
		}
	}
	return query, policy, nil, errors.New("query scope has no registered sources")
}

func (q *riskQueryFlags) load() (inventory.Query, ingest.Policy, []ingest.Batch, error) {
	query, policy, root, err := q.open(true)
	if err != nil {
		return query, policy, nil, err
	}
	defer root.Close()
	batches, err := ingest.LoadPackets(root, policy, query.Region, query.Scope)
	return query, policy, batches, err
}

func runRiskInventory(args []string, output, diagnostics io.Writer) error {
	set := flag.NewFlagSet("risk inventory", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	flags := addRiskQueryFlags(set)
	overlay := set.String("overlay-out", "", "Write a new acceptance overlay containing directory identities")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 {
		return errors.New("unexpected inventory arguments")
	}
	query, policy, batches, err := flags.load()
	if err != nil {
		return err
	}
	snapshot, err := inventory.At(query, policy.Sources, batches)
	if err != nil {
		return err
	}
	if *overlay != "" {
		f, err := os.OpenFile(*overlay, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		writeErr := json.NewEncoder(f).Encode(snapshot.AcceptanceOverlay())
		closeErr := f.Close()
		if err := errors.Join(writeErr, closeErr); err != nil {
			_ = os.Remove(*overlay)
			return err
		}
	}
	return json.NewEncoder(output).Encode(snapshot)
}
