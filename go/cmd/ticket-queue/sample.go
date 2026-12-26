package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/workbench"
)

func directory(missing bool) ticket.Directory {
	d := ticket.Directory{Scope: catalog.Scope{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim"},
		Requester: "triage-desk", Approver: "independent-change-board",
		// Independently pinned approval records. The file supplied to
		// --approval cannot introduce or extend these grants.
		Approvals: map[string]string{
			"live-review-1":   "sha256:f50f1a0f721158747d064a4ef86755949bfbdf11814e4103599cbf2254212aac",
			"secondary-fix-1": "sha256:b865d9991bfa7d903d3561ee28b1fc88fdb88048b1df54e190c15c5d4590e95e",
			"followup-2":      "sha256:fae44e0843bc2072df4906b11f54de1c1a2417e57e4d28b25d2f98d64dee34e8",
		},
		Routes: []ticket.Route{
			{DeploymentID: "mcp-live", BindingID: "mcp-live-v1", Owner: "owner-mcp-live", Backup: "backup-mcp-live"},
			{DeploymentID: "mcp-unknown", BindingID: "mcp-unknown-v1", Owner: "owner-mcp-unknown", Backup: "eu-duty-queue"},
			{DeploymentID: "deployment-support-mcp", BindingID: "support-mcp-binding-v1", Owner: "team-support-mcp", Backup: "eu-duty-queue"},
		}}
	if !missing {
		d.Routes = append(d.Routes, ticket.Route{DeploymentID: "mcp-secondary", BindingID: "mcp-secondary-v1", Owner: "owner-mcp-secondary", Backup: "eu-duty-queue"})
	}
	return d
}

// Use only the workbench's built-in synthetic material and its normal
// ticket bundle evaluator. Neither a workspace nor a listener is opened.
func localReview(scenario string) ([]byte, ticket.Report, error) {
	var raw, out bytes.Buffer
	if err := workbench.Run([]string{"--analyze", "ticket", "--scenario", scenario}, &raw, io.Discard); err != nil {
		return nil, ticket.Report{}, errors.New("unknown synthetic ticket scenario")
	}
	var bundle struct {
		Exchange json.RawMessage `json:"exchange"`
	}
	if json.Unmarshal(raw.Bytes(), &bundle) != nil || len(bundle.Exchange) == 0 {
		return nil, ticket.Report{}, errors.New("invalid built-in ticket material")
	}
	// The existing analysis entry takes a file, so use a private temporary
	// copy and remove it on both success and failure.
	f, err := os.CreateTemp("", "catchclaw-ticket-*.json")
	if err != nil {
		return nil, ticket.Report{}, errors.New("cannot stage synthetic input")
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, writeErr := f.Write(raw.Bytes())
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		return nil, ticket.Report{}, errors.New("cannot save synthetic input")
	}
	err = workbench.Run([]string{"--analyze", "ticket", "--input", f.Name()}, &out, io.Discard)
	var r ticket.Report
	if err != nil || json.Unmarshal(out.Bytes(), &r) != nil {
		return nil, ticket.Report{}, errors.New("failed to reconcile original synthetic reports")
	}
	return bundle.Exchange, r, nil
}
