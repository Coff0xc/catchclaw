package ticket

import "github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"

// SyntheticDirectory registers the same approvals and recipients for the
// local exercise on both sides. No uploaded document can populate it.
func SyntheticDirectory(missing bool) Directory {
	d := Directory{Scope: catalog.Scope{TenantID: "example-enterprise", Region: "eu-demo", Environment: "prod-sim"},
		Requester: "triage-desk", Approver: "independent-change-board",
		// Independently pinned approval records. The file supplied to
		// --approval cannot introduce or extend these grants.
		Approvals: map[string]string{
			"live-review-1":   "sha256:f50f1a0f721158747d064a4ef86755949bfbdf11814e4103599cbf2254212aac",
			"secondary-fix-1": "sha256:b865d9991bfa7d903d3561ee28b1fc88fdb88048b1df54e190c15c5d4590e95e",
			"followup-2":      "sha256:fae44e0843bc2072df4906b11f54de1c1a2417e57e4d28b25d2f98d64dee34e8",
		},
		Routes: []Route{
			{DeploymentID: "mcp-live", BindingID: "mcp-live-v1", Owner: "owner-mcp-live", Backup: "backup-mcp-live"},
			{DeploymentID: "mcp-unknown", BindingID: "mcp-unknown-v1", Owner: "owner-mcp-unknown", Backup: "eu-duty-queue"},
			{DeploymentID: "deployment-support-mcp", BindingID: "support-mcp-binding-v1", Owner: "team-support-mcp", Backup: "eu-duty-queue"},
		}}
	if !missing {
		d.Routes = append(d.Routes, Route{DeploymentID: "mcp-secondary", BindingID: "mcp-secondary-v1", Owner: "owner-mcp-secondary", Backup: "eu-duty-queue"})
	}
	return d
}
