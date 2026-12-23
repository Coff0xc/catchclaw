package inventory

import (
	"net/url"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
)

// AcceptanceOverlay projects directory identity into a new overlay. It carries
// neither producer trust nor grants and never mutates the directory.
func (s Snapshot) AcceptanceOverlay() acceptance.Overlay {
	overlay := acceptance.Overlay{
		Schema:  acceptance.OverlaySchema,
		Subject: acceptance.OverlaySubject{Name: s.Scope.Connector, ProductID: url.PathEscape(s.TenantID) + "/" + url.PathEscape(s.Region) + "/" + url.PathEscape(s.Scope.Environment) + "/" + url.PathEscape(s.Scope.Connector)},
	}
	for _, d := range s.Deployments {
		props := map[string]string{"deployment_id": d.DeploymentID, "asset_id": d.AssetID, "environment": s.Scope.Environment, "ownership": d.Ownership}
		if d.OwnerRef != "" {
			props["owner_ref"] = d.OwnerRef
		}
		overlay.Components = append(overlay.Components, acceptance.OverlayComponent{BOMRef: d.Key, Properties: props})
	}
	return overlay
}
