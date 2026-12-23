package ingest

import "strings"

const (
	IngressAssetsSchema   = "catchclaw.ingress-assets-export/v1"
	IngressGatewaySchema  = "catchclaw.ingress-gateway-export/v1"
	IngressObserverSchema = "catchclaw.ingress-observer-export/v1"
	IngressAssetKind      = "ingress_asset"
	IngressGatewayKind    = "ingress_gateway"
	IngressObserverKind   = "ingress_observation"
)

// IngressBinding identifies one enterprise-owned incarnation of a route. The
// route reference can be reused after a migration, so it cannot identify an
// asset without both the endpoint and the binding.
type IngressBinding struct {
	EndpointID string `json:"endpoint_id"`
	BindingID  string `json:"binding_id"`
	RouteRef   string `json:"route_ref"`
}

func (b IngressBinding) Valid() bool {
	return IngressReference(b.EndpointID) && IngressReference(b.BindingID) && IngressReference(b.RouteRef)
}

func IngressReference(s string) bool {
	return s != "" && len(s) <= 128 && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.:", r))
	}) == -1
}

type IngressAsset struct {
	IngressBinding
	Protocol           string `json:"protocol"`
	DeploymentID       string `json:"deployment_id"`
	AssetRef           string `json:"asset_ref"`
	OwnerRef           string `json:"owner_ref"`
	ExpectedVisibility string `json:"expected_visibility"`
}

func (a IngressAsset) Valid() bool {
	return a.IngressBinding.Valid() && (a.Protocol == "agent_api" || a.Protocol == "mcp") &&
		IngressReference(a.DeploymentID) && IngressReference(a.AssetRef) && IngressReference(a.OwnerRef) && ingressVisibility(a.ExpectedVisibility)
}

type IngressGateway struct {
	IngressBinding
	EffectiveRevision string `json:"effective_revision"`
	Visibility        string `json:"visibility"`
	Authentication    string `json:"authentication"`
}

func (g IngressGateway) Valid() bool {
	return g.IngressBinding.Valid() && IngressReference(g.EffectiveRevision) && ingressVisibility(g.Visibility) && ingressAuthentication(g.Authentication)
}

type IngressObserver struct {
	IngressBinding
	Visibility     string `json:"visibility"`
	Authentication string `json:"authentication"`
}

func (o IngressObserver) Valid() bool {
	return o.IngressBinding.Valid() && (ingressVisibility(o.Visibility) || o.Visibility == "unknown") &&
		ingressAuthentication(o.Authentication) && (o.Visibility == "public" || o.Authentication == "unknown")
}

func ingressVisibility(v string) bool { return v == "public" || v == "private" }

func ingressAuthentication(v string) bool {
	return v == "required" || v == "optional" || v == "none" || v == "unknown"
}

func ingressProjection[T any](x export, kind string, unpack func(T) (recordMetadata, bool)) ([]record, error) {
	if x.StartedAt == nil || x.EndedAt == nil {
		return nil, failure("invalid_export", "ingress exports require a collection window")
	}
	return projection(x, kind, func(v T) (recordMetadata, bool) {
		meta, valid := unpack(v)
		return meta, valid && IngressReference(meta.EventID) && meta.ObservedAt != nil &&
			!meta.ObservedAt.Before(*x.StartedAt) && !meta.ObservedAt.After(*x.EndedAt)
	})
}

func ingressAssetRecords(x export) ([]record, error) {
	return ingressProjection(x, IngressAssetKind, func(v struct {
		recordMetadata
		IngressAsset
	}) (recordMetadata, bool) {
		return v.recordMetadata, v.Valid()
	})
}

func ingressGatewayRecords(x export) ([]record, error) {
	return ingressProjection(x, IngressGatewayKind, func(v struct {
		recordMetadata
		IngressGateway
	}) (recordMetadata, bool) {
		return v.recordMetadata, v.Valid()
	})
}

func ingressObserverRecords(x export) ([]record, error) {
	return ingressProjection(x, IngressObserverKind, func(v struct {
		recordMetadata
		IngressObserver
	}) (recordMetadata, bool) {
		return v.recordMetadata, v.Valid()
	})
}
