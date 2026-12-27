package ingest

import "time"

const PerimeterReviewPurpose = "perimeter_posture_review"

// AuthorizePerimeterReview permits only previously supplied local asset,
// gateway and independent external-observation evidence. No collection,
// probing or business canary schema is available on this route.
func (p Policy) AuthorizePerimeterReview(sourceID, destinationRegion string) (Route, error) {
	return p.authorizeLocalReview(sourceID, destinationRegion, PerimeterReviewPurpose,
		IngressAssetsSchema, IngressGatewaySchema, IngressObserverSchema)
}

func NormalizePerimeterReview(route Route, data []byte, receivedAt time.Time) (Batch, error) {
	return normalizeLocalReview(route, data, receivedAt, PerimeterReviewPurpose)
}
