package perimeter

import _ "embed"

//go:embed testdata/posture-review/registration.json
var postureRegistrationSample []byte

//go:embed testdata/posture-review/evidence.json
var postureEvidenceSample []byte

// PostureReviewSample returns detached synthetic local capture documents.
func PostureReviewSample() ([]byte, []byte) {
	return append([]byte(nil), postureRegistrationSample...), append([]byte(nil), postureEvidenceSample...)
}
