package supply

import _ "embed"

//go:embed testdata/patch-review/registration.json
var patchRegistrationSample []byte

//go:embed testdata/patch-review/evidence.json
var patchEvidenceSample []byte

// PatchReviewSample returns synthetic, vendor/deployment-independent local
// materials suitable for exercising the exact review entry point.
func PatchReviewSample() ([]byte, []byte) {
	return append([]byte(nil), patchRegistrationSample...), append([]byte(nil), patchEvidenceSample...)
}
