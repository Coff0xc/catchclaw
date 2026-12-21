// Package evidence implements the normalized evidence envelope used by the
// CatchClaw acceptance system.
//
// Evidence is the input to a release decision. An Item records what was
// observed, who produced it, how it travelled into the bundle, what was
// redacted, and a digest of the underlying payload so that a reviewer can
// re-verify integrity locally instead of trusting a summary.
//
// Two properties matter for acceptance:
//
//   - Determinism. Bundle and item identifiers are derived from a canonical
//     JSON encoding (see canonical.go), so the same evidence always produces
//     the same identifiers across machines that follow the documented rules.
//   - Verifiability. Item.Integrity recomputes payload digests from inline or
//     file-backed payloads. Evidence that cannot be recomputed is still
//     usable, but it can only ever support a claim, never verify it.
//
// This package never performs network access and never invents payload
// content: a digest mismatch is reported, never repaired.
package evidence
