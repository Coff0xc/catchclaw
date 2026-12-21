// Package acceptance is the product center of CatchClaw: it turns scattered
// evidence about an AI product into a small set of reproducible release
// decisions.
//
// The model has two independent axes.
//
// Evidence answers "how good is the data behind this claim?":
//
//	verified   the reviewer can reproduce or recompute it locally
//	supported  coherent evidence exists, but this reviewer did not reproduce it
//	missing    the evidence the claim needs is absent
//	conflicted the evidence disagrees with itself or with its producer
//
// Security answers "what does the data say?":
//
//	satisfied   the security property holds in the observed configuration
//	violated    the property is demonstrably false
//	unknown     no determination is possible
//	constrained a safety limit stopped the test from going further
//
// The two axes are never collapsed into a score. A release decision is the
// policy-quantified conjunction of every claim's position on both axes, plus an
// explanation that a reviewer can read in two minutes.
//
// Nothing in this package performs network access. Evidence collection is a
// separate concern (the scan, mcp, skillscan and oob commands, or any external
// producer); acceptance only ever reasons about evidence that already exists.
package acceptance
