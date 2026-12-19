// Package catchclaw exposes an embeddable, local-first assessment engine.
//
// The package is a stable boundary over the scanner used by the CatchClaw CLI
// and MCP server. Callers can provide their own module registry, run scans,
// and consume JSON-friendly result types without importing internal packages.
package catchclaw
