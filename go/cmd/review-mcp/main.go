// Command review-mcp exposes one synthetic, independently verified review
// over stdin/stdout. It does not register with a collector or run tools.
package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
)

const usage = "review-mcp --protocol 2026-07-28|2025-11-25 --dir DIR --plan FILE --policy FILE --trust PUBLIC.pem\n"

func configuration(args []string) (profilereview.Request, string, bool) {
	var req profilereview.Request
	if len(args) != 10 {
		return req, "", false
	}
	var version string
	paths := map[string]*string{"--dir": &req.Dir, "--plan": &req.Plan, "--policy": &req.Policy, "--trust": &req.Trust}
	for i := 0; i < len(args); i += 2 {
		name, value := args[i], args[i+1]
		if name == "--protocol" {
			if version != "" || value != modern && value != legacy {
				return req, "", false
			}
			version = value
			continue
		}
		dst, ok := paths[name]
		if !ok || *dst != "" || value == "" || strings.HasPrefix(value, "--") ||
			strings.HasPrefix(value, `\\`) || strings.HasPrefix(value, "//") || strings.Contains(value, "://") {
			return req, "", false
		}
		full, err := filepath.Abs(value)
		if err != nil || strings.HasPrefix(full, `\\`) || strings.Contains(strings.TrimPrefix(full, filepath.VolumeName(full)), ":") {
			return req, "", false
		}
		*dst = full
	}
	return req, version, version != ""
}

func run(args []string, in io.Reader, out, diagnostic io.Writer) int {
	if len(args) == 1 && args[0] == "--help" {
		_, _ = io.WriteString(diagnostic, usage)
		return 0
	}
	req, version, ok := configuration(args)
	if !ok {
		_, _ = io.WriteString(diagnostic, usage)
		return 1
	}
	source := newSource(req, time.Now)
	if !serve(in, out, version, source.read) {
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
