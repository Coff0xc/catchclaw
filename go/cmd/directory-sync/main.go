// Command directory-sync validates local, pinned SCIM projections. It has
// no HTTP client, server, credentials, endpoint arguments or remote mode.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/identity"
)

const usage = `directory-sync --example NEW_FOLDER
directory-sync --identity FILE --tenant ID --region ID --environment ID (--status | --since sha256:...)
directory-sync --identity FILE --tenant ID --region ID --environment ID --manifest FILE --expected-manifest sha256:... --pages FOLDER [--publish --expected-changes sha256:...]

Preview is read-only. Publish only a separately approved change digest.
仅处理本地导出。先预览，独立核对变更摘要后再发布。See docs/enterprise/directory-sync.md.`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, diagnostics io.Writer) int {
	fs := flag.NewFlagSet("directory-sync", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opt identity.SyncRequest
	var status bool
	var example, since string
	fs.StringVar(&opt.ConfigPath, "identity", "", "")
	fs.StringVar(&opt.Scope.TenantID, "tenant", "", "")
	fs.StringVar(&opt.Scope.Region, "region", "", "")
	fs.StringVar(&opt.Scope.Environment, "environment", "", "")
	fs.StringVar(&opt.ManifestPath, "manifest", "", "")
	fs.StringVar(&opt.ManifestDigest, "expected-manifest", "", "")
	fs.StringVar(&opt.PagesPath, "pages", "", "")
	fs.BoolVar(&opt.Publish, "publish", false, "")
	fs.StringVar(&opt.ExpectedChanges, "expected-changes", "", "")
	fs.BoolVar(&status, "status", false, "")
	fs.StringVar(&since, "since", "", "")
	fs.StringVar(&example, "example", "", "")
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(out, usage)
		return 0
	}
	invalid := func() int { fmt.Fprintln(diagnostics, usage); return 2 }
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return invalid()
	}
	// Each option has exactly one value. Reject repeated pins and ambiguous mode switches.
	rawFlags := 0
	for i := 0; i < len(args); i++ {
		rawFlags++
		if !strings.Contains(args[i], "=") {
			switch args[i] {
			case "--status", "-status", "--publish", "-publish":
			default:
				i++
			}
		}
	}
	if rawFlags != fs.NFlag() {
		return invalid()
	}
	if example != "" {
		if fs.NFlag() != 1 {
			return invalid()
		}
		digest, err := createExample(example)
		if err != nil {
			fmt.Fprintln(diagnostics, "sync_example_requires_new_local_folder")
			return 1
		}
		if json.NewEncoder(out).Encode(map[string]string{"state": "example", "manifest_digest": digest}) != nil {
			return 1
		}
		return 0
	}
	if opt.ConfigPath == "" || opt.Scope.TenantID == "" || opt.Scope.Region == "" || opt.Scope.Environment == "" {
		return invalid()
	}
	var result any
	var err error
	switch {
	case since != "":
		if fs.NFlag() != 5 {
			return invalid()
		}
		result, err = identity.DirectoryChanges(opt.ConfigPath, opt.Scope, since)
	case status:
		if fs.NFlag() != 5 {
			return invalid()
		}
		result, err = identity.DirectoryStatus(opt.ConfigPath, opt.Scope)
	case opt.ManifestPath == "" || opt.ManifestDigest == "" || opt.PagesPath == "" || opt.Publish != (opt.ExpectedChanges != "") ||
		!opt.Publish && fs.NFlag() != 7 || opt.Publish && fs.NFlag() != 9:
		return invalid()
	default:
		result, err = identity.SyncDirectory(opt)
	}
	if err != nil {
		fmt.Fprintln(diagnostics, err)
		return 1
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return 1
	}
	return 0
}
