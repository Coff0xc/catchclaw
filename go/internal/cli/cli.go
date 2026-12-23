package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/artifacts"
	"github.com/Coff0xc/catchclaw/go/internal/baseline"
	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/internal/config"
	"github.com/Coff0xc/catchclaw/go/internal/core"
	"github.com/Coff0xc/catchclaw/go/internal/exploit"
	"github.com/Coff0xc/catchclaw/go/internal/exploit/modules"
	"github.com/Coff0xc/catchclaw/go/internal/mcpserver"
	"github.com/Coff0xc/catchclaw/go/internal/nuclei"
	"github.com/Coff0xc/catchclaw/go/internal/oob"
	"github.com/Coff0xc/catchclaw/go/internal/osint"
	"github.com/Coff0xc/catchclaw/go/internal/report"
	"github.com/Coff0xc/catchclaw/go/internal/scan"
	"github.com/Coff0xc/catchclaw/go/internal/skillscan"
)

const Version = buildinfo.Version

func Banner() {
	art := `
     ╔═╗╔═╗╔╦╗╔═╗╦ ╦╔═╗╦  ╔═╗╦ ╦
     ║  ╠═╣ ║ ║  ╠═╣║  ║  ╠═╣║║║
     ╚═╝╩ ╩ ╩ ╚═╝╩ ╩╚═╝╩═╝╩ ╩╚╩╝
`
	fmt.Print("\033[31;1m" + art + "\033[0m")
	fmt.Printf("    \033[31;1mCatchClaw\033[0m v%s — Open-source AI Security Acceptance (Go)\n", Version)
	fmt.Printf("    Written authorization required worldwide. Unauthorized use is illegal. See LEGAL.md\n\n")
}

func Run() {
	if len(os.Args) < 2 {
		Banner()
		printUsage()
		os.Exit(1)
	}

	if os.Args[1] == "mcp" {
		protoOut := os.Stdout
		os.Stdout = os.Stderr
		runMCPWithOutput(os.Args[2:], protoOut)
		return
	}

	if os.Args[1] != "runs" && os.Args[1] != "accept" && os.Args[1] != "localize" && os.Args[1] != "risk" {
		Banner()
	}

	switch os.Args[1] {
	case "accept":
		runAccept(os.Args[2:])
	case "risk":
		if err := runRisk(os.Args[2:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "catchclaw risk:", err)
			os.Exit(1)
		}
	case "localize":
		if err := localize(os.Args[2:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "catchclaw localize:", err)
			os.Exit(1)
		}
	case "scan":
		runScan(os.Args[2:])
	case "exploit":
		runExploit(os.Args[2:])
	case "chain":
		runChain(os.Args[2:])
	case "list":
		runList(os.Args[2:])
	case "runs":
		runRuns(os.Args[2:])
	case "config":
		runConfig(os.Args[2:])
	case "discover":
		runDiscover(os.Args[2:])
	case "nuclei":
		runNuclei(os.Args[2:])
	case "skillscan":
		runSkillScan(os.Args[2:])
	case "oob":
		runOOB(os.Args[2:])
	case "osint":
		runOsint(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("CatchClaw v%s (Go)\n", Version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Printf("Unknown command: %s\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(`Usage: catchclaw <COMMAND> [FLAGS]

Authorized testing only. Prior written authorization required for every target.
Unauthorized access is illegal in every applicable jurisdiction. You assume all legal risk.
See LEGAL.md and LICENSE. This is not legal advice.

Commands:
  accept     Build, inspect, sign, and gate AI security acceptance profiles
  localize   Render decision facts in a supported display language
  risk       Assess offline evidence, preview repairs, and correlate activity
  scan       Full security scan (DAG orchestrated)
  exploit    Run specific exploit chains
  chain      Run multi-stage attack chains only (state-passing)
  discover   Port scan and platform fingerprinting
  nuclei     Run Nuclei templates
  skillscan  Scan a local skill/plugin package for supply-chain threats
  oob        Start a local out-of-band callback listener
  osint      Search Shodan / FOFA / Hunter for exposed AI platforms
  list       List all registered exploit modules
  runs       List, inspect, or export locally stored scan runs
  config     Show current configuration
  version    Show version

Scan Flags:
  -t, --target <HOST:PORT>     Target address
      --targets <SPEC>         Multi-target: comma,CIDR,IP range
  -f, --targets-file <FILE>    Target file (one per line)
      --token <TOKEN>          Auth token
      --token-named <N=V>      Named token for multi-identity modules (repeatable)
      --timeout <SECS>         Request timeout (default 10)
  -o, --output <FILE>          Report output path
      --format <FMT>           Output: json | html | markdown | sarif (default json)
      --concurrency <N>        Max concurrency (default 10)
      --tls                    Use HTTPS/WSS
      --tls-verify             Verify TLS certificates (default: skip)
      --callback <URL>         SSRF callback URL
      --oob                    Start a local OOB callback listener for this scan
      --oob-listen <ADDR>      OOB bind address (default 127.0.0.1:0)
      --oob-public <URL>       Public callback base; {port} is expanded
      --oob-wait <SECS>        Seconds to wait for a callback (default 3)
      --profile <NAME>         Scan profile from config
      --severity-filter <SEV>  Filter: critical,high,medium,low,info
      --baseline <FILE>        Compare against a saved baseline snapshot
      --save-baseline <FILE>   Write/update a baseline snapshot after the scan
      --store <DIR>            Save this run to a local artifact store
      --fail-on <SPEC>         Exit 2 when matched: severity,confirmed,new,escalated,any
      --dry-run                Preview execution plan
      --config <FILE>          Config file path
      --platform <PLATFORM>    Target platform
      --skill-path <PATH>      Local skill/plugin package to analyze with scan modules
      --plugins <PATH>         Declarative plugin YAML/JSON file or directory (repeatable)

Exploit Flags:
  -t, --target <HOST:PORT>     Target address
      --token <TOKEN>          Auth token
      --chain-id <ID>          Run single chain node
      --concurrency <N>        Max concurrency (default 10)
      --tls                    Use HTTPS/WSS

Discover Flags:
  -t, --target <HOST>          Target host
      --ports <PORTS>          Comma-separated ports (default: common)
      --timeout <SECS>         Timeout (default 5)

Nuclei Flags:
  -t, --target <URL>           Target URL
      --templates <DIR>        Templates directory (default: ./nuclei-templates)
      --token <TOKEN>          Value for {{token}} template variables
      --var <NAME=VALUE>       Additional template variable (repeatable)
      --severity <LIST>        Filter: critical,high,medium,low,info
      --concurrency <N>        Template workers (default 8)
      --list                   List loaded templates

OSINT Flags:
      --engine <NAME>          shodan | fofa | hunter
      --query <DORK>           Raw engine query
      --platform <NAME>        Use built-in dork for an AI platform
      --size <N>               Max results (default/max 100)
      --json                   JSON output
      --list-dorks             List built-in platform dorks
  Env keys: SHODAN_API_KEY, FOFA_EMAIL + FOFA_KEY, HUNTER_API_KEY

OOB Flags:
      --listen <ADDR>          Bind address (default 127.0.0.1:0)
      --public <URL>           Public base URL; {port} is expanded
      --timeout <SECS>         Wait timeout (default 60)
      --label <NAME>           Callback path label
      --json                   Emit one JSON result after the wait

Plugins:
      --plugins <PATH>         Declarative YAML/JSON checks and chains (repeatable)
  Env: CATCHCLAW_PLUGINS=<path1><path-separator><path2>

Runs Flags:
  runs list [--store <DIR>] [--json]
  runs show [--store <DIR>] [--format <FMT>] [-o <FILE>] <RUN_ID>
      --store <DIR>            Store path (default: CATCHCLAW_STORE or user config dir)
      --format <FMT>           Export format: json | html | markdown | sarif
  Env: CATCHCLAW_STORE=<DIR>

Acceptance Flags:
  accept init --bom <FILE> --overlay <FILE> --policy <FILE> --out <FILE>
  accept run --plan <FILE> [--reports <PATH>]... [--out <PROFILE>]
  accept show <PROFILE> [--explain|--json]
  accept gate <PROFILE> [--trust <PUBLIC_KEY>] [--baseline <PROFILE>] [--bundle <BUNDLE>] [--challenge <FILE>]...
  accept keygen --private <FILE> [--public <FILE>]
  accept sign <PROFILE> --key <PRIVATE_KEY>
  accept verify <PROFILE|BUNDLE> [--trust <PUBLIC_KEY>]...
  accept challenge <PROFILE> --claim <ID> --reports <PATH>...
  accept collect --run <RUN_ID> [--store <DIR>] --out <BUNDLE>
  accept seal --in <REPORT_OR_BUNDLE>... --out <BUNDLE>
  accept badge <PROFILE> --trust <PUBLIC_KEY> [--out <SVG>]
  accept federate --trust <PUBLIC_KEY>... --out <SUMMARY> <PROFILE>...
`)
}

func envPluginPaths() []string {
	raw := strings.TrimSpace(os.Getenv("CATCHCLAW_PLUGINS"))
	if raw == "" {
		return nil
	}
	var paths []string
	for _, part := range strings.Split(raw, string(os.PathListSeparator)) {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			paths = append(paths, trimmed)
		}
	}
	return paths
}

func withEnvPlugins(paths []string) []string {
	combined := append([]string{}, envPluginPaths()...)
	return append(combined, paths...)
}

func loadPlugins(paths []string) error {
	if len(paths) == 0 {
		return nil
	}
	result, err := modules.LoadPluginPaths(paths)
	if err != nil {
		return err
	}
	fmt.Printf("\033[32m[+]\033[0m Loaded plugins: %d check(s), %d chain(s) (%d file(s))\n",
		result.Checks, result.Chains, result.Files)
	return nil
}

func runRuns(args []string) {
	if len(args) == 0 {
		fmt.Println("\033[31m[!]\033[0m Usage: catchclaw runs <list|show> [flags]")
		os.Exit(1)
	}
	switch args[0] {
	case "list":
		runRunsList(args[1:])
	case "show":
		runRunsShow(args[1:])
	default:
		fmt.Printf("\033[31m[!]\033[0m Unknown runs subcommand: %s\n", args[0])
		os.Exit(1)
	}
}

func runRunsList(args []string) {
	fs := flag.NewFlagSet("runs list", flag.ExitOnError)
	storeDir := fs.String("store", artifacts.DefaultDir(), "Local artifact store directory")
	jsonOut := fs.Bool("json", false, "Emit JSON")
	fs.Parse(args)

	store, err := artifacts.Open(*storeDir)
	if err != nil {
		fmt.Printf("\033[31m[!]\033[0m %v\n", err)
		os.Exit(1)
	}
	entries, err := store.List()
	if err != nil {
		fmt.Printf("\033[31m[!]\033[0m %v\n", err)
		os.Exit(1)
	}
	if *jsonOut {
		data, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			fmt.Printf("\033[31m[!]\033[0m %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(data))
		return
	}
	if len(entries) == 0 {
		fmt.Printf("\033[36m[*]\033[0m No saved runs in %s\n", store.Root())
		return
	}
	fmt.Printf("\033[36m[*]\033[0m Saved runs in %s (%d)\n\n", store.Root(), len(entries))
	fmt.Printf("  %-28s %-32s %-7s %-8s %-9s %-5s %s\n", "ID", "CREATED", "TARGETS", "FINDINGS", "CONFIRMED", "RISK", "HIGHEST")
	for _, entry := range entries {
		highest := entry.HighestSeverity
		if highest == "" {
			highest = "-"
		}
		fmt.Printf("  %-28s %-32s %-7d %-8d %-9d %-5d %s\n",
			entry.ID, entry.CreatedAt, entry.Targets, entry.Findings, entry.Confirmed, entry.RiskScore, highest)
	}
}

func runRunsShow(args []string) {
	fs := flag.NewFlagSet("runs show", flag.ExitOnError)
	storeDir := fs.String("store", artifacts.DefaultDir(), "Local artifact store directory")
	format := fs.String("format", "json", "Export format: json|html|markdown|sarif")
	output := fs.String("o", "", "Export path (required for non-JSON formats)")
	fs.StringVar(output, "output", "", "Export path (required for non-JSON formats)")
	fs.Parse(args)
	if fs.NArg() != 1 {
		fmt.Println("\033[31m[!]\033[0m Usage: catchclaw runs show [flags] <RUN_ID>")
		os.Exit(1)
	}
	id := fs.Arg(0)
	normalized, ok := normalizeReportFormat(*format)
	if !ok {
		fmt.Printf("\033[31m[!]\033[0m Unsupported format %q\n", *format)
		os.Exit(1)
	}
	store, err := artifacts.Open(*storeDir)
	if err != nil {
		fmt.Printf("\033[31m[!]\033[0m %v\n", err)
		os.Exit(1)
	}
	record, err := store.Load(id)
	if err != nil {
		fmt.Printf("\033[31m[!]\033[0m %v\n", err)
		os.Exit(1)
	}
	if *output != "" {
		if err := writeReports(record.Results, *output, normalized); err != nil {
			fmt.Printf("\033[31m[!]\033[0m %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\033[32m[+]\033[0m Run %s exported to %s (%s)\n", id, *output, normalized)
		return
	}
	if normalized != "json" {
		fmt.Println("\033[31m[!]\033[0m Non-JSON formats require -o/--output")
		os.Exit(1)
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		fmt.Printf("\033[31m[!]\033[0m %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(data))
}

func runList(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	var plugins []string
	fs.Func("plugins", "Plugin YAML/JSON file or directory (repeatable)", func(value string) error {
		if strings.TrimSpace(value) != "" {
			plugins = append(plugins, strings.TrimSpace(value))
		}
		return nil
	})
	fs.Parse(args)
	plugins = withEnvPlugins(plugins)
	if len(plugins) > 0 {
		if err := loadPlugins(plugins); err != nil {
			fmt.Printf("\033[31m[!]\033[0m %v\n", err)
			os.Exit(1)
		}
	}
	exploit.PrintModules()
}

type scanFlags struct {
	target         string
	targets        string
	targetsFile    string
	token          string
	tokenNamed     []string
	timeout        int
	output         string
	format         string
	concurrency    int
	tls            bool
	tlsVerify      bool
	callback       string
	oob            bool
	oobListen      string
	oobPublic      string
	oobWait        int
	profile        string
	severityFilter string
	baselineFile   string
	saveBaseline   string
	storeDir       string
	failOn         string
	dryRun         bool
	configFile     string
	platform       string
	skillPath      string
	plugins        []string
}

func parseScanFlags(args []string) *scanFlags {
	f := &scanFlags{}
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	fs.StringVar(&f.target, "t", "", "Target host:port")
	fs.StringVar(&f.target, "target", "", "Target host:port")
	fs.StringVar(&f.targets, "targets", "", "Multi-target spec")
	fs.StringVar(&f.targetsFile, "f", "", "Target file")
	fs.StringVar(&f.targetsFile, "targets-file", "", "Target file")
	fs.StringVar(&f.token, "token", "", "Auth token")
	fs.Func("token-named", "Named token NAME=VALUE (repeatable)", func(value string) error {
		f.tokenNamed = append(f.tokenNamed, value)
		return nil
	})
	fs.IntVar(&f.timeout, "timeout", 0, "Timeout seconds")
	fs.StringVar(&f.output, "o", "", "Output file")
	fs.StringVar(&f.output, "output", "", "Output file")
	fs.StringVar(&f.format, "format", "json", "Output format")
	fs.IntVar(&f.concurrency, "concurrency", 0, "Concurrency")
	fs.BoolVar(&f.tls, "tls", false, "Use TLS")
	fs.BoolVar(&f.tlsVerify, "tls-verify", false, "Verify TLS certificates")
	fs.StringVar(&f.callback, "callback", "", "SSRF callback URL")
	fs.BoolVar(&f.oob, "oob", false, "Start a local OOB callback listener")
	fs.StringVar(&f.oobListen, "oob-listen", "127.0.0.1:0", "OOB bind address")
	fs.StringVar(&f.oobPublic, "oob-public", "", "Public OOB callback base URL")
	fs.IntVar(&f.oobWait, "oob-wait", 3, "Seconds to wait for an OOB callback")
	fs.StringVar(&f.profile, "profile", "", "Scan profile")
	fs.StringVar(&f.severityFilter, "severity-filter", "", "Severity filter")
	fs.StringVar(&f.baselineFile, "baseline", "", "Baseline snapshot to compare against")
	fs.StringVar(&f.saveBaseline, "save-baseline", "", "Write updated baseline snapshot")
	fs.StringVar(&f.storeDir, "store", "", "Save this run to a local artifact store")
	fs.StringVar(&f.failOn, "fail-on", "", "Exit 2 when findings match: severity,confirmed,new,escalated,any")
	fs.BoolVar(&f.dryRun, "dry-run", false, "Dry run")
	fs.StringVar(&f.configFile, "config", "", "Config file")
	fs.StringVar(&f.platform, "platform", "", "Target platform")
	fs.StringVar(&f.skillPath, "skill-path", "", "Local skill/plugin package path")
	fs.Func("plugins", "Plugin YAML/JSON file or directory (repeatable)", func(value string) error {
		if strings.TrimSpace(value) != "" {
			f.plugins = append(f.plugins, strings.TrimSpace(value))
		}
		return nil
	})
	fs.Parse(args)
	return f
}

func runScan(args []string) {
	f := parseScanFlags(args)

	fileCfg := config.LoadDefault()
	if f.configFile != "" {
		cfg, err := config.LoadFile(f.configFile)
		if err != nil {
			fmt.Printf("\033[31m[!]\033[0m Failed to load config %s: %v\n", f.configFile, err)
			os.Exit(1)
		}
		fileCfg = cfg
		fmt.Printf("\033[32m[+]\033[0m Loaded config from %s\n", f.configFile)
	}

	if f.profile != "" {
		if err := fileCfg.ApplyProfile(f.profile); err != nil {
			fmt.Printf("\033[31m[!]\033[0m %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\033[32m[+]\033[0m Using profile: %s\n", f.profile)
	}

	useTLS := f.tls || (fileCfg.Target != nil && fileCfg.Target.TLS)
	level := config.LogInfo
	cfg := fileCfg.Merge(f.token, 0, 0, useTLS, f.callback, level)
	applyNamedTokens(cfg, f.tokenNamed)
	if f.timeout > 0 {
		cfg.Timeout = time.Duration(f.timeout) * time.Second
	}
	if f.concurrency > 0 {
		cfg.Concurrency = f.concurrency
	}
	if f.tlsVerify {
		cfg.TLSSkipVerify = false
	}
	if f.skillPath != "" {
		cfg.Payload.File = f.skillPath
	}

	var allTargets []core.Target
	if f.target != "" {
		allTargets = append(allTargets, core.ParseTargets(f.target, useTLS)...)
	}
	if f.targets != "" {
		allTargets = append(allTargets, core.ParseTargets(f.targets, useTLS)...)
	}
	if f.targetsFile != "" {
		targets, err := core.ParseTargetsFile(f.targetsFile, useTLS)
		if err != nil {
			fmt.Printf("\033[31m[!]\033[0m Failed to read targets file %s: %v\n", f.targetsFile, err)
			os.Exit(1)
		}
		allTargets = append(allTargets, targets...)
	}
	explicitTargetFlags := f.target != "" || f.targets != "" || f.targetsFile != ""
	if !explicitTargetFlags && fileCfg.Target != nil && strings.TrimSpace(fileCfg.Target.Host) != "" {
		port := fileCfg.Target.Port
		if port == 0 {
			port = 80
			if useTLS {
				port = 443
			}
		}
		if port < 1 || port > 65535 {
			fmt.Printf("\033[31m[!]\033[0m Invalid target.port in config: %d\n", port)
			os.Exit(1)
		}
		allTargets = append(allTargets, core.Target{
			Host: strings.TrimSpace(fileCfg.Target.Host), Port: port, UseTLS: useTLS,
		})
	}

	if len(allTargets) == 0 {
		fmt.Println("\033[31m[!]\033[0m No targets specified. Use -t, --targets, or -f")
		os.Exit(1)
	}

	targetToken := f.token
	if targetToken == "" {
		targetToken = cfg.Token
	}
	for i := range allTargets {
		allTargets[i].Token = targetToken
	}

	if f.platform != "" {
		p := parsePlatform(f.platform)
		for i := range allTargets {
			allTargets[i].Platform = p
		}
	}

	reportFormat, formatOK := normalizeReportFormat(f.format)
	if !formatOK {
		fmt.Printf("\033[31m[!]\033[0m Unsupported report format %q (use json|html|markdown|sarif)\n", f.format)
		os.Exit(1)
	}
	if _, err := severitySet(f.severityFilter); err != nil {
		fmt.Printf("\033[31m[!]\033[0m %v\n", err)
		os.Exit(1)
	}
	failSpec, err := parseFailOn(f.failOn)
	if err != nil {
		fmt.Printf("\033[31m[!]\033[0m %v\n", err)
		os.Exit(1)
	}
	f.plugins = withEnvPlugins(f.plugins)
	if len(f.plugins) > 0 {
		if err := loadPlugins(f.plugins); err != nil {
			fmt.Printf("\033[31m[!]\033[0m %v\n", err)
			os.Exit(1)
		}
	}
	if f.oob && f.callback != "" {
		fmt.Println("\033[31m[!]\033[0m Use either --callback or --oob, not both")
		os.Exit(1)
	}
	if f.oob && len(allTargets) != 1 {
		fmt.Println("\033[31m[!]\033[0m --oob requires exactly one target so callbacks can be attributed")
		os.Exit(1)
	}

	if f.dryRun {
		printScanConfig(cfg, allTargets)
		printDryRun(cfg)
		return
	}

	var oobServer *oob.Server
	if f.oob {
		var err error
		oobServer, err = oob.Start(f.oobListen, f.oobPublic)
		if err != nil {
			fmt.Printf("\033[31m[!]\033[0m Failed to start OOB listener: %v\n", err)
			os.Exit(1)
		}
		defer oobServer.Close()
		cfg.CallbackURL = oobServer.URL("scan")
		fmt.Printf("\033[36m[*]\033[0m OOB callback URL: %s\n", cfg.CallbackURL)
	}

	printScanConfig(cfg, allTargets)

	var results []*core.ScanResult
	if len(allTargets) == 1 {
		results = append(results, scan.RunFullScan(allTargets[0], cfg))
	} else {
		results = scan.RunMultiScan(allTargets, cfg)
	}
	for _, result := range results {
		if len(result.Errors) > 0 {
			for _, scanErr := range result.Errors {
				fmt.Printf("\033[31m[!]\033[0m Scan incomplete for %s: %s\n", result.Target, scanErr)
			}
			os.Exit(1)
		}
	}
	if oobServer != nil {
		waitSeconds := f.oobWait
		if waitSeconds < 0 {
			waitSeconds = 0
		}
		if waitSeconds > 60 {
			waitSeconds = 60
		}
		waitCtx, cancel := context.WithTimeout(context.Background(), time.Duration(waitSeconds)*time.Second)
		hit, observed := oobServer.Wait(waitCtx)
		cancel()
		if observed {
			results[0].Findings = append(results[0].Findings, oobFinding(results[0].Target, hit))
			for index := range results[0].Findings {
				if results[0].Findings[index].Module == "c2_exfil" {
					results[0].Findings[index] = results[0].Findings[index].WithConfirmed()
				}
			}
			fmt.Printf("\033[31m[+]\033[0m OOB callback observed: %s %s from %s\n",
				hit.Method, hit.Path, hit.RemoteAddr)
		} else {
			fmt.Printf("\033[33m[!]\033[0m No OOB callback observed within %ds\n", waitSeconds)
		}
	}
	for _, result := range results {
		if f.severityFilter != "" {
			filterFindings(result, f.severityFilter)
		}
	}

	var baselineDiff *baseline.Diff
	var baselineSnapshot *baseline.Snapshot
	if f.baselineFile != "" {
		loaded, err := baseline.Load(f.baselineFile)
		if err != nil {
			fmt.Printf("\033[31m[!]\033[0m Failed to load baseline %s: %v\n", f.baselineFile, err)
			os.Exit(1)
		}
		baselineSnapshot = loaded
		baselineDiff = baseline.Compare(baselineSnapshot, results)
		baselineDiff.BaselineFile = f.baselineFile
		for _, result := range results {
			result.Baseline = baselineDiff.DeltaFor(result.Target.String())
		}
		fmt.Printf("\033[36m[*]\033[0m Baseline diff: %d new, %d resolved, %d unchanged, %d escalated\n",
			len(baselineDiff.New), len(baselineDiff.Resolved), len(baselineDiff.Unchanged), len(baselineDiff.Escalated))
		for _, finding := range baselineDiff.New {
			fmt.Printf("  \033[31m[NEW]\033[0m [%s] %s (%s)\n", finding.Severity.String(), finding.Title, finding.Module)
		}
		for _, finding := range baselineDiff.Escalated {
			fmt.Printf("  \033[33m[ESC]\033[0m [%s] %s (%s)\n", finding.Severity.String(), finding.Title, finding.Module)
		}
		for _, entry := range baselineDiff.Resolved {
			fmt.Printf("  \033[32m[FIX]\033[0m [%s] %s (%s)\n", entry.Severity.String(), entry.Title, entry.Module)
		}
	}
	if f.saveBaseline != "" {
		previous := baselineSnapshot
		if previous == nil {
			loaded, err := baseline.LoadOptional(f.saveBaseline)
			if err != nil {
				fmt.Printf("\033[31m[!]\033[0m Failed to load existing baseline %s: %v\n", f.saveBaseline, err)
				os.Exit(1)
			}
			previous = loaded
		}
		next := baseline.Update(previous, results)
		if err := next.Save(f.saveBaseline); err != nil {
			fmt.Printf("\033[31m[!]\033[0m Failed to save baseline %s: %v\n", f.saveBaseline, err)
			os.Exit(1)
		}
		fmt.Printf("\033[32m[+]\033[0m Baseline saved to %s (%d findings)\n", f.saveBaseline, len(next.Entries))
	}

	if f.output != "" {
		if err := writeReports(results, f.output, reportFormat); err != nil {
			fmt.Printf("\033[31m[!]\033[0m Failed to write report: %v\n", err)
		} else {
			fmt.Printf("\n\033[32m[+]\033[0m Report saved to %s (%s)\n", f.output, reportFormat)
		}
	}
	if f.storeDir != "" {
		store, err := artifacts.Open(f.storeDir)
		if err != nil {
			fmt.Printf("\033[31m[!]\033[0m %v\n", err)
			os.Exit(1)
		}
		record, path, err := store.Save(results)
		if err != nil {
			fmt.Printf("\033[31m[!]\033[0m %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\033[32m[+]\033[0m Run saved: %s (%s)\n", record.ID, path)
	}
	if f.failOn != "" {
		triggered, reason := evaluateFailOn(failSpec, results, baselineDiff)
		if triggered {
			fmt.Printf("\033[31m[GATE] FAIL:\033[0m %s (--fail-on %s)\n", reason, f.failOn)
			os.Exit(2)
		}
		fmt.Printf("\033[32m[GATE] PASS:\033[0m --fail-on %s\n", f.failOn)
	}
}

func oobFinding(target core.Target, hit oob.Hit) core.Finding {
	evidence := fmt.Sprintf("%s %s from %s", hit.Method, hit.Path, hit.RemoteAddr)
	if len(hit.QueryKeys) > 0 {
		evidence += " query_keys=" + strings.Join(hit.QueryKeys, ",")
	}
	return core.NewFinding(target.String(), "oob_callback",
		"Target initiated an out-of-band callback", core.High,
		"The target requested the unique callback URL during the scan, confirming server-side request capability.",
	).WithEvidence(evidence).
		WithRemediation("Restrict outbound access, validate user-controlled URLs, and block metadata/private destinations").
		WithConfirmed()
}

func parsePlatform(s string) core.Platform {
	switch strings.ToLower(s) {
	case "openclaw":
		return core.PlatformOpenClaw
	case "open-webui", "openwebui", "open webui":
		return core.PlatformOpenWebUI
	case "dify":
		return core.PlatformDify
	case "fastgpt":
		return core.PlatformFastGPT
	case "lobechat":
		return core.PlatformLobeChat
	case "nextchat", "chatgpt-next-web":
		return core.PlatformNextChat
	case "anythingllm":
		return core.PlatformAnythingLLM
	case "flowise":
		return core.PlatformFlowise
	case "ragflow":
		return core.PlatformRagFlow
	case "librechat":
		return core.PlatformLibreChat
	case "langflow":
		return core.PlatformLangflow
	case "litellm":
		return core.PlatformLiteLLM
	case "ollama":
		return core.PlatformOllama
	case "vllm":
		return core.PlatformVLLM
	case "ray":
		return core.PlatformRay
	case "mlflow":
		return core.PlatformMLflow
	case "gradio":
		return core.PlatformGradio
	case "comfyui", "comfy":
		return core.PlatformComfyUI
	case "dbgpt", "db-gpt":
		return core.PlatformDBGPT
	case "chromadb", "chroma":
		return core.PlatformChromaDB
	case "qdrant":
		return core.PlatformQdrant
	case "weaviate":
		return core.PlatformWeaviate
	case "milvus":
		return core.PlatformMilvus
	case "localai", "local-ai":
		return core.PlatformLocalAI
	case "xinference":
		return core.PlatformXinference
	case "jupyter", "notebook":
		return core.PlatformJupyter
	default:
		return core.PlatformUnknown
	}
}

func printScanConfig(cfg *config.Config, targets []core.Target) {
	fmt.Printf("\033[36m%s\033[0m\n", "┌─────────────────────────────────────────────┐")
	fmt.Printf("\033[36m│\033[0m %-43s \033[36m│\033[0m\n", fmt.Sprintf("Targets: %d", len(targets)))
	fmt.Printf("\033[36m│\033[0m %-43s \033[36m│\033[0m\n", fmt.Sprintf("Timeout: %v", cfg.Timeout))
	fmt.Printf("\033[36m│\033[0m %-43s \033[36m│\033[0m\n", fmt.Sprintf("Concurrency: %d", cfg.Concurrency))
	fmt.Printf("\033[36m│\033[0m %-43s \033[36m│\033[0m\n", fmt.Sprintf("Aggressive: %v", cfg.Aggressive))
	fmt.Printf("\033[36m│\033[0m %-43s \033[36m│\033[0m\n", fmt.Sprintf("TLS skip verify: %v", cfg.TLSSkipVerify))
	if cfg.HasProxy() {
		fmt.Printf("\033[36m│\033[0m %-43s \033[36m│\033[0m\n", fmt.Sprintf("Proxy: %s", cfg.PrimaryProxy()))
	}
	if cfg.CallbackURL != "" {
		fmt.Printf("\033[36m│\033[0m %-43s \033[36m│\033[0m\n", fmt.Sprintf("Callback: %s", core.TruncateStr(cfg.CallbackURL, 43)))
	}
	fmt.Printf("\033[36m%s\033[0m\n", "└─────────────────────────────────────────────┘")
}

func printDryRun(cfg *config.Config) {
	fmt.Printf("\n\033[36m[*]\033[0m Dry-run: DAG execution plan\n\n")
	scanner := scan.NewScanner(cfg)
	dag := scanner.BuildDAGForDryRun()
	levels, err := dag.TopologicalLevels()
	if err != nil {
		fmt.Printf("\033[31m[!]\033[0m Invalid scan DAG: %v\n", err)
		os.Exit(1)
	}
	nodes := dag.Nodes()

	phaseNames := []string{"Recon", "Initial Access", "Credential Access", "Execution", "Persistence", "Exfiltration"}
	for i, level := range levels {
		phase := "Advanced"
		if i < len(phaseNames) {
			phase = phaseNames[i]
		}
		fmt.Printf("  \033[36m▸\033[0m Level %d: %s (%d nodes)\n", i, phase, len(level))
		for _, idx := range level {
			if idx < len(nodes) {
				fmt.Printf("    \033[37m·\033[0m #%-3d %s\n", nodes[idx].ID, nodes[idx].Name)
			}
		}
	}
	fmt.Printf("\n\033[33m[*]\033[0m No scan performed (--dry-run)\n")
}

func filterFindings(result *core.ScanResult, filter string) {
	allowed, _ := severitySet(filter)
	var filtered []core.Finding
	for _, f := range result.Findings {
		if allowed[f.Severity] {
			filtered = append(filtered, f)
		}
	}
	result.Findings = filtered
}

func severitySet(filter string) (map[core.Severity]bool, error) {
	allowed := make(map[core.Severity]bool)
	if strings.TrimSpace(filter) == "" {
		return allowed, nil
	}
	for _, item := range strings.Split(filter, ",") {
		severity, ok := parseSeverity(item)
		if !ok {
			return nil, fmt.Errorf("invalid severity %q in filter", strings.TrimSpace(item))
		}
		allowed[severity] = true
	}
	return allowed, nil
}

func normalizeReportFormat(format string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		return "json", true
	case "html":
		return "html", true
	case "md", "markdown":
		return "markdown", true
	case "sarif":
		return "sarif", true
	default:
		return "", false
	}
}

func writeReport(result *core.ScanResult, path, format string) {
	if err := writeReports([]*core.ScanResult{result}, path, format); err != nil {
		fmt.Printf("\033[31m[!]\033[0m Failed to write report: %v\n", err)
	} else {
		fmt.Printf("\n\033[32m[+]\033[0m Report saved to %s (%s)\n", path, format)
	}
}

func writeReports(results []*core.ScanResult, path, format string) error {
	normalized, ok := normalizeReportFormat(format)
	if !ok {
		return fmt.Errorf("unsupported report format %q", format)
	}
	var err error
	if len(results) > 1 {
		switch normalized {
		case "html":
			err = report.WriteHTMLMulti(results, path)
		case "markdown":
			err = report.WriteMarkdownMulti(results, path)
		case "sarif":
			err = report.WriteSARIF(results, path)
		default:
			err = report.WriteJSONMulti(results, path)
		}
		return err
	}
	if len(results) == 0 {
		return fmt.Errorf("no scan results to write")
	}
	switch normalized {
	case "html":
		err = report.WriteHTML(results[0], path)
	case "markdown":
		err = report.WriteMarkdown(results[0], path)
	case "sarif":
		err = report.WriteSARIF(results, path)
	default:
		err = report.WriteJSON(results[0], path)
	}
	return err
}

type failOnSpec struct {
	any        bool
	confirmed  bool
	newOnly    bool
	escalated  bool
	thresholds []core.Severity
}

func parseFailOn(spec string) (*failOnSpec, error) {
	parsed := &failOnSpec{}
	if strings.TrimSpace(spec) == "" {
		return parsed, nil
	}
	seen := make(map[core.Severity]bool)
	for _, item := range strings.Split(spec, ",") {
		token := strings.ToLower(strings.TrimSpace(item))
		if token == "" {
			continue
		}
		switch token {
		case "any":
			parsed.any = true
		case "confirmed":
			parsed.confirmed = true
		case "new":
			parsed.newOnly = true
		case "escalated":
			parsed.escalated = true
		default:
			severity, ok := parseSeverity(token)
			if !ok {
				return nil, fmt.Errorf("invalid --fail-on token %q (use severity, confirmed, new, escalated, any)", token)
			}
			if !seen[severity] {
				seen[severity] = true
				parsed.thresholds = append(parsed.thresholds, severity)
			}
		}
	}
	return parsed, nil
}

func evaluateFailOn(spec *failOnSpec, results []*core.ScanResult, diff *baseline.Diff) (bool, string) {
	if spec == nil {
		return false, ""
	}
	total := 0
	confirmed := 0
	for _, result := range results {
		total += len(result.Findings)
		confirmed += result.CountConfirmed()
	}
	if spec.any && total > 0 {
		return true, fmt.Sprintf("%d finding(s) present", total)
	}
	if spec.confirmed && confirmed > 0 {
		return true, fmt.Sprintf("%d confirmed finding(s)", confirmed)
	}
	for _, threshold := range spec.thresholds {
		count := 0
		for _, result := range results {
			for _, finding := range result.Findings {
				if finding.Severity >= threshold {
					count++
				}
			}
		}
		if count > 0 {
			return true, fmt.Sprintf("%d finding(s) at or above %s", count, threshold.String())
		}
	}
	if spec.newOnly {
		newCount := total
		if diff != nil {
			newCount = len(diff.New)
		}
		if newCount > 0 {
			return true, fmt.Sprintf("%d new finding(s) versus baseline", newCount)
		}
	}
	if spec.escalated && diff != nil && len(diff.Escalated) > 0 {
		return true, fmt.Sprintf("%d escalated finding(s) versus baseline", len(diff.Escalated))
	}
	return false, ""
}

type exploitFlags struct {
	target      string
	token       string
	tokenNamed  []string
	chainID     int
	timeout     int
	tls         bool
	concurrency int
	plugins     []string
}

func runExploit(args []string) {
	f := &exploitFlags{}
	fs := flag.NewFlagSet("exploit", flag.ExitOnError)
	fs.StringVar(&f.target, "t", "", "Target host:port")
	fs.StringVar(&f.target, "target", "", "Target host:port")
	fs.StringVar(&f.token, "token", "", "Auth token")
	fs.Func("token-named", "Named token NAME=VALUE (repeatable)", func(value string) error {
		f.tokenNamed = append(f.tokenNamed, value)
		return nil
	})
	fs.IntVar(&f.chainID, "chain-id", -1, "Chain node ID")
	fs.IntVar(&f.timeout, "timeout", 0, "Timeout seconds")
	fs.BoolVar(&f.tls, "tls", false, "Use TLS")
	fs.IntVar(&f.concurrency, "concurrency", 10, "Concurrency")
	fs.Func("plugins", "Plugin YAML/JSON file or directory (repeatable)", func(value string) error {
		if strings.TrimSpace(value) != "" {
			f.plugins = append(f.plugins, strings.TrimSpace(value))
		}
		return nil
	})
	fs.Parse(args)
	f.plugins = withEnvPlugins(f.plugins)
	if len(f.plugins) > 0 {
		if err := loadPlugins(f.plugins); err != nil {
			fmt.Printf("\033[31m[!]\033[0m %v\n", err)
			os.Exit(1)
		}
	}

	if f.target == "" {
		fmt.Println("\033[31m[!]\033[0m Target required: -t HOST:PORT")
		os.Exit(1)
	}

	fileCfg := config.LoadDefault()
	timeout := time.Duration(f.timeout) * time.Second
	cfg := fileCfg.Merge(f.token, timeout, f.concurrency, f.tls, "", config.LogInfo)
	applyNamedTokens(cfg, f.tokenNamed)

	targets := core.ParseTargets(f.target, f.tls)
	if len(targets) == 0 {
		fmt.Println("\033[31m[!]\033[0m Invalid target")
		os.Exit(1)
	}
	t := targets[0]

	scanner := scan.NewScanner(cfg)
	dag := scanner.BuildDAGForDryRun()

	var findings []core.Finding
	if f.chainID >= 0 {
		fmt.Printf("\033[36m[*]\033[0m Running single chain node #%d\n", f.chainID)
		findings = dag.ExecuteSingle(f.chainID, t, cfg)
	} else {
		fmt.Printf("\033[36m[*]\033[0m Running full exploit chain\n")
		findings, _ = dag.Execute(t, cfg, nil)
	}

	for _, f := range findings {
		f.Print()
	}
	fmt.Printf("\n\033[32m[✓]\033[0m Exploit complete: %d findings\n", len(findings))
}

func runChain(args []string) {
	f := &exploitFlags{}
	fs := flag.NewFlagSet("chain", flag.ExitOnError)
	fs.StringVar(&f.target, "t", "", "Target host:port")
	fs.StringVar(&f.target, "target", "", "Target host:port")
	fs.StringVar(&f.token, "token", "", "Auth token")
	fs.Func("token-named", "Named token NAME=VALUE (repeatable)", func(value string) error {
		f.tokenNamed = append(f.tokenNamed, value)
		return nil
	})
	fs.IntVar(&f.timeout, "timeout", 0, "Timeout seconds")
	fs.BoolVar(&f.tls, "tls", false, "Use TLS")
	var chainFilter string
	var output, format string
	fs.StringVar(&chainFilter, "id", "", "Run single chain by ID")
	fs.StringVar(&output, "o", "", "Output file")
	fs.StringVar(&output, "output", "", "Output file")
	fs.StringVar(&format, "format", "html", "Output format: html|markdown|json|sarif")
	fs.Func("plugins", "Plugin YAML/JSON file or directory (repeatable)", func(value string) error {
		if strings.TrimSpace(value) != "" {
			f.plugins = append(f.plugins, strings.TrimSpace(value))
		}
		return nil
	})
	fs.Parse(args)
	f.plugins = withEnvPlugins(f.plugins)
	if len(f.plugins) > 0 {
		if err := loadPlugins(f.plugins); err != nil {
			fmt.Printf("\033[31m[!]\033[0m %v\n", err)
			os.Exit(1)
		}
	}

	if f.target == "" {
		fmt.Println("\033[31m[!]\033[0m Target required: -t HOST:PORT")
		os.Exit(1)
	}

	fileCfg := config.LoadDefault()
	timeout := time.Duration(f.timeout) * time.Second
	cfg := fileCfg.Merge(f.token, timeout, 10, f.tls, "", config.LogInfo)
	applyNamedTokens(cfg, f.tokenNamed)
	targets := core.ParseTargets(f.target, f.tls)
	if len(targets) == 0 {
		fmt.Println("\033[31m[!]\033[0m Invalid target")
		os.Exit(1)
	}
	t := targets[0]

	exploit.ResetTraces()

	var chainMods []exploit.Module
	for _, m := range exploit.GlobalRegistry().All() {
		id := m.Meta().ID
		if !strings.HasPrefix(id, "chain_") {
			continue
		}
		if chainFilter != "" && id != chainFilter {
			continue
		}
		chainMods = append(chainMods, m)
	}

	fmt.Printf("\033[36m[*]\033[0m Running %d attack chains against %s\n\n", len(chainMods), t)

	result := core.NewScanResult(t)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)
	var mu sync.Mutex

	for _, m := range chainMods {
		wg.Add(1)
		go func(mod exploit.Module) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			findings, _ := mod.Run(t, cfg)
			mu.Lock()
			for _, f := range findings {
				result.Add(f)
			}
			mu.Unlock()
		}(m)
	}
	wg.Wait()
	result.Done()

	complete := 0
	for _, tr := range exploit.Traces() {
		if tr.Complete {
			complete++
		}
	}
	fmt.Printf("\n\033[32m[✓]\033[0m Chains complete: %d findings, %d/%d full compromises\n",
		len(result.Findings), complete, len(chainMods))

	if output != "" {
		writeReport(result, output, format)
	}
}

func applyNamedTokens(cfg *config.Config, assignments []string) {
	if cfg.Tokens == nil {
		cfg.Tokens = make(map[string]string)
	}
	for _, assignment := range assignments {
		name, value, found := strings.Cut(assignment, "=")
		name = strings.TrimSpace(name)
		if !found || name == "" {
			continue
		}
		cfg.Tokens[name] = value
	}
}

type discoverFlags struct {
	target  string
	ports   string
	timeout int
}

func runDiscover(args []string) {
	f := &discoverFlags{}
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	fs.StringVar(&f.target, "t", "", "Target host")
	fs.StringVar(&f.target, "target", "", "Target host")
	fs.StringVar(&f.ports, "ports", "", "Comma-separated ports")
	fs.IntVar(&f.timeout, "timeout", 5, "Timeout seconds")
	fs.Parse(args)

	if f.target == "" {
		fmt.Println("\033[31m[!]\033[0m Target required: -t HOST")
		os.Exit(1)
	}

	var ports []int
	if f.ports != "" {
		for _, p := range strings.Split(f.ports, ",") {
			var port int
			fmt.Sscanf(strings.TrimSpace(p), "%d", &port)
			if port > 0 {
				ports = append(ports, port)
			}
		}
	}

	timeout := time.Duration(f.timeout) * time.Second
	results := scan.DiscoverServices(f.target, ports, timeout, 50)

	if len(results) == 0 {
		fmt.Println("\033[33m[!]\033[0m No open ports or services found")
		return
	}

	fmt.Printf("\n\033[32m[+]\033[0m Found %d open services:\n\n", len(results))
	for _, r := range results {
		platformStr := string(r.Platform)
		if r.Platform == core.PlatformUnknown {
			platformStr = "unknown"
		}
		scheme := "http"
		if r.TLS {
			scheme = "https"
		}
		fmt.Printf("  %s://%s:%d [%s]\n", scheme, r.Host, r.Port, platformStr)
	}
}

func runConfig(args []string) {
	fileCfg := config.LoadDefault()
	cfg := config.Default()

	fmt.Printf("\033[36m[*]\033[0m Current configuration:\n\n")
	fmt.Println("  Default settings:")
	fmt.Printf("    Timeout: %v\n", cfg.Timeout)
	fmt.Printf("    Concurrency: %d\n", cfg.Concurrency)
	fmt.Printf("    Log level: %s\n", cfg.LogLevel)

	if fileCfg.Scanner != nil {
		fmt.Println("\n  [scanner]")
		if fileCfg.Scanner.Timeout > 0 {
			fmt.Printf("    timeout = %d\n", fileCfg.Scanner.Timeout)
		}
		if fileCfg.Scanner.Concurrency > 0 {
			fmt.Printf("    concurrency = %d\n", fileCfg.Scanner.Concurrency)
		}
	}

	if fileCfg.Proxy != nil {
		fmt.Println("\n  [proxy]")
		if fileCfg.Proxy.HTTP != "" {
			fmt.Printf("    http = %s\n", fileCfg.Proxy.HTTP)
		}
		if fileCfg.Proxy.HTTPS != "" {
			fmt.Printf("    https = %s\n", fileCfg.Proxy.HTTPS)
		}
		if fileCfg.Proxy.SOCKS5 != "" {
			fmt.Printf("    socks5 = %s\n", fileCfg.Proxy.SOCKS5)
		}
	}

	if len(fileCfg.Profiles) > 0 {
		fmt.Println("\n  Available profiles:")
		for name := range fileCfg.Profiles {
			fmt.Printf("    %s\n", name)
		}
	}
}

type nucleiFlags struct {
	target      string
	templates   string
	token       string
	severity    string
	concurrency int
	vars        []string
	list        bool
}

func runNuclei(args []string) {
	f := &nucleiFlags{}
	fs := flag.NewFlagSet("nuclei", flag.ExitOnError)
	fs.StringVar(&f.target, "t", "", "Target URL")
	fs.StringVar(&f.target, "target", "", "Target URL")
	fs.StringVar(&f.templates, "templates", "", "Templates directory")
	fs.StringVar(&f.token, "token", "", "Template token variable")
	fs.StringVar(&f.severity, "severity", "", "Severity filter")
	fs.IntVar(&f.concurrency, "concurrency", 8, "Template workers")
	fs.Func("var", "Template variable NAME=VALUE (repeatable)", func(value string) error {
		f.vars = append(f.vars, value)
		return nil
	})
	fs.BoolVar(&f.list, "list", false, "List templates")
	fs.Parse(args)

	runner := nuclei.NewRunner(resolveNucleiTemplatesDir(f.templates))
	runner.Concurrency = f.concurrency
	if f.token != "" {
		runner.SetVariable("token", f.token)
	}
	for _, assignment := range f.vars {
		parts := strings.SplitN(assignment, "=", 2)
		if len(parts) == 2 && strings.TrimSpace(parts[0]) != "" {
			runner.SetVariable(strings.TrimSpace(parts[0]), parts[1])
		}
	}
	if err := runner.LoadTemplates(); err != nil {
		fmt.Printf("\033[31m[!]\033[0m Failed to load templates: %v\n", err)
		os.Exit(1)
	}
	if f.severity != "" {
		allowed := make(map[string]bool)
		for _, item := range strings.Split(strings.ToLower(f.severity), ",") {
			if item = strings.TrimSpace(item); item != "" {
				allowed[item] = true
			}
		}
		filtered := runner.Templates[:0]
		for _, tpl := range runner.Templates {
			if allowed[strings.ToLower(tpl.Info.Severity)] {
				filtered = append(filtered, tpl)
			}
		}
		runner.Templates = filtered
	}

	if f.list {
		runner.ListTemplates()
		return
	}

	if f.target == "" {
		fmt.Println("\033[31m[!]\033[0m Target required: -t URL")
		os.Exit(1)
	}

	fmt.Printf("\033[36m[*]\033[0m Running %d Nuclei templates against %s\n\n", len(runner.Templates), f.target)

	findings := runner.RunAll(f.target)
	if len(findings) == 0 {
		fmt.Println("\033[32m[✓]\033[0m No issues found")
		return
	}

	fmt.Printf("\033[31m[!]\033[0m Found %d issues:\n\n", len(findings))
	for _, f := range findings {
		fmt.Printf("  [%s] %s\n", f.Severity, f.Name)
		fmt.Printf("    Template: %s\n", f.TemplateID)
		fmt.Printf("    URL: %s\n", f.URL)
		if f.Evidence != "" {
			fmt.Printf("    Evidence: %s\n", f.Evidence)
		}
		fmt.Println()
	}
}

func resolveNucleiTemplatesDir(explicit string) string {
	if explicit != "" {
		return explicit
	}
	var candidates []string
	if executable, err := os.Executable(); err == nil {
		base := filepath.Dir(executable)
		candidates = append(candidates,
			filepath.Join(base, "nuclei-templates"),
			filepath.Join(base, "..", "nuclei-templates"),
		)
	}
	candidates = append(candidates, "nuclei-templates", filepath.Join("..", "nuclei-templates"))
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			if absolute, err := filepath.Abs(candidate); err == nil {
				return absolute
			}
			return candidate
		}
	}
	return filepath.Join("..", "nuclei-templates")
}

func runSkillScan(args []string) {
	fs := flag.NewFlagSet("skillscan", flag.ExitOnError)
	jsonOutput := fs.Bool("json", false, "Emit JSON report")
	minSeverity := fs.String("min-severity", "info", "Minimum severity: info|low|medium|high|critical")
	fs.Parse(args)

	path := fs.Arg(0)
	if path == "" {
		fmt.Println("\033[31m[!]\033[0m Path required: catchclaw skillscan <directory|file>")
		os.Exit(1)
	}
	report, err := skillscan.Scan(path, skillscan.DefaultOptions())
	if err != nil {
		fmt.Printf("\033[31m[!]\033[0m Skill scan failed: %v\n", err)
		os.Exit(1)
	}
	threshold, ok := parseSeverity(*minSeverity)
	if !ok {
		fmt.Printf("\033[31m[!]\033[0m Invalid severity %q (use info|low|medium|high|critical)\n", *minSeverity)
		os.Exit(1)
	}
	filtered := report.Findings[:0]
	summary := make(map[string]int)
	for _, finding := range report.Findings {
		if finding.Severity >= threshold {
			filtered = append(filtered, finding)
			summary[strings.ToLower(finding.Severity.String())]++
		}
	}
	report.Findings = filtered
	report.Summary = summary

	if *jsonOutput {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(report)
		return
	}
	fmt.Printf("\033[36m[*]\033[0m Scanned %d files under %s\n", report.Files, report.Root)
	if len(report.Findings) == 0 {
		fmt.Println("\033[32m[✓]\033[0m No skill supply-chain findings")
		return
	}
	fmt.Printf("\033[31m[!]\033[0m %d findings:\n\n", len(report.Findings))
	for _, finding := range report.Findings {
		location := finding.File
		if finding.Line > 0 {
			location = fmt.Sprintf("%s:%d", finding.File, finding.Line)
		}
		fmt.Printf("  [%s] %s\n", finding.Severity.String(), finding.Title)
		fmt.Printf("    Rule: %s\n    Location: %s\n", finding.Rule, location)
		if finding.Evidence != "" {
			fmt.Printf("    Evidence: %s\n", finding.Evidence)
		}
		fmt.Printf("    Fix: %s\n\n", finding.Remediation)
	}
}

func runOOB(args []string) {
	fs := flag.NewFlagSet("oob", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:0", "Bind address")
	public := fs.String("public", "", "Public callback base URL")
	timeout := fs.Int("timeout", 60, "Wait timeout in seconds")
	label := fs.String("label", "scan", "Callback path label")
	jsonOutput := fs.Bool("json", false, "Emit JSON result")
	fs.Parse(args)

	server, err := oob.Start(*listen, *public)
	if err != nil {
		fmt.Printf("\033[31m[!]\033[0m Failed to start OOB listener: %v\n", err)
		os.Exit(1)
	}
	defer server.Close()
	callback := server.URL(*label)
	if *jsonOutput {
		fmt.Fprintln(os.Stderr, callback)
	} else {
		fmt.Printf("\033[36m[*]\033[0m OOB callback URL: %s\n", callback)
		fmt.Println("Waiting for the first callback...")
	}

	waitSeconds := *timeout
	if waitSeconds < 1 {
		waitSeconds = 1
	}
	if waitSeconds > 3600 {
		waitSeconds = 3600
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(waitSeconds)*time.Second)
	defer cancel()
	hit, observed := server.Wait(ctx)
	if *jsonOutput {
		result := map[string]interface{}{
			"callback_url": callback,
			"observed":     observed,
		}
		if observed {
			result["hit"] = hit
		}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(result)
	} else if observed {
		fmt.Printf("\033[31m[+]\033[0m Callback observed: %s %s from %s\n",
			hit.Method, hit.Path, hit.RemoteAddr)
		if len(hit.QueryKeys) > 0 {
			fmt.Printf("    Query keys: %s\n", strings.Join(hit.QueryKeys, ", "))
		}
	} else {
		fmt.Printf("\033[33m[!]\033[0m No callback observed within %ds\n", waitSeconds)
	}
	if !observed {
		os.Exit(1)
	}
}

func parseSeverity(value string) (core.Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return core.Critical, true
	case "high":
		return core.High, true
	case "medium":
		return core.Medium, true
	case "low":
		return core.Low, true
	case "info":
		return core.Info, true
	default:
		return core.Info, false
	}
}

func runOsint(args []string) {
	fs := flag.NewFlagSet("osint", flag.ExitOnError)
	engine := fs.String("engine", "", "shodan | fofa | hunter")
	query := fs.String("query", "", "Raw engine query")
	platform := fs.String("platform", "", "Built-in dork for AI platform")
	size := fs.Int("size", 100, "Max results")
	jsonOut := fs.Bool("json", false, "JSON output")
	listDorks := fs.Bool("list-dorks", false, "List built-in platform dorks")
	fs.Parse(args)

	if *listDorks {
		fmt.Printf("\033[36m[*]\033[0m Built-in dorks (%d platforms):\n\n", len(osint.Dorks))
		for _, p := range osint.Platforms() {
			fmt.Printf("  %s\n", p)
			for _, e := range osint.Engines {
				if q, ok := osint.DorkFor(p, e); ok {
					fmt.Printf("    %-8s %s\n", e+":", q)
				}
			}
		}
		return
	}

	if *engine == "" {
		fmt.Println("\033[31m[!]\033[0m --engine required (shodan|fofa|hunter)")
		os.Exit(1)
	}

	q := *query
	if q == "" && *platform != "" {
		dork, ok := osint.DorkFor(*platform, *engine)
		if !ok {
			fmt.Printf("\033[31m[!]\033[0m No dork for platform %q on %s (see --list-dorks)\n", *platform, *engine)
			os.Exit(1)
		}
		q = dork
		fmt.Printf("\033[36m[*]\033[0m Using dork: %s\n", q)
	}
	if q == "" {
		fmt.Println("\033[31m[!]\033[0m --query or --platform required")
		os.Exit(1)
	}

	fmt.Printf("\033[36m[*]\033[0m Querying %s ...\n\n", *engine)
	hosts, err := osint.Query(*engine, q, *size)
	if err != nil {
		fmt.Printf("\033[31m[!]\033[0m %v\n", err)
		os.Exit(1)
	}
	if len(hosts) == 0 {
		fmt.Println("\033[32m[✓]\033[0m No results")
		return
	}

	fmt.Printf("\033[31m[!]\033[0m %d hosts:\n\n", len(hosts))
	if *jsonOut {
		data, _ := json.MarshalIndent(hosts, "", "  ")
		fmt.Println(string(data))
		return
	}
	fmt.Print(osint.Format(hosts))
}

func runMCPWithOutput(args []string, protoOut *os.File) {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	allow := fs.String("allow", "", "Comma-separated extra allowed targets (CIDR/host)")
	allowFile := fs.String("allow-file", "", "File with one allowed target per line")
	nucleiDir := fs.String("nuclei-templates", "../nuclei-templates", "Nuclei templates directory")
	var skillRoots []string
	fs.Func("skill-root", "Allowed local root for skillscan (repeatable; default current directory)", func(value string) error {
		if strings.TrimSpace(value) != "" {
			skillRoots = append(skillRoots, strings.TrimSpace(value))
		}
		return nil
	})
	var plugins []string
	fs.Func("plugins", "Plugin YAML/JSON file or directory (repeatable)", func(value string) error {
		if strings.TrimSpace(value) != "" {
			plugins = append(plugins, strings.TrimSpace(value))
		}
		return nil
	})
	fs.Parse(args)
	plugins = withEnvPlugins(plugins)
	if len(plugins) > 0 {
		if err := loadPlugins(plugins); err != nil {
			fmt.Fprintf(os.Stderr, "\033[31m[!]\033[0m %v\n", err)
			os.Exit(1)
		}
	}

	var allowed []string
	if *allow != "" {
		for _, t := range strings.Split(*allow, ",") {
			allowed = append(allowed, strings.TrimSpace(t))
		}
	}
	if *allowFile != "" {
		data, err := os.ReadFile(*allowFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "\033[31m[!]\033[0m cannot read allow-file: %v\n", err)
			os.Exit(1)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				allowed = append(allowed, line)
			}
		}
	}

	fmt.Fprintf(os.Stderr, "[catchclaw-mcp] v%s starting on stdio (allowlist: private ranges + %d extra)\n", Version, len(allowed))

	srv := mcpserver.New(mcpserver.Options{
		AllowedTargets:    allowed,
		AllowedSkillRoots: skillRoots,
		NucleiDir:         *nucleiDir,
		AuditLog:          os.Stderr,
	})
	if err := srv.Serve(os.Stdin, protoOut); !errors.Is(err, io.EOF) {
		fmt.Fprintf(os.Stderr, "[catchclaw-mcp] exited: %v\n", err)
	}
}
