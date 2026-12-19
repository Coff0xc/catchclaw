package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/internal/config"
	"github.com/Coff0xc/catchclaw/go/internal/core"
	"github.com/Coff0xc/catchclaw/go/internal/exploit"
	"github.com/Coff0xc/catchclaw/go/internal/nuclei"
	"github.com/Coff0xc/catchclaw/go/internal/oob"
	"github.com/Coff0xc/catchclaw/go/internal/osint"
	"github.com/Coff0xc/catchclaw/go/internal/scan"
	"github.com/Coff0xc/catchclaw/go/internal/skillscan"
)

const (
	latestProtocolVersion = "2026-07-28"
	serverName            = "catchclaw"
	serverVersion         = buildinfo.Version
	maxRequestBytes       = 1 << 20
	maxFindingsOut        = 100
	maxEvidenceLen        = 300
	maxTimeoutSec         = 300
	scanCooldown          = 2 * time.Second
)

// supportedProtocolVersions is ordered newest first. A client that requests a
// version in this list gets the same version echoed back; any other request is
// answered with latestProtocolVersion per the MCP version negotiation rules.
var supportedProtocolVersions = []string{
	"2026-07-28",
	"2025-11-25",
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

const serverInstructions = "Authorized assessment only. Start catchclaw_oob_start before an OOB-assisted catchclaw_scan, then call catchclaw_oob_poll to confirm callbacks. Targets must stay inside the configured allowlist; every resolved IP is pinned for the scan."

type Options struct {
	AllowedTargets    []string
	AllowedSkillRoots []string
	NucleiDir         string
	AuditLog          io.Writer
}

type Server struct {
	opts       Options
	allowNets  []netip.Prefix
	allowHosts map[string]bool
	skillRoots []string
	scanMu     sync.Mutex
	lastScan   time.Time
	oobMu      sync.Mutex
	oobServers map[string]*oob.Server
	oobSeq     int
	out        *json.Encoder
	encMu      sync.Mutex
	protoMu    sync.Mutex
	protocol   string
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  interface{}     `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDef struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema interface{} `json:"inputSchema"`
}

func New(opts Options) *Server {
	if opts.AuditLog == nil {
		opts.AuditLog = os.Stderr
	}
	s := &Server{
		opts:       opts,
		allowHosts: make(map[string]bool),
		oobServers: make(map[string]*oob.Server),
		protocol:   latestProtocolVersion,
	}
	defaultAllow := []string{
		"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"::1/128", "fc00::/7",
	}
	for _, t := range append(defaultAllow, opts.AllowedTargets...) {
		s.addAllowed(t)
	}
	roots := opts.AllowedSkillRoots
	if len(roots) == 0 {
		if cwd, err := os.Getwd(); err == nil {
			roots = []string{cwd}
		}
	}
	for _, root := range roots {
		if absolute, err := filepath.Abs(root); err == nil {
			if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
				absolute = resolved
			}
			s.skillRoots = append(s.skillRoots, absolute)
		}
	}
	return s
}

func (s *Server) addAllowed(entry string) {
	entry = strings.TrimSpace(strings.ToLower(entry))
	if entry == "" {
		return
	}
	if _, p, err := net.ParseCIDR(entry); err == nil {
		if prefix, err := netip.ParsePrefix(p.String()); err == nil {
			s.allowNets = append(s.allowNets, prefix)
		}
		return
	}
	if addr, err := netip.ParseAddr(entry); err == nil {
		s.allowNets = append(s.allowNets, netip.PrefixFrom(addr, addr.BitLen()))
		return
	}
	s.allowHosts[entry] = true
}

func (s *Server) audit(format string, args ...interface{}) {
	fmt.Fprintf(s.opts.AuditLog, "[mcp-audit %s] %s\n",
		time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, args...))
}

func (s *Server) validateTarget(raw string) (*core.Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 256 {
		return nil, fmt.Errorf("invalid target length")
	}
	for _, c := range raw {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '-', c == ':', c == '[', c == ']':
		default:
			return nil, fmt.Errorf("target contains invalid character %q", c)
		}
	}

	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return nil, fmt.Errorf("target must be host:port — %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("port out of range")
	}

	ips := []netip.Addr{}
	if addr, err := netip.ParseAddr(host); err == nil {
		ips = append(ips, addr.Unmap())
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		resolved, err := net.DefaultResolver.LookupHost(ctx, host)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("cannot resolve host: %v", err)
		}
		for _, r := range resolved {
			if addr, err := netip.ParseAddr(r); err == nil {
				ips = append(ips, addr.Unmap())
			}
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses resolved")
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].String() < ips[j].String() })
	ips = compactAddresses(ips)

	lowerHost := strings.ToLower(host)
	hostExplicitlyAllowed := s.allowHosts[lowerHost]
	for _, ip := range ips {
		allowed := hostExplicitlyAllowed
		if !allowed {
			for _, p := range s.allowNets {
				if p.Contains(ip) {
					allowed = true
					break
				}
			}
		}
		if !allowed {
			return nil, fmt.Errorf("target %s (%s) not in allowlist — pass --allow to permit", host, ip)
		}
	}

	t := core.Target{Host: host, Port: port, DialIP: ips[0].String()}
	return &t, nil
}

func compactAddresses(addresses []netip.Addr) []netip.Addr {
	result := addresses[:0]
	var previous netip.Addr
	for index, address := range addresses {
		if index > 0 && address == previous {
			continue
		}
		result = append(result, address)
		previous = address
	}
	return result
}

func (s *Server) validateSkillPath(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 1024 || strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("invalid skill path")
	}
	absolute, err := filepath.Abs(raw)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", err
	}
	allowed := false
	for _, root := range s.skillRoots {
		relative, err := filepath.Rel(root, resolved)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative) {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", fmt.Errorf("skill path is outside allowed roots")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return "", fmt.Errorf("unsupported skill path type")
	}
	return resolved, nil
}

func (s *Server) clampTimeout(v float64) int {
	if v <= 0 {
		return 10
	}
	if v > maxTimeoutSec {
		return maxTimeoutSec
	}
	return int(v)
}

func (s *Server) acquireScan() error {
	s.scanMu.Lock()
	wait := scanCooldown - time.Since(s.lastScan)
	if wait > 0 {
		time.Sleep(wait)
	}
	return nil
}

func (s *Server) releaseScan() {
	s.lastScan = time.Now()
	s.scanMu.Unlock()
}

func schema(props map[string]interface{}, required []string) map[string]interface{} {
	s := map[string]interface{}{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func strProp(desc string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": desc}
}

func numProp(desc string) map[string]interface{} {
	return map[string]interface{}{"type": "number", "description": desc}
}

func (s *Server) tools() []toolDef {
	return []toolDef{
		{"catchclaw_scan", fmt.Sprintf("Run full CatchClaw security scan (%d modules, DAG orchestrated) against an allowlisted target. Returns findings summary.", exploit.GlobalRegistry().Len()),
			schema(map[string]interface{}{
				"target":  strProp("host:port, must be in allowlist"),
				"timeout": numProp("per-request timeout seconds, max 300"),
				"token":   strProp("optional auth token for the target"),
			}, []string{"target"})},
		{"catchclaw_chain", "Run multi-stage attack chains (state-passing: stolen tokens/creds flow between stages). Returns per-chain stage results.",
			schema(map[string]interface{}{
				"target":   strProp("host:port, must be in allowlist"),
				"chain_id": strProp("optional: run only this chain ID, e.g. chain_ray_shadow"),
				"timeout":  numProp("timeout seconds, max 300"),
			}, []string{"target"})},
		{"catchclaw_discover", "Port scan + AI platform fingerprinting on an allowlisted host.",
			schema(map[string]interface{}{
				"host":    strProp("hostname or IP, must be in allowlist"),
				"timeout": numProp("timeout seconds, max 60"),
			}, []string{"host"})},
		{"catchclaw_nuclei", "Run bundled Nuclei templates against an allowlisted target URL.",
			schema(map[string]interface{}{
				"target": strProp("http(s)://host:port, host must be in allowlist"),
			}, []string{"target"})},
		{"catchclaw_skillscan", "Statically scan a local skill/plugin package under an allowed root for hidden instructions, Unicode obfuscation, credential access, malicious install hooks, and memory persistence.",
			schema(map[string]interface{}{
				"path": strProp("local file or directory under an allowed skill root"),
			}, []string{"path"})},
		{"catchclaw_oob_start", "Start a loopback-only out-of-band callback listener and return a unique callback URL plus a session ID.",
			schema(map[string]interface{}{
				"label": strProp("optional callback path label"),
			}, nil)},
		{"catchclaw_oob_poll", "Wait for and return the first callback observed by an OOB session.",
			schema(map[string]interface{}{
				"id":   strProp("OOB session ID returned by catchclaw_oob_start"),
				"wait": numProp("seconds to wait, max 30"),
			}, []string{"id"})},
		{"catchclaw_oob_stop", "Close an OOB session and release its loopback listener.",
			schema(map[string]interface{}{
				"id": strProp("OOB session ID"),
			}, []string{"id"})},
		{"catchclaw_list_modules", "List registered exploit modules.",
			schema(map[string]interface{}{
				"prefix": strProp("optional ID prefix filter, e.g. chain_ or ollama"),
			}, nil)},
		{"catchclaw_list_chains", "List multi-stage attack chain definitions with their stages.", schema(map[string]interface{}{}, nil)},
		{"catchclaw_osint", "Search Shodan / FOFA / Hunter cyberspace engines for exposed AI platforms. API keys come from server env (SHODAN_API_KEY, FOFA_EMAIL+FOFA_KEY, HUNTER_API_KEY) — never pass keys as arguments.",
			schema(map[string]interface{}{
				"engine":   strProp("shodan | fofa | hunter"),
				"query":    strProp("raw engine dork, max 256 chars"),
				"platform": strProp("alternative: built-in dork name, e.g. ollama, ray, dify"),
				"size":     numProp("max results, cap 100"),
			}, []string{"engine"})},
	}
}

func textResult(text string, isErr bool) map[string]interface{} {
	return map[string]interface{}{
		"content": []map[string]interface{}{{"type": "text", "text": text}},
		"isError": isErr,
	}
}

func findingsJSON(findings []core.Finding) string {
	if len(findings) > maxFindingsOut {
		findings = findings[:maxFindingsOut]
	}
	type slim struct {
		Module     string `json:"module"`
		Title      string `json:"title"`
		Severity   string `json:"severity"`
		Confidence string `json:"confidence"`
		Evidence   string `json:"evidence,omitempty"`
	}
	out := make([]slim, 0, len(findings))
	for _, f := range findings {
		out = append(out, slim{f.Module, f.Title, f.Severity.String(), f.Confidence,
			core.TruncateStr(f.Evidence, maxEvidenceLen)})
	}
	data, _ := json.MarshalIndent(out, "", "  ")
	return string(data)
}

func (s *Server) callTool(name string, argsRaw json.RawMessage) map[string]interface{} {
	var args map[string]interface{}
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return textResult("invalid arguments: "+err.Error(), true)
		}
	}
	start := time.Now()
	s.audit("tool=%s args=%s", name, auditArguments(args))
	defer func() {
		s.audit("tool=%s done duration=%v", name, time.Since(start))
	}()

	strArg := func(k string) string {
		if v, ok := args[k].(string); ok {
			return v
		}
		return ""
	}
	numArg := func(k string) float64 {
		if v, ok := args[k].(float64); ok {
			return v
		}
		return 0
	}

	switch name {
	case "catchclaw_scan":
		t, err := s.validateTarget(strArg("target"))
		if err != nil {
			return textResult("target rejected: "+err.Error(), true)
		}
		if err := s.acquireScan(); err != nil {
			return textResult("scan busy, retry later", true)
		}
		defer s.releaseScan()

		cfg := config.Default()
		cfg.Timeout = time.Duration(s.clampTimeout(numArg("timeout"))) * time.Second
		cfg.Quiet = true
		if tok := strArg("token"); tok != "" {
			cfg.Token = tok
			t.Token = tok
		}
		result := scan.NewScanner(cfg).Scan(*t)
		return textResult(fmt.Sprintf("Scan of %s complete: %d findings (risk %d/100)\n\n%s",
			t, len(result.Findings), result.RiskScore(), findingsJSON(result.Findings)), false)

	case "catchclaw_chain":
		t, err := s.validateTarget(strArg("target"))
		if err != nil {
			return textResult("target rejected: "+err.Error(), true)
		}
		if err := s.acquireScan(); err != nil {
			return textResult("scan busy, retry later", true)
		}
		defer s.releaseScan()

		cfg := config.Default()
		cfg.Timeout = time.Duration(s.clampTimeout(numArg("timeout"))) * time.Second
		cfg.Quiet = true
		chainID := strArg("chain_id")

		exploit.ResetTracesFor(t.String())
		var findings []core.Finding
		for _, m := range exploit.GlobalRegistry().All() {
			id := m.Meta().ID
			if !strings.HasPrefix(id, "chain_") {
				continue
			}
			if chainID != "" && id != chainID {
				continue
			}
			f, _ := m.Run(*t, cfg)
			findings = append(findings, f...)
		}

		var sb strings.Builder
		fmt.Fprintf(&sb, "Chains against %s: %d findings\n\n", t, len(findings))
		for _, tr := range exploit.TracesFor(t.String()) {
			status := "PARTIAL"
			if tr.Complete {
				status = "FULL COMPROMISE"
			}
			fmt.Fprintf(&sb, "[%s] %s\n", status, tr.ChainName)
			for i, st := range tr.Stages {
				mark := "✗"
				if st.Hit {
					mark = "✓"
				}
				fmt.Fprintf(&sb, "  %s stage %d: %s\n", mark, i+1, st.Name)
			}
		}
		return textResult(sb.String(), false)

	case "catchclaw_discover":
		host := strings.Trim(strings.TrimSpace(strArg("host")), "[]")
		if host == "" {
			return textResult("host required", true)
		}
		t, err := s.validateTarget(net.JoinHostPort(host, "80"))
		if err != nil {
			return textResult("host rejected: "+err.Error(), true)
		}
		results := scan.DiscoverServicesPinned(t.Host, t.DialIP, nil, 5*time.Second, 50)
		var sb strings.Builder
		fmt.Fprintf(&sb, "Discovery on %s: %d open services\n", host, len(results))
		for _, r := range results {
			scheme := "http"
			if r.TLS {
				scheme = "https"
			}
			fmt.Fprintf(&sb, "  %s://%s:%d [%s]\n", scheme, r.Host, r.Port, r.Platform)
		}
		return textResult(sb.String(), false)

	case "catchclaw_nuclei":
		raw := strArg("target")
		scheme := "http"
		if strings.HasPrefix(raw, "https://") {
			scheme = "https"
		}
		raw = strings.TrimPrefix(strings.TrimPrefix(raw, "http://"), "https://")
		t, err := s.validateTarget(raw)
		if err != nil {
			return textResult("target rejected: "+err.Error(), true)
		}
		dir := s.opts.NucleiDir
		if dir == "" {
			dir = "../nuclei-templates"
		}
		runner := nuclei.NewRunner(dir)
		runner.SetPinnedTarget(t.Host, t.DialIP)
		if token := strArg("token"); token != "" {
			runner.SetVariable("token", token)
		}
		if err := runner.LoadTemplates(); err != nil {
			return textResult("template load failed: "+err.Error(), true)
		}
		if t.Port == 443 {
			scheme = "https"
		}
		findings := runner.RunAll(fmt.Sprintf("%s://%s", scheme, t.String()))
		var sb strings.Builder
		fmt.Fprintf(&sb, "Nuclei: %d findings from %d templates\n", len(findings), len(runner.Templates))
		for _, f := range findings {
			fmt.Fprintf(&sb, "  [%s] %s (%s)\n    %s\n", f.Severity, f.Name, f.TemplateID, f.URL)
		}
		return textResult(sb.String(), false)

	case "catchclaw_skillscan":
		path, err := s.validateSkillPath(strArg("path"))
		if err != nil {
			return textResult("path rejected: "+err.Error(), true)
		}
		report, err := skillscan.Scan(path, skillscan.DefaultOptions())
		if err != nil {
			return textResult("skill scan failed: "+err.Error(), true)
		}
		if len(report.Findings) > maxFindingsOut {
			report.Findings = report.Findings[:maxFindingsOut]
		}
		data, _ := json.MarshalIndent(report, "", "  ")
		return textResult(string(data), false)

	case "catchclaw_oob_start":
		server, err := oob.Start("127.0.0.1:0", "")
		if err != nil {
			return textResult("OOB start failed: "+err.Error(), true)
		}
		callbackURL := server.URL(strArg("label"))
		s.oobMu.Lock()
		s.oobSeq++
		id := fmt.Sprintf("oob-%d", s.oobSeq)
		s.oobServers[id] = server
		s.oobMu.Unlock()
		data, _ := json.Marshal(map[string]string{"id": id, "callback_url": callbackURL})
		return textResult(string(data), false)

	case "catchclaw_oob_poll":
		id := strArg("id")
		s.oobMu.Lock()
		server := s.oobServers[id]
		s.oobMu.Unlock()
		if server == nil {
			return textResult("OOB session not found", true)
		}
		wait := int(numArg("wait"))
		if wait < 0 {
			wait = 0
		}
		if wait > 30 {
			wait = 30
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(wait)*time.Second)
		hit, observed := server.Wait(ctx)
		cancel()
		result := map[string]interface{}{"id": id, "observed": observed}
		if observed {
			result["hit"] = hit
		}
		data, _ := json.Marshal(result)
		return textResult(string(data), false)

	case "catchclaw_oob_stop":
		id := strArg("id")
		s.oobMu.Lock()
		server := s.oobServers[id]
		delete(s.oobServers, id)
		s.oobMu.Unlock()
		if server == nil {
			return textResult("OOB session not found", true)
		}
		if err := server.Close(); err != nil {
			return textResult("OOB stop failed: "+err.Error(), true)
		}
		return textResult("OOB session stopped: "+id, false)

	case "catchclaw_osint":
		engine := strArg("engine")
		q := strArg("query")
		if q == "" {
			if p := strArg("platform"); p != "" {
				dork, ok := osint.DorkFor(p, engine)
				if !ok {
					return textResult(fmt.Sprintf("no built-in dork for platform %q on %s", p, engine), true)
				}
				q = dork
			}
		}
		hosts, err := osint.Query(engine, q, int(numArg("size")))
		if err != nil {
			return textResult("osint query failed: "+err.Error(), true)
		}
		if len(hosts) > maxFindingsOut {
			hosts = hosts[:maxFindingsOut]
		}
		type slimHost struct {
			IP    string `json:"ip"`
			Port  int    `json:"port"`
			Host  string `json:"host,omitempty"`
			Org   string `json:"org,omitempty"`
			Title string `json:"title,omitempty"`
		}
		out := make([]slimHost, 0, len(hosts))
		for _, h := range hosts {
			out = append(out, slimHost{h.IP, h.Port,
				core.TruncateStr(h.Host, 100), core.TruncateStr(h.Org, 100), core.TruncateStr(h.Title, maxEvidenceLen)})
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		return textResult(fmt.Sprintf("%d hosts from %s (query: %s)\n\n%s", len(hosts), engine, q, data), false)

	case "catchclaw_list_modules":
		prefix := strArg("prefix")
		var sb strings.Builder
		count := 0
		for _, m := range exploit.GlobalRegistry().Sorted() {
			meta := m.Meta()
			if prefix != "" && !strings.HasPrefix(meta.ID, prefix) {
				continue
			}
			cve := ""
			if meta.CVE != "" {
				cve = " [" + meta.CVE + "]"
			}
			fmt.Fprintf(&sb, "%s — %s (%s/%s)%s\n", meta.ID, meta.Name, meta.Category, meta.Phase, cve)
			count++
		}
		return textResult(fmt.Sprintf("%d modules\n\n%s", count, sb.String()), false)

	case "catchclaw_list_chains":
		var sb strings.Builder
		count := 0
		for _, m := range exploit.GlobalRegistry().All() {
			meta := m.Meta()
			if strings.HasPrefix(meta.ID, "chain_") {
				fmt.Fprintf(&sb, "%s — %s\n", meta.ID, meta.Name)
				count++
			}
		}
		return textResult(fmt.Sprintf("%d attack chains\n\n%s", count, sb.String()), false)
	}

	return textResult("unknown tool: "+name, true)
}

func auditArguments(args map[string]interface{}) string {
	sanitized := redactAuditValue(args, 0)
	data, err := json.Marshal(sanitized)
	if err != nil {
		return "[unserializable]"
	}
	return core.TruncateStr(string(data), 300)
}

func redactAuditValue(value interface{}, depth int) interface{} {
	if depth > 4 {
		return "[TRUNCATED]"
	}
	switch typed := value.(type) {
	case map[string]interface{}:
		result := make(map[string]interface{}, len(typed))
		for key, item := range typed {
			if isSensitiveArgument(key) {
				result[key] = "[REDACTED]"
				continue
			}
			result[key] = redactAuditValue(item, depth+1)
		}
		return result
	case []interface{}:
		result := make([]interface{}, len(typed))
		for index, item := range typed {
			result[index] = redactAuditValue(item, depth+1)
		}
		return result
	default:
		return value
	}
}

func isSensitiveArgument(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	return lower == "token" || strings.HasSuffix(lower, "_token") || strings.HasSuffix(lower, "-token") ||
		strings.Contains(lower, "secret") || strings.Contains(lower, "pass"+"word") ||
		strings.Contains(lower, "api_key") || strings.Contains(lower, "apikey") ||
		lower == "authorization" || lower == "cookie" || lower == "headers" || lower == "access_key"
}

func (s *Server) respond(id json.RawMessage, result interface{}, rpcErr *rpcError) {
	resp := rpcResponse{JSONRPC: "2.0", ID: id, Result: result, Error: rpcErr}
	s.encMu.Lock()
	defer s.encMu.Unlock()
	s.out.Encode(resp)
}

func readLine(r *bufio.Reader) ([]byte, bool, error) {
	var buf []byte
	tooLong := false
	for {
		frag, err := r.ReadSlice('\n')
		if !tooLong {
			buf = append(buf, frag...)
			if len(buf) > maxRequestBytes {
				tooLong = true
				buf = nil
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return buf, tooLong, err
	}
}

func (s *Server) Serve(in io.Reader, out io.Writer) error {
	defer s.closeOOBServers()
	s.out = json.NewEncoder(out)
	reader := bufio.NewReaderSize(in, 64*1024)

	for {
		line, tooLong, err := readLine(reader)
		if tooLong {
			s.audit("oversized request dropped (>%d bytes)", maxRequestBytes)
			s.respond(nil, nil, &rpcError{Code: -32600, Message: "request too large"})
		} else if len(strings.TrimSpace(string(line))) > 0 {
			var req rpcRequest
			if jerr := json.Unmarshal(line, &req); jerr != nil {
				s.respond(nil, nil, &rpcError{Code: -32700, Message: "parse error"})
			} else {
				s.dispatch(&req)
			}
		}
		if err != nil {
			return err
		}
	}
}

func (s *Server) closeOOBServers() {
	s.oobMu.Lock()
	servers := make([]*oob.Server, 0, len(s.oobServers))
	for _, server := range s.oobServers {
		servers = append(servers, server)
	}
	s.oobServers = make(map[string]*oob.Server)
	s.oobMu.Unlock()
	for _, server := range servers {
		_ = server.Close()
	}
}

func (s *Server) dispatch(req *rpcRequest) {
	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(req.Params, &params)
		negotiated := negotiateProtocolVersion(params.ProtocolVersion)
		s.setProtocol(negotiated)
		s.audit("initialize client_protocol=%s negotiated=%s", params.ProtocolVersion, negotiated)
		s.respond(req.ID, map[string]interface{}{
			"protocolVersion": negotiated,
			"capabilities": map[string]interface{}{
				"tools": map[string]interface{}{},
			},
			"serverInfo": map[string]interface{}{
				"name":    serverName,
				"version": serverVersion,
			},
			"instructions": serverInstructions,
		}, nil)

	case "notifications/initialized", "initialized":
		s.audit("client initialized")

	case "ping":
		s.respond(req.ID, map[string]interface{}{}, nil)

	case "tools/list":
		s.respond(req.ID, map[string]interface{}{"tools": s.tools()}, nil)

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			s.respond(req.ID, nil, &rpcError{Code: -32602, Message: "invalid params"})
			return
		}
		s.respond(req.ID, s.callTool(params.Name, params.Arguments), nil)

	default:
		if req.ID != nil {
			s.respond(req.ID, nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method})
		}
	}
}

func negotiateProtocolVersion(requested string) string {
	requested = strings.TrimSpace(requested)
	for _, version := range supportedProtocolVersions {
		if requested == version {
			return version
		}
	}
	return latestProtocolVersion
}

func (s *Server) setProtocol(version string) {
	s.protoMu.Lock()
	s.protocol = version
	s.protoMu.Unlock()
}

func (s *Server) negotiatedProtocol() string {
	s.protoMu.Lock()
	defer s.protoMu.Unlock()
	return s.protocol
}
