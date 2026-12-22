package core

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	names := []string{"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
	if int(s) < 0 || int(s) >= len(names) {
		return "INFO"
	}
	return names[s]
}

func (s Severity) Score() int {
	scores := []int{1, 3, 8, 15, 25}
	if int(s) < 0 || int(s) >= len(scores) {
		return 1
	}
	return scores[s]
}

func (s Severity) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf("%q", strings.ToLower(s.String()))), nil
}

func (s *Severity) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		var numeric int
		if numericErr := json.Unmarshal(data, &numeric); numericErr != nil {
			return err
		}
		if numeric < int(Info) || numeric > int(Critical) {
			numeric = int(Info)
		}
		*s = Severity(numeric)
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low":
		*s = Low
	case "medium":
		*s = Medium
	case "high":
		*s = High
	case "critical":
		*s = Critical
	default:
		*s = Info
	}
	return nil
}

type Target struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	UseTLS   bool     `json:"use_tls"`
	Token    string   `json:"-"`
	Platform Platform `json:"platform,omitempty"`
	DialIP   string   `json:"-"`
}

type Platform string

const (
	PlatformUnknown     Platform = ""
	PlatformOpenClaw    Platform = "openclaw"
	PlatformOpenWebUI   Platform = "openwebui"
	PlatformDify        Platform = "dify"
	PlatformFastGPT     Platform = "fastgpt"
	PlatformLobeChat    Platform = "lobechat"
	PlatformNextChat    Platform = "nextchat"
	PlatformAnythingLLM Platform = "anythingllm"
	PlatformFlowise     Platform = "flowise"
	PlatformRagFlow     Platform = "ragflow"
	PlatformLibreChat   Platform = "librechat"
	PlatformLangflow    Platform = "langflow"
	PlatformLiteLLM     Platform = "litellm"
	PlatformOllama      Platform = "ollama"
	PlatformVLLM        Platform = "vllm"
	PlatformCrewAI      Platform = "crewai"
	PlatformLangChain   Platform = "langchain"
	PlatformRay         Platform = "ray"
	PlatformMLflow      Platform = "mlflow"
	PlatformGradio      Platform = "gradio"
	PlatformComfyUI     Platform = "comfyui"
	PlatformDBGPT       Platform = "dbgpt"
	PlatformChromaDB    Platform = "chromadb"
	PlatformQdrant      Platform = "qdrant"
	PlatformWeaviate    Platform = "weaviate"
	PlatformMilvus      Platform = "milvus"
	PlatformLocalAI     Platform = "localai"
	PlatformXinference  Platform = "xinference"
	PlatformJupyter     Platform = "jupyter"
)

func (t *Target) BaseURL() string {
	scheme := "http"
	if t.UseTLS {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
}

func (t *Target) WSURL() string {
	scheme := "ws"
	if t.UseTLS {
		scheme = "wss"
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
}

func (t Target) String() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

const (
	ConfidenceSignal    = "signal"
	ConfidenceConfirmed = "confirmed"
)

type Finding struct {
	Target      string   `json:"target"`
	Module      string   `json:"module"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Confidence  string   `json:"confidence,omitempty"`
	Timestamp   string   `json:"timestamp"`
}

func NewFinding(target, module, title string, sev Severity, desc string) Finding {
	return Finding{
		Target:      target,
		Module:      module,
		Title:       title,
		Severity:    sev,
		Description: desc,
		Confidence:  ConfidenceSignal,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
	}
}

func (f Finding) WithEvidence(e string) Finding {
	f.Evidence = e
	return f
}

func (f Finding) WithRemediation(r string) Finding {
	f.Remediation = r
	return f
}

func (f Finding) WithConfidence(c string) Finding {
	f.Confidence = c
	return f
}

func (f Finding) WithConfirmed() Finding {
	f.Confidence = ConfidenceConfirmed
	return f
}

func (f Finding) Print() {
	sevStr := f.Severity.String()
	fmt.Printf("  [%s] %s\n", colorSeverity(sevStr), f.Title)
	fmt.Printf("    Module: %s\n", f.Module)
	fmt.Printf("    %s\n", f.Description)
	if f.Evidence != "" {
		fmt.Printf("    Evidence: %s\n", TruncateStr(f.Evidence, 200))
	}
}

func colorSeverity(s string) string {
	switch s {
	case "CRITICAL":
		return "\033[41;37;1m" + s + "\033[0m"
	case "HIGH":
		return "\033[31m" + s + "\033[0m"
	case "MEDIUM":
		return "\033[33m" + s + "\033[0m"
	case "LOW":
		return "\033[34m" + s + "\033[0m"
	default:
		return "\033[36m" + s + "\033[0m"
	}
}

type ScanResult struct {
	Target   Target         `json:"target"`
	Findings []Finding      `json:"findings"`
	Errors   []string       `json:"errors,omitempty"`
	StartAt  string         `json:"start_at"`
	EndAt    string         `json:"end_at,omitempty"`
	Baseline *BaselineDelta `json:"baseline,omitempty"`
}

// BaselineDelta is the per-target diff summary against a saved baseline snapshot.
type BaselineDelta struct {
	BaselineFile         string   `json:"baseline_file,omitempty"`
	New                  int      `json:"new"`
	Resolved             int      `json:"resolved"`
	Unchanged            int      `json:"unchanged"`
	Escalated            int      `json:"escalated"`
	NewFingerprints      []string `json:"new_fingerprints,omitempty"`
	ResolvedFingerprints []string `json:"resolved_fingerprints,omitempty"`
}

func NewScanResult(t Target) *ScanResult {
	return &ScanResult{
		Target:   t,
		Findings: []Finding{},
		StartAt:  time.Now().UTC().Format(time.RFC3339),
	}
}

func (r *ScanResult) Add(f Finding) {
	r.Findings = append(r.Findings, f)
}

func (r *ScanResult) Done() {
	r.EndAt = time.Now().UTC().Format(time.RFC3339)
}

func (r *ScanResult) CountBySeverity(s Severity) int {
	c := 0
	for _, f := range r.Findings {
		if f.Severity == s {
			c++
		}
	}
	return c
}

func (r *ScanResult) CountConfirmed() int {
	count := 0
	for _, finding := range r.Findings {
		if finding.Confidence == ConfidenceConfirmed {
			count++
		}
	}
	return count
}

func (r *ScanResult) CountSignals() int {
	return len(r.Findings) - r.CountConfirmed()
}

func (r *ScanResult) RiskScore() int {
	return RiskScoreForFindings(r.Findings)
}

// RiskScoreForFindings scores a finding slice: highest impact per module,
// confirmed at full weight and signals at 60%, capped at 100.
func RiskScoreForFindings(findings []Finding) int {
	moduleWeights := make(map[string]float64)
	for _, finding := range findings {
		weight := float64(finding.Severity.Score())
		if finding.Confidence != ConfidenceConfirmed {
			weight *= 0.6
		}
		key := finding.Module
		if key == "" {
			key = finding.Title
		}
		if weight > moduleWeights[key] {
			moduleWeights[key] = weight
		}
	}
	score := 0
	for _, weight := range moduleWeights {
		score += int(weight + 0.5)
	}
	if score > 100 {
		return 100
	}
	return score
}

func (r *ScanResult) ChainScore() int {
	score := 0
	for _, f := range r.Findings {
		score += f.Severity.Score()
	}
	if score > 100 {
		return 100
	}
	return score
}

func TruncateStr(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !isCharBoundary(s, end) {
		end--
	}
	return s[:end]
}

func isCharBoundary(s string, i int) bool {
	return s[i]&0xC0 != 0x80
}

const MaxGeneratedIPs = 65536

func ParseTargets(spec string, tls bool) []Target {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	if strings.Contains(spec, ",") {
		var targets []Target
		for _, part := range strings.Split(spec, ",") {
			targets = append(targets, ParseTargets(strings.TrimSpace(part), tls)...)
		}
		return targets
	}
	if targets := tryParseCIDR(spec, tls); targets != nil {
		return targets
	}
	if targets := tryParseRange(spec, tls); targets != nil {
		return targets
	}
	if looksLikeIPv4Range(spec) {
		return nil
	}
	return []Target{parseSingleTarget(spec, tls)}
}

func parseSingleTarget(spec string, tls bool) Target {
	host := spec
	port := 8080
	if tls {
		port = 443
	}
	if ip := net.ParseIP(spec); ip != nil {
		return Target{Host: spec, Port: port, UseTLS: tls}
	}
	if strings.HasPrefix(spec, "[") && strings.HasSuffix(spec, "]") {
		return Target{Host: strings.Trim(spec, "[]"), Port: port, UseTLS: tls}
	}
	if idx := strings.LastIndex(spec, ":"); idx > 0 && !strings.Contains(spec[idx+1:], ":") {
		host = spec[:idx]
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
		if p, err := parsePort(spec[idx+1:]); err == nil {
			port = p
		}
	}
	return Target{Host: host, Port: port, UseTLS: tls}
}

func parsePort(s string) (int, error) {
	var p int
	_, err := fmt.Sscanf(s, "%d", &p)
	return p, err
}

func tryParseCIDR(spec string, tls bool) []Target {
	slashIdx := strings.Index(spec, "/")
	if slashIdx < 0 {
		return nil
	}
	ipStr := spec[:slashIdx]
	afterSlash := spec[slashIdx+1:]

	prefix := afterSlash
	port := 0
	if colonIdx := strings.Index(afterSlash, ":"); colonIdx >= 0 {
		prefix = afterSlash[:colonIdx]
		fmt.Sscanf(afterSlash[colonIdx+1:], "%d", &port)
	}

	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return nil
	}
	var prefixLen int
	fmt.Sscanf(prefix, "%d", &prefixLen)
	if prefixLen > 32 {
		return nil
	}

	if port == 0 {
		if tls {
			port = 443
		} else {
			port = 8080
		}
	}

	hostBits := 32 - prefixLen
	count := 1 << hostBits
	if count > MaxGeneratedIPs {
		return nil
	}

	ipU32 := uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
	network := ipU32 &^ (uint32(1)<<hostBits - 1)
	skipEndpoints := prefixLen < 31 && hostBits >= 2

	var targets []Target
	for i := 0; i < count; i++ {
		if skipEndpoints && (i == 0 || i == count-1) {
			continue
		}
		addr := network + uint32(i)
		targets = append(targets, Target{
			Host:   fmt.Sprintf("%d.%d.%d.%d", byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)),
			Port:   port,
			UseTLS: tls,
		})
	}
	return targets
}

func tryParseRange(spec string, tls bool) []Target {
	dashIdx := strings.Index(spec, "-")
	if dashIdx < 0 {
		return nil
	}
	startStr := spec[:dashIdx]
	startIP := net.ParseIP(startStr).To4()
	if startIP == nil {
		return nil
	}

	afterDash := spec[dashIdx+1:]
	endStr := afterDash
	port := 0
	if colonIdx := strings.LastIndex(afterDash, ":"); colonIdx >= 0 {
		candidate := afterDash[:colonIdx]
		if net.ParseIP(candidate).To4() != nil {
			endStr = candidate
			fmt.Sscanf(afterDash[colonIdx+1:], "%d", &port)
		}
	}

	endIP := net.ParseIP(endStr).To4()
	if endIP == nil {
		return nil
	}

	startU32 := uint32(startIP[0])<<24 | uint32(startIP[1])<<16 | uint32(startIP[2])<<8 | uint32(startIP[3])
	endU32 := uint32(endIP[0])<<24 | uint32(endIP[1])<<16 | uint32(endIP[2])<<8 | uint32(endIP[3])

	if endU32 < startU32 {
		return nil
	}
	count := uint64(endU32) - uint64(startU32) + 1
	if count > MaxGeneratedIPs {
		return nil
	}

	if port == 0 {
		if tls {
			port = 443
		} else {
			port = 8080
		}
	}

	var targets []Target
	for i := uint64(startU32); i <= uint64(endU32); i++ {
		targets = append(targets, Target{
			Host:   fmt.Sprintf("%d.%d.%d.%d", byte(i>>24), byte(i>>16), byte(i>>8), byte(i)),
			Port:   port,
			UseTLS: tls,
		})
	}
	return targets
}

func looksLikeIPv4Range(spec string) bool {
	dashIdx := strings.Index(spec, "-")
	if dashIdx < 0 || net.ParseIP(spec[:dashIdx]).To4() == nil {
		return false
	}
	afterDash := spec[dashIdx+1:]
	if colonIdx := strings.LastIndex(afterDash, ":"); colonIdx >= 0 {
		candidate := afterDash[:colonIdx]
		if net.ParseIP(candidate).To4() != nil {
			afterDash = candidate
		}
	}
	return net.ParseIP(afterDash).To4() != nil
}

func ParseTargetsFile(path string, tls bool) ([]Target, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var targets []Target
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, ParseTargets(line, tls)...)
	}
	return targets, nil
}
