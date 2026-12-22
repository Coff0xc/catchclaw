package catchclaw

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/core"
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

func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(strings.ToLower(s.String()))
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

type Target struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	UseTLS   bool     `json:"use_tls"`
	Token    string   `json:"-"`
	Platform Platform `json:"platform,omitempty"`
}

func (t Target) String() string {
	host := strings.TrimSpace(t.Host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", t.Port))
}

func ParseTarget(spec string, useTLS bool) (Target, error) {
	parsed := core.ParseTargets(strings.TrimSpace(spec), useTLS)
	if len(parsed) != 1 {
		return Target{}, fmt.Errorf("target %q must resolve to exactly one host:port", spec)
	}
	target := targetFromCore(parsed[0])
	if _, err := target.toCore(); err != nil {
		return Target{}, err
	}
	return target, nil
}

func (t Target) toCore() (core.Target, error) {
	host := strings.TrimSpace(t.Host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	if host == "" {
		return core.Target{}, fmt.Errorf("target host is required")
	}
	if strings.ContainsAny(host, "/?#@ \t\r\n") {
		return core.Target{}, fmt.Errorf("target host %q must not contain a scheme, path, or whitespace", t.Host)
	}
	if t.Port < 1 || t.Port > 65535 {
		return core.Target{}, fmt.Errorf("target port %d is outside 1-65535", t.Port)
	}
	return core.Target{
		Host:     host,
		Port:     t.Port,
		UseTLS:   t.UseTLS,
		Token:    t.Token,
		Platform: core.Platform(t.Platform),
	}, nil
}

func targetFromCore(target core.Target) Target {
	return Target{
		Host:     target.Host,
		Port:     target.Port,
		UseTLS:   target.UseTLS,
		Token:    target.Token,
		Platform: Platform(target.Platform),
	}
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

func findingFromCore(finding core.Finding) Finding {
	return Finding{
		Target:      finding.Target,
		Module:      finding.Module,
		Title:       finding.Title,
		Severity:    Severity(finding.Severity),
		Description: finding.Description,
		Evidence:    finding.Evidence,
		Remediation: finding.Remediation,
		Confidence:  finding.Confidence,
		Timestamp:   finding.Timestamp,
	}
}

func findingToCore(finding Finding) core.Finding {
	return core.Finding{
		Target:      finding.Target,
		Module:      finding.Module,
		Title:       finding.Title,
		Severity:    core.Severity(finding.Severity),
		Description: finding.Description,
		Evidence:    finding.Evidence,
		Remediation: finding.Remediation,
		Confidence:  finding.Confidence,
		Timestamp:   finding.Timestamp,
	}
}

type BaselineDelta struct {
	BaselineFile         string   `json:"baseline_file,omitempty"`
	New                  int      `json:"new"`
	Resolved             int      `json:"resolved"`
	Unchanged            int      `json:"unchanged"`
	Escalated            int      `json:"escalated"`
	NewFingerprints      []string `json:"new_fingerprints,omitempty"`
	ResolvedFingerprints []string `json:"resolved_fingerprints,omitempty"`
}

type ScanResult struct {
	Target   Target         `json:"target"`
	Findings []Finding      `json:"findings"`
	Errors   []string       `json:"errors,omitempty"`
	StartAt  string         `json:"start_at"`
	EndAt    string         `json:"end_at,omitempty"`
	Baseline *BaselineDelta `json:"baseline,omitempty"`
}

func resultFromCore(result *core.ScanResult) *ScanResult {
	converted := &ScanResult{
		Target:   targetFromCore(result.Target),
		Findings: make([]Finding, 0, len(result.Findings)),
		Errors:   append([]string(nil), result.Errors...),
		StartAt:  result.StartAt,
		EndAt:    result.EndAt,
	}
	for _, finding := range result.Findings {
		converted.Findings = append(converted.Findings, findingFromCore(finding))
	}
	if result.Baseline != nil {
		converted.Baseline = &BaselineDelta{
			BaselineFile:         result.Baseline.BaselineFile,
			New:                  result.Baseline.New,
			Resolved:             result.Baseline.Resolved,
			Unchanged:            result.Baseline.Unchanged,
			Escalated:            result.Baseline.Escalated,
			NewFingerprints:      append([]string{}, result.Baseline.NewFingerprints...),
			ResolvedFingerprints: append([]string{}, result.Baseline.ResolvedFingerprints...),
		}
	}
	return converted
}

func resultToCore(result *ScanResult) (*core.ScanResult, error) {
	if result == nil {
		return nil, fmt.Errorf("scan result is nil")
	}
	target, err := result.Target.toCore()
	if err != nil {
		return nil, err
	}
	converted := &core.ScanResult{
		Target:   target,
		Findings: make([]core.Finding, 0, len(result.Findings)),
		Errors:   append([]string(nil), result.Errors...),
		StartAt:  result.StartAt,
		EndAt:    result.EndAt,
	}
	for _, finding := range result.Findings {
		converted.Findings = append(converted.Findings, findingToCore(finding))
	}
	if result.Baseline != nil {
		converted.Baseline = &core.BaselineDelta{
			BaselineFile:         result.Baseline.BaselineFile,
			New:                  result.Baseline.New,
			Resolved:             result.Baseline.Resolved,
			Unchanged:            result.Baseline.Unchanged,
			Escalated:            result.Baseline.Escalated,
			NewFingerprints:      append([]string{}, result.Baseline.NewFingerprints...),
			ResolvedFingerprints: append([]string{}, result.Baseline.ResolvedFingerprints...),
		}
	}
	return converted, nil
}

func (r *ScanResult) CountBySeverity(severity Severity) int {
	count := 0
	for _, finding := range r.Findings {
		if finding.Severity == severity {
			count++
		}
	}
	return count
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
	findings := make([]core.Finding, 0, len(r.Findings))
	for _, finding := range r.Findings {
		findings = append(findings, findingToCore(finding))
	}
	return core.RiskScoreForFindings(findings)
}

func newFinding(target, module string, meta ModuleMeta, finding Finding) core.Finding {
	if finding.Target == "" {
		finding.Target = target
	}
	if finding.Module == "" {
		finding.Module = meta.ID
	}
	if finding.Confidence == "" {
		finding.Confidence = ConfidenceSignal
	}
	if finding.Timestamp == "" {
		finding.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	return findingToCore(finding)
}
