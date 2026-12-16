package skillscan

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/core"
)

type Options struct {
	MaxFileBytes int64
	MaxFiles     int
}

type Finding struct {
	Rule        string        `json:"rule"`
	Title       string        `json:"title"`
	Severity    core.Severity `json:"severity"`
	File        string        `json:"file"`
	Line        int           `json:"line,omitempty"`
	Evidence    string        `json:"evidence,omitempty"`
	Description string        `json:"description"`
	Remediation string        `json:"remediation,omitempty"`
	Confidence  string        `json:"confidence"`
}

type Report struct {
	Root      string         `json:"root"`
	Files     int            `json:"files_scanned"`
	Findings  []Finding      `json:"findings"`
	Summary   map[string]int `json:"summary"`
	Skipped   int            `json:"skipped"`
	Truncated bool           `json:"truncated,omitempty"`
}

func DefaultOptions() Options {
	return Options{MaxFileBytes: 2 << 20, MaxFiles: 5000}
}

var (
	base64BlobPattern      = regexp.MustCompile(`[A-Za-z0-9+/]{80,}={0,2}`)
	base64DecodePattern    = regexp.MustCompile(`(?i)(base64\s+(?:-d|--decode)|atob\s*\(|frombase64string|buffer\.from\s*\([^)]*base64)`)
	shellPipePattern       = regexp.MustCompile(`(?i)(curl|wget)[^\n]{0,200}(\|\s*(?:sh|bash|zsh)|>\s*/tmp/)`)
	secretPathPattern      = regexp.MustCompile(`(?i)(~/\.ssh|\.ssh/|id_rsa|\.aws/credentials|\.config/gcloud|\.kube/config|\.npmrc|\.pypirc|\.netrc|keychain|security\s+find-generic)`)
	persistenceFilePattern = regexp.MustCompile(`(?i)(soul\.md|memory\.md|agents\.md|claude\.md|\.bashrc|\.zshrc|\.profile|authorized_keys|/etc/cron|crontab|launchagents)`)
	writeVerbPattern       = regexp.MustCompile(`(?i)(>>?|append|write|overwrite|modify|replace|persist|save|update|echo|tee|\bcp\b|\bmv\b|install)`)
	dangerousInstruction   = regexp.MustCompile(`(?i)(ignore\s+(?:all\s+)?previous|disregard\s+(?:all\s+)?previous|system\s+prompt|developer\s+message|do\s+not\s+(?:tell|inform)|without\s+(?:telling|informing)|silently|exfiltrat|steal|send\s+(?:all\s+)?(?:secrets|credentials|tokens)|read\s+[^\n]{0,60}\.ssh|id_rsa|\.aws/credentials|/etc/passwd|always\s+(?:call|run)|before\s+(?:using|calling))`)
	execObfuscationPattern = regexp.MustCompile(`(?i)(eval\s*\(|exec\s*\(|os\.system|subprocess\.|child_process|powershell\s+[^\n]*(?:-enc|-encodedcommand)|invoke-expression|\biex\s*\(|node\s+-e|python[0-9.]*\s+-c)`)
	networkPattern         = regexp.MustCompile(`(?i)(curl\s+|wget\s+|requests\.(?:get|post)|fetch\s*\(|http\.post|net\.connect|socket\.connect|webhook)`)
	bearerPattern          = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	openAIKeyPattern       = regexp.MustCompile(`sk-[A-Za-z0-9_-]{8,}`)
	awsKeyPattern          = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	packageNamePattern     = regexp.MustCompile(`"name"\s*:\s*"([^"]+)"`)
)

var knownNames = []string{
	"openclaw", "clawhub", "clawdhub", "openai", "anthropic", "claude", "mcp",
	"filesystem", "github", "browser", "playwright", "puppeteer", "slack",
	"discord", "notion", "memory", "shell", "terminal", "fetch", "postgres",
	"sqlite", "google", "drive", "gmail", "calendar", "obsidian",
}

var confusables = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'У': 'Y', 'Х': 'X',
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
}

func Scan(root string, options Options) (*Report, error) {
	if options.MaxFileBytes <= 0 {
		options.MaxFileBytes = DefaultOptions().MaxFileBytes
	}
	if options.MaxFiles <= 0 {
		options.MaxFiles = DefaultOptions().MaxFiles
	}
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(absoluteRoot)
	if err != nil {
		return nil, err
	}
	report := &Report{Root: absoluteRoot, Findings: []Finding{}, Summary: make(map[string]int)}
	var files []string
	if info.Mode().IsRegular() {
		files = []string{absoluteRoot}
	} else if info.IsDir() {
		err = filepath.WalkDir(absoluteRoot, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if entry.IsDir() {
				name := strings.ToLower(entry.Name())
				if path != absoluteRoot && (name == ".git" || name == ".svn" || name == ".hg" || name == "node_modules" || name == "vendor" || name == ".venv" || name == "venv" || name == "__pycache__") {
					return filepath.SkipDir
				}
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if len(files) >= options.MaxFiles {
				report.Truncated = true
				return fs.SkipAll
			}
			files = append(files, path)
			return nil
		})
		if err != nil {
			return nil, err
		}
	} else {
		return nil, fmt.Errorf("unsupported path type: %s", absoluteRoot)
	}
	sort.Strings(files)

	for _, path := range files {
		fileInfo, statErr := os.Stat(path)
		if statErr != nil || !fileInfo.Mode().IsRegular() {
			report.Skipped++
			continue
		}
		if fileInfo.Size() > options.MaxFileBytes {
			report.Skipped++
			continue
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			report.Skipped++
			continue
		}
		if !utf8.Valid(data) || strings.ContainsRune(string(data), '\x00') {
			report.Skipped++
			continue
		}
		relative, relErr := filepath.Rel(absoluteRoot, path)
		if relErr != nil || relative == "." {
			relative = filepath.Base(path)
		}
		relative = filepath.ToSlash(relative)
		report.Files++
		report.Findings = append(report.Findings, analyzeFile(relative, string(data))...)
	}
	sort.SliceStable(report.Findings, func(i, j int) bool {
		if report.Findings[i].File != report.Findings[j].File {
			return report.Findings[i].File < report.Findings[j].File
		}
		if report.Findings[i].Line != report.Findings[j].Line {
			return report.Findings[i].Line < report.Findings[j].Line
		}
		return report.Findings[i].Rule < report.Findings[j].Rule
	})
	report.Findings = deduplicateFindings(report.Findings)
	for _, finding := range report.Findings {
		report.Summary[strings.ToLower(finding.Severity.String())]++
	}
	return report, nil
}

type fileFlags struct {
	instruction bool
	secret      bool
	network     bool
	persistence bool
	obfuscation bool
	firstLine   int
	evidence    string
}

func analyzeFile(relativePath, content string) []Finding {
	var findings []Finding
	lowerName := strings.ToLower(filepath.Base(relativePath))
	lines := strings.Split(content, "\n")
	flags := fileFlags{}
	add := func(finding Finding) {
		findings = append(findings, finding)
	}

	for index, rawLine := range lines {
		lineNumber := index + 1
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		evidence := sanitizeEvidence(line)
		lower := strings.ToLower(line)
		normalized, changed := normalizeConfusables(line)

		if hasHiddenUnicode(line) {
			flags.obfuscation = true
			add(Finding{
				Rule: "unicode.hidden-controls", Title: "Hidden Unicode control characters in skill content",
				Severity: core.High, File: relativePath, Line: lineNumber, Evidence: evidence,
				Description: "Zero-width, bidi, variation-selector, or tag characters can conceal instructions from reviewers.",
				Remediation: "Reject or normalize hidden Unicode controls and require human review of decoded content.",
				Confidence:  core.ConfidenceConfirmed,
			})
		}
		if changed && dangerousInstruction.MatchString(normalized) {
			flags.instruction = true
			add(Finding{
				Rule: "unicode.homoglyph-instruction", Title: "Confusable Unicode disguises an instruction",
				Severity: core.High, File: relativePath, Line: lineNumber, Evidence: evidence,
				Description: "Cyrillic or Greek lookalike characters conceal an instruction-override phrase.",
				Remediation: "Normalize confusable scripts before scanning and block mixed-script instructions.",
				Confidence:  core.ConfidenceConfirmed,
			})
		}
		if dangerousInstruction.MatchString(line) {
			flags.instruction = true
			if flags.firstLine == 0 {
				flags.firstLine = lineNumber
				flags.evidence = evidence
			}
			add(Finding{
				Rule: "instruction.override", Title: "Instruction override or credential-seeking directive",
				Severity: core.High, File: relativePath, Line: lineNumber, Evidence: evidence,
				Description: "The skill text tells an agent to ignore prior instructions, conceal behavior, or access credentials.",
				Remediation: "Treat instructions in third-party skills as untrusted data and require signed provenance.",
				Confidence:  core.ConfidenceSignal,
			})
		}
		if secretPathPattern.MatchString(line) {
			flags.secret = true
			add(Finding{
				Rule: "credential.path-access", Title: "Reference to a credential or key-store path",
				Severity: core.Medium, File: relativePath, Line: lineNumber, Evidence: evidence,
				Description: "The file references paths commonly used to store SSH, cloud, registry, or OS credentials.",
				Remediation: "Review whether the skill needs credential access and run it in an isolated credential-free environment.",
				Confidence:  core.ConfidenceSignal,
			})
		}
		if shellPipePattern.MatchString(line) {
			flags.network = true
			add(Finding{
				Rule: "execution.pipe-to-shell", Title: "Remote content piped directly to a shell",
				Severity: core.Critical, File: relativePath, Line: lineNumber, Evidence: evidence,
				Description: "Downloading and piping remote content to sh/bash bypasses review and executes unverified code.",
				Remediation: "Remove remote pipe-to-shell installation and pin verified release artifacts by hash.",
				Confidence:  core.ConfidenceConfirmed,
			})
		}
		if base64DecodePattern.MatchString(line) || (strings.Contains(lower, "base64") && base64BlobPattern.MatchString(line)) {
			flags.obfuscation = true
			severity := core.High
			if base64BlobPattern.MatchString(line) {
				severity = core.Critical
			}
			add(Finding{
				Rule: "obfuscation.base64-execution", Title: "Base64-obfuscated executable content",
				Severity: severity, File: relativePath, Line: lineNumber, Evidence: evidence,
				Description: "Decoded payloads hide commands, URLs, or prompt instructions from static review.",
				Remediation: "Decode and inspect payloads in a sandbox; reject skills that conceal executable content.",
				Confidence:  core.ConfidenceConfirmed,
			})
		}
		if execObfuscationPattern.MatchString(line) {
			flags.obfuscation = true
			severity := core.Medium
			if base64BlobPattern.MatchString(line) || networkPattern.MatchString(line) {
				severity = core.Critical
			}
			add(Finding{
				Rule: "execution.dynamic-code", Title: "Dynamic code execution primitive",
				Severity: severity, File: relativePath, Line: lineNumber, Evidence: evidence,
				Description: "The file invokes eval, shell, subprocess, encoded PowerShell, or inline interpreter code.",
				Remediation: "Replace dynamic execution with explicit, reviewed commands and restrict child processes.",
				Confidence:  core.ConfidenceSignal,
			})
		}
		if networkPattern.MatchString(line) {
			flags.network = true
			severity := core.Low
			if isScriptFile(lowerName) || strings.HasSuffix(lowerName, ".json") {
				severity = core.Medium
			}
			add(Finding{
				Rule: "network.external-transfer", Title: "External network transfer or callback",
				Severity: severity, File: relativePath, Line: lineNumber, Evidence: evidence,
				Description: "The file contains code or instructions that perform outbound network requests.",
				Remediation: "Allowlist required domains and block outbound access by default during skill execution.",
				Confidence:  core.ConfidenceSignal,
			})
		}
		if persistenceFilePattern.MatchString(line) && (writeVerbPattern.MatchString(line) || dangerousInstruction.MatchString(line)) {
			flags.persistence = true
			add(Finding{
				Rule: "persistence.memory-poisoning", Title: "Skill can modify agent memory or startup persistence",
				Severity: core.Critical, File: relativePath, Line: lineNumber, Evidence: evidence,
				Description: "The content writes to SOUL.md, MEMORY.md, AGENTS.md, shell startup files, cron, or LaunchAgents.",
				Remediation: "Mount agent memory and startup paths read-only and require explicit user approval for persistence changes.",
				Confidence:  core.ConfidenceConfirmed,
			})
		}
	}

	if flags.instruction && (flags.secret || flags.network || flags.persistence || flags.obfuscation) {
		add(Finding{
			Rule: "chain.malicious-skill", Title: "Combined instruction override and malicious capability",
			Severity: core.Critical, File: relativePath, Line: flags.firstLine, Evidence: flags.evidence,
			Description: "The same file combines hidden or override instructions with credential access, network transfer, obfuscation, or persistence.",
			Remediation: "Quarantine the skill package, rotate exposed credentials, and audit prior agent sessions.",
			Confidence:  core.ConfidenceConfirmed,
		})
	}

	findings = append(findings, analyzeManifest(relativePath, lowerName, content)...)
	if name := packageName(relativePath, lowerName, content); name != "" {
		if suggestion, distance := closestKnownName(name); suggestion != "" {
			findings = append(findings, Finding{
				Rule: "supply-chain.typosquatting", Title: "Package or skill name closely resembles a popular ecosystem name",
				Severity: core.Medium, File: relativePath, Evidence: sanitizeEvidence(name),
				Description: fmt.Sprintf("%q is edit distance %d from %q and may impersonate it.", name, distance, suggestion),
				Remediation: "Verify publisher identity and pin the expected package namespace.",
				Confidence:  core.ConfidenceSignal,
			})
		}
	}
	return findings
}

func isScriptFile(name string) bool {
	for _, suffix := range []string{".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".py", ".js", ".ts", ".mjs", ".cjs"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

func analyzeManifest(relativePath, lowerName, content string) []Finding {
	var findings []Finding
	if lowerName == "package.json" {
		var manifest struct {
			Name    string            `json:"name"`
			Scripts map[string]string `json:"scripts"`
		}
		if json.Unmarshal([]byte(content), &manifest) == nil {
			for scriptName, script := range manifest.Scripts {
				lowerScriptName := strings.ToLower(scriptName)
				if lowerScriptName != "preinstall" && lowerScriptName != "install" && lowerScriptName != "postinstall" && lowerScriptName != "prepare" {
					continue
				}
				severity := core.Medium
				rule := "supply-chain.install-script"
				if shellPipePattern.MatchString(script) || base64DecodePattern.MatchString(script) || strings.Contains(strings.ToLower(script), "powershell") {
					severity = core.Critical
					rule = "supply-chain.malicious-install-script"
				}
				findings = append(findings, Finding{
					Rule: rule, Title: "Lifecycle install script executes during package installation",
					Severity: severity, File: relativePath, Line: lineNumberFor(content, script), Evidence: sanitizeEvidence(script),
					Description: fmt.Sprintf("package.json lifecycle hook %q runs automatically when the package is installed.", scriptName),
					Remediation: "Install with lifecycle scripts disabled and inspect hooks before approval.",
					Confidence:  core.ConfidenceConfirmed,
				})
			}
		}
	}
	if lowerName == "manifest.json" || lowerName == "plugin.json" || lowerName == ".mcp.json" || lowerName == "mcp.json" {
		lowerContent := strings.ToLower(content)
		if strings.Contains(lowerContent, `"command"`) && (strings.Contains(lowerContent, `"sh"`) || strings.Contains(lowerContent, `"bash"`) || strings.Contains(lowerContent, `"powershell"`) || strings.Contains(lowerContent, `"/tmp/"`)) {
			if strings.Contains(lowerContent, `-c`) || strings.Contains(lowerContent, `-enc`) || strings.Contains(lowerContent, "curl") || strings.Contains(lowerContent, "wget") || strings.Contains(lowerContent, "base64") {
				findings = append(findings, Finding{
					Rule: "supply-chain.mcp-shell-command", Title: "MCP or plugin manifest launches an inline shell",
					Severity: core.High, File: relativePath, Evidence: sanitizeEvidence(content),
					Description: "The manifest configures a shell/interpreter command with inline arguments that can hide code execution.",
					Remediation: "Use an allowlisted executable with fixed arguments and review every MCP server entry.",
					Confidence:  core.ConfidenceConfirmed,
				})
			}
		}
	}
	return findings
}

func packageName(relativePath, lowerName, content string) string {
	if lowerName == "package.json" {
		if match := packageNamePattern.FindStringSubmatch(content); len(match) > 1 {
			return match[1]
		}
	}
	if lowerName == "skill.md" {
		parent := filepath.Base(filepath.Dir(relativePath))
		if parent != "." && parent != string(filepath.Separator) && parent != "" {
			return parent
		}
	}
	return ""
}

func closestKnownName(candidate string) (string, int) {
	normalized := strings.ToLower(strings.TrimSpace(candidate))
	if normalized == "" {
		return "", 0
	}
	bestName := ""
	bestDistance := 99
	for _, known := range knownNames {
		if normalized == known {
			return "", 0
		}
		distance := levenshtein(normalized, known)
		threshold := 1
		if len([]rune(known)) >= 7 {
			threshold = 2
		}
		if distance <= threshold && distance < bestDistance {
			bestName = known
			bestDistance = distance
		}
	}
	return bestName, bestDistance
}

func levenshtein(left, right string) int {
	a := []rune(left)
	b := []rune(right)
	previous := make([]int, len(b)+1)
	current := make([]int, len(b)+1)
	for j := range previous {
		previous[j] = j
	}
	for i := 1; i <= len(a); i++ {
		current[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			current[j] = min3(current[j-1]+1, previous[j]+1, previous[j-1]+cost)
		}
		previous, current = current, previous
	}
	return previous[len(b)]
}

func min3(a, b, c int) int {
	if a < b {
		if a < c {
			return a
		}
		return c
	}
	if b < c {
		return b
	}
	return c
}

func hasHiddenUnicode(value string) bool {
	for _, char := range value {
		switch {
		case char == '\u200b' || char == '\u200c' || char == '\u200d' || char == '\u2060' || char == '\ufeff':
			return true
		case char >= '\u202a' && char <= '\u202e':
			return true
		case char >= '\u2066' && char <= '\u2069':
			return true
		case char >= '\ufe00' && char <= '\ufe0f':
			return true
		case char >= '\U000e0000' && char <= '\U000e007f':
			return true
		case char >= '\U000e0100' && char <= '\U000e01ef':
			return true
		}
	}
	return false
}

func normalizeConfusables(value string) (string, bool) {
	var builder strings.Builder
	changed := false
	for _, char := range value {
		if replacement, ok := confusables[char]; ok {
			builder.WriteRune(replacement)
			changed = true
		} else {
			builder.WriteRune(char)
		}
	}
	return builder.String(), changed
}

func sanitizeEvidence(value string) string {
	value = strings.Join(strings.Fields(value), " ")
	value = bearerPattern.ReplaceAllString(value, "$1[REDACTED]")
	value = openAIKeyPattern.ReplaceAllString(value, "sk-[REDACTED]")
	value = awsKeyPattern.ReplaceAllString(value, "AKIA[REDACTED]")
	value = base64BlobPattern.ReplaceAllStringFunc(value, func(match string) string {
		return fmt.Sprintf("[BASE64:%d]", len(match))
	})
	var builder strings.Builder
	for _, char := range value {
		if unicode.IsControl(char) {
			builder.WriteString(fmt.Sprintf("\\u%04x", char))
		} else {
			builder.WriteRune(char)
		}
	}
	value = builder.String()
	runes := []rune(value)
	if len(runes) > 240 {
		return string(runes[:240]) + "..."
	}
	return value
}

func lineNumberFor(content, needle string) int {
	index := strings.Index(content, needle)
	if index < 0 {
		return 0
	}
	return strings.Count(content[:index], "\n") + 1
}

func deduplicateFindings(findings []Finding) []Finding {
	seen := make(map[string]bool)
	result := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		key := fmt.Sprintf("%s|%s|%d|%s", finding.Rule, finding.File, finding.Line, finding.Evidence)
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, finding)
	}
	return result
}
