package nuclei

import (
	"crypto/tls"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/utils"
	"gopkg.in/yaml.v3"
)

type Template struct {
	ID        string                 `yaml:"id"`
	Info      TemplateInfo           `yaml:"info"`
	HTTP      []HTTPRequest          `yaml:"http"`
	Requests  []HTTPRequest          `yaml:"requests"`
	Websocket []WebSocketRequest     `yaml:"websocket"`
	Variables map[string]interface{} `yaml:"variables"`
}

type TemplateInfo struct {
	Name        string      `yaml:"name"`
	Severity    string      `yaml:"severity"`
	Description string      `yaml:"description"`
	Tags        interface{} `yaml:"tags"`
	Reference   interface{} `yaml:"reference"`
}

type HTTPRequest struct {
	Method            string              `yaml:"method"`
	Path              []string            `yaml:"path"`
	Body              string              `yaml:"body"`
	Headers           map[string]string   `yaml:"headers"`
	Raw               []string            `yaml:"raw"`
	Matchers          []Matcher           `yaml:"matchers"`
	MatchersCondition string              `yaml:"matchers-condition"`
	Extractors        []Extractor         `yaml:"extractors"`
	Payloads          map[string][]string `yaml:"payloads"`
	Attack            string              `yaml:"attack"`
	StopAtFirstMatch  bool                `yaml:"stop-at-first-match"`
	Race              bool                `yaml:"race"`
	RaceCount         int                 `yaml:"race_count"`
}

type WebSocketRequest struct {
	Address           string            `yaml:"address"`
	Headers           map[string]string `yaml:"headers"`
	Inputs            []WebSocketInput  `yaml:"inputs"`
	Matchers          []Matcher         `yaml:"matchers"`
	MatchersCondition string            `yaml:"matchers-condition"`
	Extractors        []Extractor       `yaml:"extractors"`
}

type WebSocketInput struct {
	Data string `yaml:"data"`
}

type Matcher struct {
	Type            string   `yaml:"type"`
	Part            string   `yaml:"part"`
	Name            string   `yaml:"name"`
	Words           []string `yaml:"words"`
	Regex           []string `yaml:"regex"`
	Status          []int    `yaml:"status"`
	Size            []int    `yaml:"size"`
	Condition       string   `yaml:"condition"`
	Negative        bool     `yaml:"negative"`
	CaseInsensitive bool     `yaml:"case-insensitive"`
}

type Extractor struct {
	Type  string   `yaml:"type"`
	Name  string   `yaml:"name"`
	Part  string   `yaml:"part"`
	Regex []string `yaml:"regex"`
	JSON  []string `yaml:"json"`
	Group int      `yaml:"group"`
}

type Runner struct {
	TemplatesDir       string
	Templates          []*Template
	Variables          map[string]string
	InsecureSkipVerify bool
	Concurrency        int
	client             *http.Client
}

func NewRunner(templatesDir string) *Runner {
	return &Runner{
		TemplatesDir:       templatesDir,
		Variables:          make(map[string]string),
		InsecureSkipVerify: true,
		Concurrency:        8,
		client: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: true,
				},
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (r *Runner) SetVariable(name, value string) {
	if r.Variables == nil {
		r.Variables = make(map[string]string)
	}
	r.Variables[name] = value
}

func (r *Runner) SetPinnedTarget(host, ip string) {
	if strings.TrimSpace(host) == "" || strings.TrimSpace(ip) == "" {
		return
	}
	timeout := 10 * time.Second
	if r.client != nil && r.client.Timeout > 0 {
		timeout = r.client.Timeout
	}
	r.client = utils.BuildPinnedClient(timeout, nil, r.InsecureSkipVerify, host, ip)
}

func (r *Runner) LoadTemplates() error {
	info, err := os.Stat(r.TemplatesDir)
	if err != nil {
		return fmt.Errorf("templates directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("templates path is not a directory: %s", r.TemplatesDir)
	}
	var files []string
	err = filepath.WalkDir(r.TemplatesDir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			if path != r.TemplatesDir && strings.HasPrefix(entry.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext == ".yaml" || ext == ".yml" {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("walk templates: %w", err)
	}
	sort.Strings(files)

	r.Templates = nil
	for _, file := range files {
		handle, err := os.Open(file)
		if err != nil {
			continue
		}
		decoder := yaml.NewDecoder(handle)
		for {
			var tpl Template
			err := decoder.Decode(&tpl)
			if err == io.EOF {
				break
			}
			if err != nil {
				break
			}
			if tpl.ID != "" {
				r.Templates = append(r.Templates, &tpl)
			}
		}
		handle.Close()
	}
	sort.Slice(r.Templates, func(i, j int) bool {
		return r.Templates[i].ID < r.Templates[j].ID
	})
	return nil
}

func (r *Runner) ListTemplates() {
	fmt.Printf("\033[36m[*]\033[0m Loaded %d Nuclei templates\n\n", len(r.Templates))
	fmt.Printf("  %-4s %-30s %-12s %s\n", "#", "ID", "Severity", "Name")
	fmt.Printf("  %s\n", "────────────────────────────────────────────────────────────────")
	for i, tpl := range r.Templates {
		sev := tpl.Info.Severity
		if sev == "" {
			sev = "info"
		}
		fmt.Printf("  %-4d %-30s %-12s %s\n", i+1, tpl.ID, sev, tpl.Info.Name)
	}
}

func (r *Runner) RunTemplate(tpl *Template, targetURL string) (*Finding, error) {
	return r.runTemplate(tpl, targetURL)
}

func matchMatcher(m Matcher, body string, status int) bool {
	return matchMatcherView(m, responseView{Body: body, Headers: "", All: body, Status: status})
}

func truncateStr(s string, maxLen int) string {
	return truncateUTF8(s, maxLen)
}

type Finding struct {
	TemplateID string            `json:"template_id"`
	Name       string            `json:"name"`
	Severity   string            `json:"severity"`
	URL        string            `json:"url"`
	Evidence   string            `json:"evidence,omitempty"`
	Extracted  map[string]string `json:"extracted,omitempty"`
}

func (r *Runner) RunAll(targetURL string) []*Finding {
	return r.runAll(targetURL)
}
