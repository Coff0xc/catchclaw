package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

type LogLevel int

const (
	LogInfo LogLevel = iota
	LogDebug
	LogTrace
	LogWarn
	LogError
	LogQuiet
)

func (l LogLevel) String() string {
	return []string{"info", "debug", "trace", "warn", "error", "quiet"}[l]
}

func ParseLogLevel(s string) LogLevel {
	switch strings.ToLower(s) {
	case "debug":
		return LogDebug
	case "trace":
		return LogTrace
	case "warn", "warning":
		return LogWarn
	case "error":
		return LogError
	case "quiet", "silent":
		return LogQuiet
	default:
		return LogInfo
	}
}

type ProxyConfig struct {
	HTTP   string `json:"http,omitempty" yaml:"http" toml:"http"`
	HTTPS  string `json:"https,omitempty" yaml:"https" toml:"https"`
	SOCKS5 string `json:"socks5,omitempty" yaml:"socks5" toml:"socks5"`
}

type GraphConfig struct {
	ExportMermaid bool   `json:"export_mermaid" yaml:"export_mermaid" toml:"export_mermaid"`
	ExportJSON    bool   `json:"export_json" yaml:"export_json" toml:"export_json"`
	OutputDir     string `json:"output_dir,omitempty" yaml:"output_dir" toml:"output_dir"`
}

type PayloadConfig struct {
	File           string `json:"file,omitempty" yaml:"file" toml:"file"`
	EnableMutation bool   `json:"enable_mutation" yaml:"enable_mutation" toml:"enable_mutation"`
}

type TargetConfig struct {
	Host  string `json:"host,omitempty" yaml:"host" toml:"host"`
	Port  int    `json:"port,omitempty" yaml:"port" toml:"port"`
	TLS   bool   `json:"tls,omitempty" yaml:"tls" toml:"tls"`
	Token string `json:"token,omitempty" yaml:"token" toml:"token"`
}

type ScannerConfig struct {
	Timeout       int    `json:"timeout,omitempty" yaml:"timeout" toml:"timeout"`
	Concurrency   int    `json:"concurrency,omitempty" yaml:"concurrency" toml:"concurrency"`
	LogLevel      string `json:"log_level,omitempty" yaml:"log_level" toml:"log_level"`
	Aggressive    bool   `json:"aggressive,omitempty" yaml:"aggressive" toml:"aggressive"`
	CallbackURL   string `json:"callback_url,omitempty" yaml:"callback_url" toml:"callback_url"`
	TLSSkipVerify *bool  `json:"tls_skip_verify,omitempty" yaml:"tls_skip_verify" toml:"tls_skip_verify"`
}

type ProfileConfig struct {
	Scanner *ScannerConfig `json:"scanner,omitempty" yaml:"scanner" toml:"scanner"`
	Proxy   *ProxyConfig   `json:"proxy,omitempty" yaml:"proxy" toml:"proxy"`
	Graph   *GraphConfig   `json:"graph,omitempty" yaml:"graph" toml:"graph"`
	Payload *PayloadConfig `json:"payload,omitempty" yaml:"payload" toml:"payload"`
}

type FileConfig struct {
	Target   *TargetConfig             `json:"target,omitempty" yaml:"target" toml:"target"`
	Tokens   map[string]string         `json:"tokens,omitempty" yaml:"tokens" toml:"tokens"`
	Scanner  *ScannerConfig            `json:"scanner,omitempty" yaml:"scanner" toml:"scanner"`
	Proxy    *ProxyConfig              `json:"proxy,omitempty" yaml:"proxy" toml:"proxy"`
	Graph    *GraphConfig              `json:"graph,omitempty" yaml:"graph" toml:"graph"`
	Payload  *PayloadConfig            `json:"payload,omitempty" yaml:"payload" toml:"payload"`
	Profiles map[string]*ProfileConfig `json:"profile,omitempty" yaml:"profile" toml:"profile"`
}

type Config struct {
	Token         string
	Tokens        map[string]string
	Timeout       time.Duration
	CallbackURL   string
	Concurrency   int
	Aggressive    bool
	Quiet         bool
	LogLevel      LogLevel
	TLSSkipVerify bool
	Proxy         ProxyConfig
	Graph         GraphConfig
	Payload       PayloadConfig
}

func Default() *Config {
	return &Config{
		Timeout:       10 * time.Second,
		Concurrency:   10,
		LogLevel:      LogInfo,
		TLSSkipVerify: true,
		Tokens:        make(map[string]string),
	}
}

func LoadFile(path string) (*FileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(path))
	var cfg FileConfig
	switch ext {
	case ".json":
		err = json.Unmarshal(data, &cfg)
	case ".yaml", ".yml":
		err = yaml.Unmarshal(data, &cfg)
	case ".toml":
		_, err = toml.Decode(string(data), &cfg)
	default:
		if err = yaml.Unmarshal(data, &cfg); err != nil {
			err = json.Unmarshal(data, &cfg)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}
	return &cfg, nil
}

func LoadDefault() *FileConfig {
	candidates := []string{"catchclaw.toml", "catchclaw.yaml", "catchclaw.yml", ".catchclaw.toml", ".catchclaw.yaml", ".catchclaw.yml"}
	for _, c := range candidates {
		if cfg, err := LoadFile(c); err == nil {
			return cfg
		}
	}
	return &FileConfig{}
}

func (fc *FileConfig) ApplyProfile(name string) error {
	profile, ok := fc.Profiles[name]
	if !ok {
		names := make([]string, 0, len(fc.Profiles))
		for k := range fc.Profiles {
			names = append(names, k)
		}
		return fmt.Errorf("profile %q not found. Available: %v", name, names)
	}
	if profile == nil {
		return fmt.Errorf("profile %q is empty", name)
	}
	mergeScannerConfig(&fc.Scanner, profile.Scanner)
	mergeProxyConfig(&fc.Proxy, profile.Proxy)
	mergeGraphConfig(&fc.Graph, profile.Graph)
	mergePayloadConfig(&fc.Payload, profile.Payload)
	return nil
}

func mergeScannerConfig(dst **ScannerConfig, src *ScannerConfig) {
	if src == nil {
		return
	}
	if *dst == nil {
		copy := *src
		if src.TLSSkipVerify != nil {
			value := *src.TLSSkipVerify
			copy.TLSSkipVerify = &value
		}
		*dst = &copy
		return
	}
	target := *dst
	if src.Timeout != 0 {
		target.Timeout = src.Timeout
	}
	if src.Concurrency != 0 {
		target.Concurrency = src.Concurrency
	}
	if src.LogLevel != "" {
		target.LogLevel = src.LogLevel
	}
	if src.Aggressive {
		target.Aggressive = true
	}
	if src.CallbackURL != "" {
		target.CallbackURL = src.CallbackURL
	}
	if src.TLSSkipVerify != nil {
		value := *src.TLSSkipVerify
		target.TLSSkipVerify = &value
	}
}

func mergeProxyConfig(dst **ProxyConfig, src *ProxyConfig) {
	if src == nil {
		return
	}
	if *dst == nil {
		copy := *src
		*dst = &copy
		return
	}
	target := *dst
	if src.HTTP != "" {
		target.HTTP = src.HTTP
	}
	if src.HTTPS != "" {
		target.HTTPS = src.HTTPS
	}
	if src.SOCKS5 != "" {
		target.SOCKS5 = src.SOCKS5
	}
}

func mergeGraphConfig(dst **GraphConfig, src *GraphConfig) {
	if src == nil {
		return
	}
	if *dst == nil {
		copy := *src
		*dst = &copy
		return
	}
	target := *dst
	if src.ExportMermaid {
		target.ExportMermaid = true
	}
	if src.ExportJSON {
		target.ExportJSON = true
	}
	if src.OutputDir != "" {
		target.OutputDir = src.OutputDir
	}
}

func mergePayloadConfig(dst **PayloadConfig, src *PayloadConfig) {
	if src == nil {
		return
	}
	if *dst == nil {
		copy := *src
		*dst = &copy
		return
	}
	target := *dst
	if src.File != "" {
		target.File = src.File
	}
	if src.EnableMutation {
		target.EnableMutation = true
	}
}

func (fc *FileConfig) Merge(token string, timeout time.Duration, concurrency int, tls bool, callback string, level LogLevel) *Config {
	cfg := Default()
	if fc.Target != nil && fc.Target.Token != "" && token == "" {
		cfg.Token = fc.Target.Token
	} else {
		cfg.Token = token
	}
	for name, value := range fc.Tokens {
		if name != "" && value != "" {
			cfg.Tokens[name] = value
		}
	}
	if cfg.Token != "" {
		cfg.Tokens["token"] = cfg.Token
	}
	if fc.Scanner != nil {
		if timeout == 0 {
			cfg.Timeout = time.Duration(fc.Scanner.Timeout) * time.Second
			if fc.Scanner.Timeout == 0 {
				cfg.Timeout = 10 * time.Second
			}
		} else {
			cfg.Timeout = timeout
		}
		if concurrency == 0 {
			cfg.Concurrency = fc.Scanner.Concurrency
			if cfg.Concurrency == 0 {
				cfg.Concurrency = 10
			}
		} else {
			cfg.Concurrency = concurrency
		}
		cfg.Aggressive = fc.Scanner.Aggressive
		cfg.CallbackURL = fc.Scanner.CallbackURL
		if fc.Scanner.TLSSkipVerify != nil {
			cfg.TLSSkipVerify = *fc.Scanner.TLSSkipVerify
		}
		if level == LogInfo && fc.Scanner.LogLevel != "" {
			cfg.LogLevel = ParseLogLevel(fc.Scanner.LogLevel)
		} else {
			cfg.LogLevel = level
		}
	} else {
		if timeout > 0 {
			cfg.Timeout = timeout
		}
		if concurrency > 0 {
			cfg.Concurrency = concurrency
		}
		cfg.LogLevel = level
	}
	if callback != "" {
		cfg.CallbackURL = callback
	}
	if fc.Proxy != nil {
		cfg.Proxy = *fc.Proxy
	}
	if fc.Graph != nil {
		cfg.Graph = *fc.Graph
	}
	if fc.Payload != nil {
		cfg.Payload = *fc.Payload
	}
	cfg.Quiet = cfg.LogLevel == LogQuiet
	return cfg
}

func (c *Config) HasProxy() bool {
	return c.Proxy.HTTP != "" || c.Proxy.HTTPS != "" || c.Proxy.SOCKS5 != ""
}

func (c *Config) QuietMode() bool {
	return c != nil && c.Quiet
}

func (c *Config) PrimaryProxy() string {
	if c.Proxy.HTTPS != "" {
		return c.Proxy.HTTPS
	}
	if c.Proxy.HTTP != "" {
		return c.Proxy.HTTP
	}
	return c.Proxy.SOCKS5
}
