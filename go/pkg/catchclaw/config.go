package catchclaw

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/config"
)

type ProxyConfig struct {
	HTTP   string
	HTTPS  string
	SOCKS5 string
}

type GraphConfig struct {
	ExportMermaid bool
	ExportJSON    bool
	OutputDir     string
}

type PayloadConfig struct {
	File           string
	EnableMutation bool
}

type Config struct {
	Timeout       time.Duration
	Concurrency   int
	Token         string
	Tokens        map[string]string
	Aggressive    bool
	CallbackURL   string
	TLSSkipVerify bool
	Quiet         bool
	Proxy         ProxyConfig
	Graph         GraphConfig
	Payload       PayloadConfig
}

func DefaultConfig() Config {
	return Config{
		Timeout:       10 * time.Second,
		Concurrency:   10,
		TLSSkipVerify: true,
		Tokens:        make(map[string]string),
	}
}

// LoadConfig reads a YAML, TOML, or JSON configuration file and optionally
// applies a named profile. It uses the same parser and profile merge semantics
// as the CatchClaw CLI.
func LoadConfig(path, profile string) (Config, error) {
	fileConfig, err := config.LoadFile(path)
	if err != nil {
		return Config{}, err
	}
	if profile != "" {
		if err := fileConfig.ApplyProfile(profile); err != nil {
			return Config{}, err
		}
	}
	internal := fileConfig.Merge("", 0, 0, false, "", config.LogInfo)
	return configFromCore(internal), nil
}

func (c Config) toCore() *config.Config {
	cfg := config.Default()
	if c.Timeout > 0 {
		cfg.Timeout = c.Timeout
	}
	if c.Concurrency > 0 {
		cfg.Concurrency = c.Concurrency
	}
	cfg.Token = c.Token
	cfg.Tokens = make(map[string]string, len(c.Tokens)+1)
	for name, value := range c.Tokens {
		if name != "" && value != "" {
			cfg.Tokens[name] = value
		}
	}
	if cfg.Token != "" {
		cfg.Tokens["token"] = cfg.Token
	}
	cfg.Aggressive = c.Aggressive
	cfg.CallbackURL = c.CallbackURL
	cfg.TLSSkipVerify = c.TLSSkipVerify
	cfg.Quiet = c.Quiet
	if c.Quiet {
		cfg.LogLevel = config.LogQuiet
	} else {
		cfg.LogLevel = config.LogInfo
	}
	cfg.Proxy = config.ProxyConfig{HTTP: c.Proxy.HTTP, HTTPS: c.Proxy.HTTPS, SOCKS5: c.Proxy.SOCKS5}
	cfg.Graph = config.GraphConfig{
		ExportMermaid: c.Graph.ExportMermaid,
		ExportJSON:    c.Graph.ExportJSON,
		OutputDir:     c.Graph.OutputDir,
	}
	cfg.Payload = config.PayloadConfig{File: c.Payload.File, EnableMutation: c.Payload.EnableMutation}
	return cfg
}

func configFromCore(cfg *config.Config) Config {
	tokens := make(map[string]string, len(cfg.Tokens))
	for name, value := range cfg.Tokens {
		tokens[name] = value
	}
	return Config{
		Timeout:       cfg.Timeout,
		Concurrency:   cfg.Concurrency,
		Token:         cfg.Token,
		Tokens:        tokens,
		Aggressive:    cfg.Aggressive,
		CallbackURL:   cfg.CallbackURL,
		TLSSkipVerify: cfg.TLSSkipVerify,
		Quiet:         cfg.Quiet,
		Proxy: ProxyConfig{
			HTTP:   cfg.Proxy.HTTP,
			HTTPS:  cfg.Proxy.HTTPS,
			SOCKS5: cfg.Proxy.SOCKS5,
		},
		Graph: GraphConfig{
			ExportMermaid: cfg.Graph.ExportMermaid,
			ExportJSON:    cfg.Graph.ExportJSON,
			OutputDir:     cfg.Graph.OutputDir,
		},
		Payload: PayloadConfig{
			File:           cfg.Payload.File,
			EnableMutation: cfg.Payload.EnableMutation,
		},
	}
}
