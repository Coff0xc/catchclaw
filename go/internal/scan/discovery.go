package scan

import (
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/core"
	"github.com/Coff0xc/catchclaw/go/internal/utils"
)

type DiscoveryResult struct {
	Host     string
	Port     int
	Open     bool
	TLS      bool
	Platform core.Platform
	Banner   string
}

var commonPorts = []int{80, 443, 3000, 3001, 3010, 3080, 4000, 5000, 5001, 5670, 6333, 7860, 7861, 8000, 8001, 8080, 8081, 8188, 8265, 8888, 9380, 9997, 9999, 11434, 19530}

type platformFingerprint struct {
	platform core.Platform
	paths    []string
}

var platformFingerprints = []platformFingerprint{
	{core.PlatformOpenClaw, []string{"/api/version", "/api/config", "/api/health"}},
	{core.PlatformOpenWebUI, []string{"/api/config", "/api/version", "/api/models"}},
	{core.PlatformDify, []string{"/api/v1/version", "/health"}},
	{core.PlatformFastGPT, []string{"/api/version", "/healthz"}},
	{core.PlatformLobeChat, []string{"/api/version", "/api/health"}},
	{core.PlatformNextChat, []string{"/api/config"}},
	{core.PlatformAnythingLLM, []string{"/api/version", "/api/health"}},
	{core.PlatformFlowise, []string{"/api/v1/version", "/healthz"}},
	{core.PlatformRagFlow, []string{"/api/v1/version", "/health"}},
	{core.PlatformLibreChat, []string{"/api/config", "/health"}},
	{core.PlatformLangflow, []string{"/api/v1/version", "/health"}},
	{core.PlatformLiteLLM, []string{"/health", "/models"}},
	{core.PlatformOllama, []string{"/api/tags"}},
	{core.PlatformVLLM, []string{"/metrics", "/v1/models", "/health"}},
	{core.PlatformRay, []string{"/api/version"}},
	{core.PlatformMLflow, []string{"/version", "/health", "/api/2.0/mlflow/registered-models/list"}},
	{core.PlatformGradio, []string{"/config", "/info"}},
	{core.PlatformComfyUI, []string{"/system_stats"}},
	{core.PlatformDBGPT, []string{"/api/v1/version"}},
	{core.PlatformChromaDB, []string{"/api/v1/version", "/api/v1/heartbeat"}},
	{core.PlatformQdrant, []string{"/collections", "/"}},
	{core.PlatformWeaviate, []string{"/v1/meta"}},
	{core.PlatformLocalAI, []string{"/v1/models", "/api/version"}},
	{core.PlatformXinference, []string{"/v1/version"}},
	{core.PlatformJupyter, []string{"/api", "/api/status"}},
}

func PortScan(host string, ports []int, timeout time.Duration, concurrency int) []int {
	return PortScanPinned(host, host, ports, timeout, concurrency)
}

func PortScanPinned(host, dialHost string, ports []int, timeout time.Duration, concurrency int) []int {
	if ports == nil {
		ports = commonPorts
	}
	if concurrency < 1 {
		concurrency = 50
	}
	if strings.TrimSpace(dialHost) == "" {
		dialHost = host
	}

	var openPorts []int
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, concurrency)

	for _, port := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			conn, err := net.DialTimeout("tcp", net.JoinHostPort(dialHost, strconv.Itoa(p)), timeout)
			if err != nil {
				return
			}
			conn.Close()
			mu.Lock()
			openPorts = append(openPorts, p)
			mu.Unlock()
		}(port)
	}
	wg.Wait()
	sort.Ints(openPorts)
	return openPorts
}

func DetectPlatform(host string, port int, tls bool, timeout time.Duration) (core.Platform, string) {
	return DetectPlatformPinned(host, host, port, tls, timeout)
}

func DetectPlatformPinned(host, dialHost string, port int, tls bool, timeout time.Duration) (core.Platform, string) {
	scheme := "http"
	if tls {
		scheme = "https"
	}
	baseURL := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))

	client := utils.BuildPinnedClient(timeout, nil, true, host, dialHost)

	for _, fingerprint := range platformFingerprints {
		for _, path := range fingerprint.paths {
			url := baseURL + path
			resp, err := client.Get(url)
			if err != nil {
				continue
			}
			bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
			resp.Body.Close()
			if err != nil {
				continue
			}
			body := string(bodyBytes)

			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if platformMatches(fingerprint.platform, path, body, resp.Header) {
					return fingerprint.platform, body
				}
			}
		}
	}

	return core.PlatformUnknown, ""
}

func platformMatches(platform core.Platform, path, body string, header http.Header) bool {
	lower := strings.ToLower(body)
	containsAny := func(values ...string) bool {
		for _, value := range values {
			if strings.Contains(lower, value) {
				return true
			}
		}
		return false
	}
	switch platform {
	case core.PlatformOpenClaw:
		return strings.TrimSpace(header.Get("X-OpenClaw-Version")) != "" || containsAny("openclaw")
	case core.PlatformOpenWebUI:
		return containsAny("open-webui", "open webui", "openwebui", "enable_signup")
	case core.PlatformDify:
		return containsAny("dify")
	case core.PlatformFastGPT:
		return containsAny("fastgpt", "fast-gpt")
	case core.PlatformLobeChat:
		return containsAny("lobechat", "lobe-chat")
	case core.PlatformNextChat:
		return containsAny("nextchat", "chatgpt-next-web")
	case core.PlatformAnythingLLM:
		return containsAny("anythingllm", "anything-llm")
	case core.PlatformFlowise:
		return containsAny("flowise", "flowiseai")
	case core.PlatformRagFlow:
		return containsAny("ragflow", "rag-flow")
	case core.PlatformLibreChat:
		return containsAny("librechat", "libre-chat")
	case core.PlatformLangflow:
		return containsAny("langflow", "lang-flow")
	case core.PlatformLiteLLM:
		return containsAny("litellm", "lite-llm")
	case core.PlatformOllama:
		return containsAny("ollama") || (containsAny(`"models"`) && containsAny(`"name"`, `"model"`))
	case core.PlatformVLLM:
		return containsAny("vllm:")
	case core.PlatformRay:
		return containsAny("ray_version", "ray dashboard", "raylet", "ray_commit")
	case core.PlatformMLflow:
		return containsAny("mlflow")
	case core.PlatformGradio:
		return containsAny("gradio", "gradio-app")
	case core.PlatformComfyUI:
		return containsAny("comfyui", "comfyui_version")
	case core.PlatformDBGPT:
		return containsAny("dbgpt", "db-gpt")
	case core.PlatformChromaDB:
		return containsAny("chroma", "nanosecond heartbeat") ||
			(path == "/api/v1/heartbeat" && containsAny("heartbeat"))
	case core.PlatformQdrant:
		return containsAny("qdrant") ||
			(path == "/collections" && containsAny(`"collections"`) && containsAny(`"result"`, `"status"`))
	case core.PlatformWeaviate:
		return containsAny("weaviate")
	case core.PlatformLocalAI:
		return containsAny("localai", "local-ai")
	case core.PlatformXinference:
		return containsAny("xinference")
	case core.PlatformJupyter:
		return containsAny("jupyter", "notebook") ||
			(path == "/api" && containsAny(`"kernel"`) && containsAny(`"version"`))
	default:
		return false
	}
}

func DiscoverServices(host string, ports []int, timeout time.Duration, concurrency int) []DiscoveryResult {
	return DiscoverServicesPinned(host, host, ports, timeout, concurrency)
}

func DiscoverServicesPinned(host, dialHost string, ports []int, timeout time.Duration, concurrency int) []DiscoveryResult {
	openPorts := PortScanPinned(host, dialHost, ports, timeout, concurrency)
	var results []DiscoveryResult

	client := utils.BuildPinnedClient(timeout, nil, true, host, dialHost)
	for _, port := range openPorts {
		schemes := []bool{false, true}
		if port == 443 || port == 8443 || port == 9443 {
			schemes = []bool{true, false}
		}
		var platform core.Platform
		var banner string
		useTLS := false
		for _, tls := range schemes {
			platform, banner = DetectPlatformPinned(host, dialHost, port, tls, timeout)
			if platform != core.PlatformUnknown {
				useTLS = tls
				break
			}
		}
		if platform == core.PlatformUnknown {
			for _, tls := range schemes {
				scheme := "http"
				if tls {
					scheme = "https"
				}
				baseURL := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
				resp, err := client.Get(baseURL)
				if err == nil {
					bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
					resp.Body.Close()
					if len(bodyBytes) > 0 {
						banner = string(bodyBytes)
						useTLS = tls
						break
					}
				}
			}
		}
		results = append(results, DiscoveryResult{
			Host:     host,
			Port:     port,
			Open:     true,
			TLS:      useTLS,
			Platform: platform,
			Banner:   core.TruncateStr(banner, 200),
		})
	}
	return results
}
