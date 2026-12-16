package nuclei

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/coder/websocket"
)

type responseView struct {
	Body    string
	Headers string
	All     string
	URL     string
	Status  int
}

func (r *Runner) runTemplate(tpl *Template, targetURL string) (*Finding, error) {
	parsed, err := url.Parse(targetURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("invalid target URL %q", targetURL)
	}
	vars := buildTemplateVars(targetURL, parsed)
	for key, value := range tpl.Variables {
		switch typed := value.(type) {
		case string:
			vars[key] = typed
		case int, int64, float64, bool:
			vars[key] = fmt.Sprint(typed)
		}
	}
	for key, value := range r.Variables {
		vars[key] = value
	}

	requests := tpl.HTTP
	if len(requests) == 0 {
		requests = tpl.Requests
	}
	for _, request := range requests {
		if finding := r.runHTTPRequest(tpl, request, targetURL, vars); finding != nil {
			return finding, nil
		}
	}
	for _, request := range tpl.Websocket {
		if finding := r.runWebSocketRequest(tpl, request, targetURL, vars); finding != nil {
			return finding, nil
		}
	}
	return nil, nil
}

func (r *Runner) runAll(targetURL string) []*Finding {
	if len(r.Templates) == 0 {
		return nil
	}
	workers := r.Concurrency
	if workers < 1 {
		workers = 8
	}
	if workers > len(r.Templates) {
		workers = len(r.Templates)
	}
	jobs := make(chan *Template)
	results := make(chan *Finding, len(r.Templates))
	var wait sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for tpl := range jobs {
				if finding, err := r.RunTemplate(tpl, targetURL); err == nil && finding != nil {
					results <- finding
				}
			}
		}()
	}
	for _, tpl := range r.Templates {
		jobs <- tpl
	}
	close(jobs)
	wait.Wait()
	close(results)
	findings := make([]*Finding, 0, len(results))
	for finding := range results {
		findings = append(findings, finding)
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].TemplateID == findings[j].TemplateID {
			return findings[i].URL < findings[j].URL
		}
		return findings[i].TemplateID < findings[j].TemplateID
	})
	return findings
}

func buildTemplateVars(targetURL string, parsed *url.URL) map[string]string {
	root := parsed.Scheme + "://" + parsed.Host
	return map[string]string{
		"BaseURL":  strings.TrimRight(targetURL, "/"),
		"RootURL":  root,
		"Hostname": parsed.Host,
		"Host":     parsed.Host,
		"Port":     parsed.Port(),
		"Scheme":   parsed.Scheme,
		"scheme":   parsed.Scheme,
	}
}

func cloneVars(source map[string]string) map[string]string {
	cloned := make(map[string]string, len(source))
	for key, value := range source {
		cloned[key] = value
	}
	return cloned
}

func (r *Runner) runHTTPRequest(tpl *Template, request HTTPRequest, targetURL string, vars map[string]string) *Finding {
	payloadSets := expandPayloads(request.Payloads, request.Attack)
	for _, payload := range payloadSets {
		currentVars := cloneVars(vars)
		for key, value := range payload {
			currentVars[key] = value
		}
		if len(request.Raw) > 0 {
			if request.Race {
				if finding := r.runRawRace(tpl, request, targetURL, currentVars, payload); finding != nil {
					return finding
				}
				continue
			}
			for _, raw := range request.Raw {
				rendered := renderRequest(raw, currentVars, payload)
				method, target, headers, body, err := parseRawHTTP(rendered)
				if err != nil {
					continue
				}
				fullURL, err := resolveTargetURL(targetURL, target)
				if err != nil {
					continue
				}
				view, err := r.doHTTP(method, fullURL, headers, body)
				if err != nil {
					continue
				}
				extracted := applyExtractors(request.Extractors, view, currentVars)
				if matchesGroup(request.Matchers, request.MatchersCondition, view) {
					return newFinding(tpl, fullURL, view, extracted)
				}
			}
			continue
		}

		method := strings.ToUpper(strings.TrimSpace(request.Method))
		if method == "" {
			method = http.MethodGet
		}
		paths := request.Path
		if len(paths) == 0 {
			paths = []string{targetURL}
		}
		for _, path := range paths {
			renderedPath := renderRequest(path, currentVars, payload)
			fullURL, err := resolveTargetURL(targetURL, renderedPath)
			if err != nil {
				continue
			}
			headers := make(http.Header)
			for key, value := range request.Headers {
				headers.Add(key, renderRequest(value, currentVars, payload))
			}
			body := renderRequest(request.Body, currentVars, payload)
			view, err := r.doHTTP(method, fullURL, headers, body)
			if err != nil {
				continue
			}
			extracted := applyExtractors(request.Extractors, view, currentVars)
			if matchesGroup(request.Matchers, request.MatchersCondition, view) {
				return newFinding(tpl, fullURL, view, extracted)
			}
		}
	}
	return nil
}

func (r *Runner) runRawRace(tpl *Template, request HTTPRequest, targetURL string, vars map[string]string, payload map[string]string) *Finding {
	count := request.RaceCount
	if count < len(request.Raw) {
		count = len(request.Raw)
	}
	if count <= 0 {
		return nil
	}
	results := make(chan *Finding, count)
	var wait sync.WaitGroup
	for index := 0; index < count; index++ {
		raw := request.Raw[index%len(request.Raw)]
		wait.Add(1)
		go func(raw string) {
			defer wait.Done()
			currentVars := cloneVars(vars)
			rendered := renderRequest(raw, currentVars, payload)
			method, target, headers, body, err := parseRawHTTP(rendered)
			if err != nil {
				return
			}
			fullURL, err := resolveTargetURL(targetURL, target)
			if err != nil {
				return
			}
			view, err := r.doHTTP(method, fullURL, headers, body)
			if err != nil {
				return
			}
			extracted := applyExtractors(request.Extractors, view, currentVars)
			if matchesGroup(request.Matchers, request.MatchersCondition, view) {
				select {
				case results <- newFinding(tpl, fullURL, view, extracted):
				default:
				}
			}
		}(raw)
	}
	done := make(chan struct{})
	go func() {
		wait.Wait()
		close(done)
	}()
	select {
	case finding := <-results:
		return finding
	case <-done:
		select {
		case finding := <-results:
			return finding
		default:
			return nil
		}
	}
}

func expandPayloads(payloads map[string][]string, attack string) []map[string]string {
	if len(payloads) == 0 {
		return []map[string]string{{}}
	}
	keys := make([]string, 0, len(payloads))
	for key := range payloads {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	switch strings.ToLower(strings.TrimSpace(attack)) {
	case "sniper":
		var combinations []map[string]string
		for _, key := range keys {
			for _, value := range payloads[key] {
				combinations = append(combinations, map[string]string{key: value})
			}
		}
		return combinations
	case "pitchfork":
		count := 0
		for _, key := range keys {
			if len(payloads[key]) > count {
				count = len(payloads[key])
			}
		}
		combinations := make([]map[string]string, 0, count)
		for index := 0; index < count; index++ {
			combination := make(map[string]string, len(keys))
			for _, key := range keys {
				if index < len(payloads[key]) {
					combination[key] = payloads[key][index]
				}
			}
			combinations = append(combinations, combination)
		}
		return combinations
	case "batteringram":
		values := payloads[keys[0]]
		combinations := make([]map[string]string, 0, len(values))
		for _, value := range values {
			combination := make(map[string]string, len(keys))
			for _, key := range keys {
				combination[key] = value
			}
			combinations = append(combinations, combination)
		}
		return combinations
	default:
		combinations := []map[string]string{{}}
		for _, key := range keys {
			values := payloads[key]
			if len(values) == 0 {
				continue
			}
			var next []map[string]string
			for _, combination := range combinations {
				for _, value := range values {
					cloned := make(map[string]string, len(combination)+1)
					for existingKey, existingValue := range combination {
						cloned[existingKey] = existingValue
					}
					cloned[key] = value
					next = append(next, cloned)
					if len(next) >= 4096 {
						break
					}
				}
				if len(next) >= 4096 {
					break
				}
			}
			combinations = next
		}
		return combinations
	}
}

var templateVariablePattern = regexp.MustCompile(`\{\{([A-Za-z0-9_.-]+)\}\}`)

func renderVars(input string, vars map[string]string) string {
	return templateVariablePattern.ReplaceAllStringFunc(input, func(match string) string {
		key := match[2 : len(match)-2]
		if value, ok := vars[key]; ok {
			return value
		}
		return match
	})
}

func renderRequest(input string, vars, payload map[string]string) string {
	rendered := renderVars(input, vars)
	keys := make([]string, 0, len(payload))
	for key := range payload {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		rendered = strings.ReplaceAll(rendered, "§"+key+"§", payload[key])
	}
	return rendered
}

func parseRawHTTP(raw string) (string, string, http.Header, string, error) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	normalized = strings.TrimLeft(normalized, "\n")
	parts := strings.SplitN(normalized, "\n\n", 2)
	lines := strings.Split(parts[0], "\n")
	if len(lines) == 0 {
		return "", "", nil, "", errors.New("empty raw request")
	}
	requestLine := strings.Fields(strings.TrimSpace(lines[0]))
	if len(requestLine) < 2 {
		return "", "", nil, "", errors.New("invalid raw request line")
	}
	method := strings.ToUpper(requestLine[0])
	target := requestLine[1]
	headers := make(http.Header)
	lastKey := ""
	for _, line := range lines[1:] {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if lastKey != "" {
				values := headers.Values(lastKey)
				if len(values) > 0 {
					values[len(values)-1] += " " + strings.TrimSpace(line)
					headers.Del(lastKey)
					for _, value := range values {
						headers.Add(lastKey, value)
					}
				}
			}
			continue
		}
		colon := strings.Index(line, ":")
		if colon <= 0 {
			continue
		}
		lastKey = strings.TrimSpace(line[:colon])
		headers.Add(lastKey, strings.TrimSpace(line[colon+1:]))
	}
	body := ""
	if len(parts) == 2 {
		body = parts[1]
	}
	return method, target, headers, body, nil
}

func resolveTargetURL(baseURL, rawTarget string) (string, error) {
	rawTarget = strings.TrimSpace(rawTarget)
	if rawTarget == "" {
		rawTarget = "/"
	}
	base, err := url.Parse(baseURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return "", fmt.Errorf("invalid base URL %q", baseURL)
	}
	reference, err := url.Parse(rawTarget)
	if err != nil {
		return "", err
	}
	if reference.IsAbs() || reference.Host != "" {
		if !sameTargetHost(base, reference) {
			return "", fmt.Errorf("request target %q leaves scan origin", rawTarget)
		}
		return reference.String(), nil
	}
	return base.ResolveReference(reference).String(), nil
}

func sameTargetHost(left, right *url.URL) bool {
	if !strings.EqualFold(left.Hostname(), right.Hostname()) {
		return false
	}
	return effectivePort(left) == effectivePort(right)
}

func effectivePort(parsed *url.URL) string {
	if port := parsed.Port(); port != "" {
		return port
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https", "wss":
		return "443"
	default:
		return "80"
	}
}

func (r *Runner) doHTTP(method, fullURL string, headers http.Header, body string) (responseView, error) {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request, err := http.NewRequest(method, fullURL, reader)
	if err != nil {
		return responseView{}, err
	}
	host := headers.Get("Host")
	for key, values := range headers {
		if strings.EqualFold(key, "Host") {
			continue
		}
		for _, value := range values {
			request.Header.Add(key, value)
		}
	}
	if host != "" {
		request.Host = host
	}
	if request.Header.Get("User-Agent") == "" {
		request.Header.Set("User-Agent", "CatchClaw/6 Nuclei-Compatible")
	}
	trimmedBody := strings.TrimSpace(body)
	if body != "" && request.Header.Get("Content-Type") == "" && (strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[")) {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := r.client.Do(request)
	if err != nil {
		return responseView{}, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		return responseView{}, err
	}
	view := newResponseView(response, string(data))
	view.URL = fullURL
	return view, nil
}

func newResponseView(response *http.Response, body string) responseView {
	keys := make([]string, 0, len(response.Header))
	for key := range response.Header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var headers strings.Builder
	fmt.Fprintf(&headers, "HTTP/%d.%d %s\n", response.ProtoMajor, response.ProtoMinor, response.Status)
	for _, key := range keys {
		for _, value := range response.Header.Values(key) {
			fmt.Fprintf(&headers, "%s: %s\n", key, value)
		}
	}
	return responseView{
		Body:    body,
		Headers: headers.String(),
		All:     headers.String() + "\n" + body,
		Status:  response.StatusCode,
	}
}

func matchMatcherView(matcher Matcher, view responseView) bool {
	positive := evaluateMatcher(matcher, view)
	if matcher.Negative {
		return !positive
	}
	return positive
}

func evaluateMatcher(matcher Matcher, view responseView) bool {
	condition := strings.ToLower(strings.TrimSpace(matcher.Condition))
	if condition == "" {
		condition = "or"
	}
	part := responsePart(matcher.Part, view)
	var checks []bool
	addWords := func() {
		if len(matcher.Words) > 0 {
			checks = append(checks, matchWords(matcher.Words, part, condition, matcher.CaseInsensitive))
		}
	}
	addRegex := func() {
		if len(matcher.Regex) > 0 {
			checks = append(checks, matchRegexes(matcher.Regex, part, condition, matcher.CaseInsensitive))
		}
	}
	addStatus := func() {
		if len(matcher.Status) > 0 {
			checks = append(checks, matchStatuses(matcher.Status, view.Status))
		}
	}
	addSize := func() {
		if len(matcher.Size) > 0 {
			checks = append(checks, matchSizes(matcher.Size, len(view.Body)))
		}
	}
	switch strings.ToLower(strings.TrimSpace(matcher.Type)) {
	case "word":
		addWords()
	case "regex":
		addRegex()
	case "status":
		addStatus()
	case "size":
		addSize()
	case "":
		addWords()
		addRegex()
		addStatus()
		addSize()
	default:
		return false
	}
	if len(checks) == 0 {
		return false
	}
	if condition == "and" {
		for _, check := range checks {
			if !check {
				return false
			}
		}
		return true
	}
	for _, check := range checks {
		if check {
			return true
		}
	}
	return false
}

func responsePart(part string, view responseView) string {
	switch strings.ToLower(strings.TrimSpace(part)) {
	case "header", "headers":
		return view.Headers
	case "all":
		return view.All
	default:
		return view.Body
	}
}

func matchWords(words []string, text, condition string, caseInsensitive bool) bool {
	if caseInsensitive {
		text = strings.ToLower(text)
	}
	if condition == "and" {
		for _, word := range words {
			if caseInsensitive {
				word = strings.ToLower(word)
			}
			if !strings.Contains(text, word) {
				return false
			}
		}
		return true
	}
	for _, word := range words {
		if caseInsensitive {
			word = strings.ToLower(word)
		}
		if strings.Contains(text, word) {
			return true
		}
	}
	return false
}

func matchRegexes(patterns []string, text, condition string, caseInsensitive bool) bool {
	matches := make([]bool, 0, len(patterns))
	for _, pattern := range patterns {
		if caseInsensitive {
			pattern = "(?i)" + pattern
		}
		compiled, err := regexp.Compile(pattern)
		matches = append(matches, err == nil && compiled.MatchString(text))
	}
	if condition == "and" {
		for _, matched := range matches {
			if !matched {
				return false
			}
		}
		return len(matches) > 0
	}
	for _, matched := range matches {
		if matched {
			return true
		}
	}
	return false
}

func matchStatuses(statuses []int, status int) bool {
	for _, candidate := range statuses {
		if candidate == status {
			return true
		}
	}
	return false
}

func matchSizes(sizes []int, size int) bool {
	for _, candidate := range sizes {
		if candidate == size {
			return true
		}
	}
	return false
}

func matchesGroup(matchers []Matcher, condition string, view responseView) bool {
	if len(matchers) == 0 {
		return false
	}
	condition = strings.ToLower(strings.TrimSpace(condition))
	if condition == "" {
		condition = "or"
	}
	if condition == "and" {
		for _, matcher := range matchers {
			if !matchMatcherView(matcher, view) {
				return false
			}
		}
		return true
	}
	for _, matcher := range matchers {
		if matchMatcherView(matcher, view) {
			return true
		}
	}
	return false
}

func applyExtractors(extractors []Extractor, view responseView, vars map[string]string) map[string]string {
	extracted := make(map[string]string)
	for index, extractor := range extractors {
		part := responsePart(extractor.Part, view)
		value := ""
		switch strings.ToLower(strings.TrimSpace(extractor.Type)) {
		case "regex":
			for _, pattern := range extractor.Regex {
				compiled, err := regexp.Compile(pattern)
				if err != nil {
					continue
				}
				match := compiled.FindStringSubmatch(part)
				if match == nil {
					continue
				}
				group := extractor.Group
				if group < 0 || group >= len(match) {
					group = 0
				}
				if group == 0 && len(match) > 1 {
					group = 1
				}
				if group < len(match) && match[group] != "" {
					value = match[group]
					break
				}
			}
		case "json":
			for _, path := range extractor.JSON {
				if candidate, ok := extractJSONPath(part, path); ok {
					value = candidate
					break
				}
			}
		}
		if value == "" {
			continue
		}
		name := extractor.Name
		if name == "" {
			name = fmt.Sprintf("extractor_%d", index)
		}
		vars[name] = value
		extracted[name] = value
	}
	return extracted
}

var jsonPathPattern = regexp.MustCompile(`([^.\[\]]+)|\[(\d+)\]`)

func extractJSONPath(body, path string) (string, bool) {
	var root interface{}
	decoder := json.NewDecoder(strings.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil {
		return "", false
	}
	path = strings.TrimPrefix(strings.TrimSpace(path), "$")
	current := root
	for _, match := range jsonPathPattern.FindAllStringSubmatch(path, -1) {
		if match[2] != "" {
			index, err := strconv.Atoi(match[2])
			if err != nil {
				return "", false
			}
			items, ok := current.([]interface{})
			if !ok || index < 0 || index >= len(items) {
				return "", false
			}
			current = items[index]
			continue
		}
		object, ok := current.(map[string]interface{})
		if !ok {
			return "", false
		}
		value, exists := object[match[1]]
		if !exists {
			return "", false
		}
		current = value
	}
	switch typed := current.(type) {
	case nil:
		return "", false
	case string:
		return typed, typed != ""
	case json.Number:
		return typed.String(), true
	case bool:
		return strconv.FormatBool(typed), true
	default:
		data, err := json.Marshal(typed)
		if err != nil || len(data) == 0 || string(data) == "null" {
			return "", false
		}
		return string(data), true
	}
}

func (r *Runner) runWebSocketRequest(tpl *Template, request WebSocketRequest, targetURL string, vars map[string]string) *Finding {
	wsVars := cloneVars(vars)
	base, err := url.Parse(targetURL)
	if err != nil {
		return nil
	}
	wsScheme := "ws"
	if strings.EqualFold(base.Scheme, "https") {
		wsScheme = "wss"
	}
	wsVars["scheme"] = wsScheme
	wsVars["Scheme"] = wsScheme
	address := renderVars(request.Address, wsVars)
	wsURL, err := normalizeWSURL(address, targetURL)
	if err != nil {
		return nil
	}
	headers := make(http.Header)
	for key, value := range request.Headers {
		headers.Add(key, renderVars(value, wsVars))
	}
	dialCtx, dialCancel := context.WithTimeout(context.Background(), r.client.Timeout)
	connection, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPClient: r.client,
		HTTPHeader: headers,
	})
	dialCancel()
	if err != nil {
		return nil
	}
	defer connection.Close(websocket.StatusNormalClosure, "done")

	inputs := request.Inputs
	if len(inputs) == 0 {
		inputs = []WebSocketInput{{Data: "{}"}}
	}
	var responses []string
	for _, input := range inputs {
		writeCtx, writeCancel := context.WithTimeout(context.Background(), r.client.Timeout)
		err := connection.Write(writeCtx, websocket.MessageText, []byte(renderVars(input.Data, wsVars)))
		writeCancel()
		if err != nil {
			return nil
		}
		for attempt := 0; attempt < 2; attempt++ {
			readCtx, readCancel := context.WithTimeout(context.Background(), r.client.Timeout)
			_, data, readErr := connection.Read(readCtx)
			readCancel()
			if readErr != nil {
				break
			}
			text := string(data)
			responses = append(responses, text)
			if attempt == 0 && strings.Contains(strings.ToLower(text), "challenge") {
				continue
			}
			break
		}
	}
	for _, response := range responses {
		view := responseView{Body: response, Headers: "", All: response, URL: wsURL, Status: http.StatusOK}
		extracted := applyExtractors(request.Extractors, view, wsVars)
		if matchesGroup(request.Matchers, request.MatchersCondition, view) {
			return newFinding(tpl, wsURL, view, extracted)
		}
	}
	return nil
}

func normalizeWSURL(address, targetURL string) (string, error) {
	address = strings.TrimSpace(address)
	if strings.HasPrefix(address, "http://") {
		address = "ws://" + strings.TrimPrefix(address, "http://")
	} else if strings.HasPrefix(address, "https://") {
		address = "wss://" + strings.TrimPrefix(address, "https://")
	}
	base, err := url.Parse(targetURL)
	if err != nil {
		return "", err
	}
	if !strings.Contains(address, "://") {
		scheme := "ws"
		if strings.EqualFold(base.Scheme, "https") {
			scheme = "wss"
		}
		if strings.HasPrefix(address, "/") {
			address = scheme + "://" + base.Host + address
		} else {
			address = scheme + "://" + address
		}
	}
	parsed, err := url.Parse(address)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("invalid websocket address %q", address)
	}
	if !sameTargetHost(base, parsed) {
		return "", fmt.Errorf("websocket target %q leaves scan origin", address)
	}
	return parsed.String(), nil
}

func newFinding(tpl *Template, findingURL string, view responseView, extracted map[string]string) *Finding {
	return &Finding{
		TemplateID: tpl.ID,
		Name:       tpl.Info.Name,
		Severity:   tpl.Info.Severity,
		URL:        findingURL,
		Evidence:   truncateStr(view.Body, 300),
		Extracted:  extracted,
	}
}

func truncateUTF8(value string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(value) <= maxRunes {
		return value
	}
	runes := []rune(value)
	return string(runes[:maxRunes]) + "..."
}
