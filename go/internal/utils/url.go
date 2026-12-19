package utils

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

var ErrTargetOriginEscape = errors.New("target URL must stay on the configured origin")

// ResolveTargetURL resolves a path against an HTTP(S) target while rejecting
// absolute and scheme-relative URLs that would leave the configured origin.
func ResolveTargetURL(baseURL, rawPath string) (string, error) {
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return "", fmt.Errorf("parse target base URL: %w", err)
	}
	if (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return "", fmt.Errorf("target base URL must be absolute http(s)")
	}

	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		return "", fmt.Errorf("request path is empty")
	}
	if strings.ContainsAny(rawPath, "\r\n\t\\") {
		return "", fmt.Errorf("request path contains unsupported control or separator characters")
	}

	relative, err := url.Parse(rawPath)
	if err != nil {
		return "", fmt.Errorf("parse request path: %w", err)
	}
	if relative.IsAbs() || relative.Scheme != "" || relative.Host != "" || relative.Opaque != "" || relative.User != nil {
		return "", ErrTargetOriginEscape
	}
	if relative.Path == "" {
		relative.Path = "/"
	} else if !strings.HasPrefix(relative.Path, "/") {
		relative.Path = "/" + relative.Path
	}

	resolved := base.ResolveReference(relative)
	if !strings.EqualFold(resolved.Scheme, base.Scheme) || !strings.EqualFold(resolved.Host, base.Host) {
		return "", ErrTargetOriginEscape
	}
	return resolved.String(), nil
}

// ResolveTargetWSURL is ResolveTargetURL for WebSocket stages. Callers provide
// the target's HTTP(S) base URL and receive a ws(s) URL on the same origin.
func ResolveTargetWSURL(baseURL, rawPath string) (string, error) {
	resolved, err := ResolveTargetURL(baseURL, rawPath)
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse(resolved)
	if err != nil {
		return "", err
	}
	switch parsed.Scheme {
	case "http":
		parsed.Scheme = "ws"
	case "https":
		parsed.Scheme = "wss"
	default:
		return "", ErrTargetOriginEscape
	}
	return parsed.String(), nil
}
