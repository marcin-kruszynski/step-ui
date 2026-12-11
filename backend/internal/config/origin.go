package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// BrowserOrigin is computed from operator settings, independently of request headers.
func (c *Config) BrowserOrigin() (string, error) {
	u, err := url.Parse(c.CORSAllowedOrigin)
	if err != nil {
		return "", fmt.Errorf("invalid browser origin: %w", err)
	}
	if u.Scheme == "http" && os.Getenv("STEP_UI_LAN_REQUESTED") == "1" && IsLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("set STEP_UI_HOST to the server's LAN DNS name or IP, or run setup configure")
	}
	// The HTTPS overlay supplies the configured site origin and the actual
	// published binding (a port, address:port, or [IPv6]:port).
	port := u.Port()
	if bind := os.Getenv("STEP_UI_PUBLISHED_HTTPS"); bind != "" && os.Getenv("STEP_UI_ORIGIN_EXPLICIT") == "" {
		if u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" ||
			u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return "", fmt.Errorf("STEP_UI_HOST must contain the HTTPS hostname only")
		}
		port = bind[strings.LastIndexByte(bind, ':')+1:]
		if port == "" {
			return "", fmt.Errorf("missing published HTTPS port")
		}
	}
	u.Host = strings.ToLower(u.Host)
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", fmt.Errorf("browser origin requires a port between 1 and 65535")
		}
		port = strconv.FormatUint(n, 10)
		u.Host = net.JoinHostPort(u.Hostname(), port)
		// Browser Origin headers omit default ports.
		if (u.Scheme == "https" && n == 443) || (u.Scheme == "http" && n == 80) {
			u.Host = strings.TrimSuffix(u.Host, ":"+port)
		}
	}
	return u.String(), nil
}

func IsLoopbackHost(host string) bool {
	host = strings.ToLower(host)
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || net.ParseIP(host).IsLoopback()
}
