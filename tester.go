package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultTargetSNI = "youtube.com"
	defaultTestURL   = "http://cp.cloudflare.com/generate_204"
	defaultMaxTest   = 1500
	defaultBatchSize = 150
	batchConcurrency = 4
	fetchTimeout     = 10 * time.Second
	tcpTimeout       = 1200 * time.Millisecond
	proxyTimeout     = 4 * time.Second
	maxFeedBytes     = 15 << 20 // 15 MiB per feed
	baseListenPort   = 15000
	portStride       = defaultBatchSize + 50
	portSlotCount    = 40 // keeps local ports within 15000..22949
)

var validSSMethods = map[string]bool{
	"2022-blake3-aes-128-gcm":       true,
	"2022-blake3-aes-256-gcm":       true,
	"2022-blake3-chacha20-poly1305": true,
	"none":                          true,
	"aes-128-gcm":                   true,
	"aes-192-gcm":                   true,
	"aes-256-gcm":                   true,
	"chacha20-ietf-poly1305":        true,
	"xchacha20-ietf-poly1305":       true,
	"aes-128-ctr":                   true,
	"aes-192-ctr":                   true,
	"aes-256-ctr":                   true,
	"aes-128-cfb":                   true,
	"aes-192-cfb":                   true,
	"aes-256-cfb":                   true,
	"rc4-md5":                       true,
	"chacha20-ietf":                 true,
	"xchacha20":                     true,
}

var validVMessSecurity = map[string]bool{
	"auto":              true,
	"none":              true,
	"zero":              true,
	"aes-128-gcm":       true,
	"chacha20-poly1305": true,
}

var validUTLSFingerprints = map[string]bool{
	"chrome":     true,
	"firefox":    true,
	"safari":     true,
	"ios":        true,
	"android":    true,
	"edge":       true,
	"360":        true,
	"qq":         true,
	"random":     true,
	"randomized": true,
}

type node struct {
	proto      string
	host       string
	port       int
	isTLS      bool
	isUDP      bool
	dedupKey   string
	outbound   map[string]any
	rewriteURI func(label string) string
	latencyMS  int64
	country    string
}

type config struct {
	singBoxBin    string
	sourcesFile   string
	targetSNI     string
	allowInsecure bool
	requireTLS    bool
	testURL       string
	maxTest       int
	ipinfoToken   string
}

func main() {
	startTime := time.Now()
	cfg := config{
		singBoxBin:    envStr("SINGBOX_BIN", "sing-box"),
		sourcesFile:   envStr("SOURCES_FILE", "sources.txt"),
		targetSNI:     envStr("TARGET_SNI", defaultTargetSNI),
		allowInsecure: envBool("ALLOW_INSECURE", true),
		requireTLS:    envBool("REQUIRE_TLS", false),
		testURL:       envStr("TEST_URL", defaultTestURL),
		maxTest:       envInt("MAX_TEST", defaultMaxTest),
		ipinfoToken:   strings.TrimSpace(os.Getenv("IPINFO_TOKEN")),
	}

	sources, err := loadSources(cfg.sourcesFile)
	if err != nil || len(sources) == 0 {
		fmt.Fprintf(os.Stderr, "failed to load sources from %s: %v\n", cfg.sourcesFile, err)
		os.Exit(1)
	}
	fmt.Printf("Loaded %d source feeds | SNI=%s | allowInsecure=%v | requireTLS=%v | maxTest=%d\n",
		len(sources), cfg.targetSNI, cfg.allowInsecure, cfg.requireTLS, cfg.maxTest)

	rawURIs := fetchAllSources(sources)
	fmt.Printf("Fetched %d raw URI lines\n", len(rawURIs))

	nodes := parseAndDedup(rawURIs, cfg)
	fmt.Printf("Parsed %d unique valid configs\n", len(nodes))
	if len(nodes) == 0 {
		if err := writeOutputs(nil); err != nil {
			fmt.Fprintf(os.Stderr, "failed writing outputs: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Shuffle so MAX_TEST samples across all feeds instead of just the first source.
	rand.Shuffle(len(nodes), func(i, j int) { nodes[i], nodes[j] = nodes[j], nodes[i] })

	candidates := tcpPreFilter(nodes, cfg.maxTest)
	fmt.Printf("TCP pre-filter collected %d candidates (stopped early at MAX_TEST)\n", len(candidates))

	working := testAllBatches(candidates, cfg)
	fmt.Printf("Working configs passing HTTP 204 test: %d\n", len(working))

	if len(working) > 0 {
		fmt.Printf("Resolving countries for %d working configs...\n", len(working))
		resolveCountries(working, cfg.ipinfoToken)
		sort.Slice(working, func(i, j int) bool {
			return working[i].latencyMS < working[j].latencyMS
		})
	}

	if err := writeOutputs(working); err != nil {
		fmt.Fprintf(os.Stderr, "failed writing outputs: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Saved working.txt and working-base64.txt in %s\n", time.Since(startTime).Round(time.Millisecond))
}

func envStr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func sanitizeFP(fp string) string {
	fp = strings.ToLower(strings.TrimSpace(fp))
	if validUTLSFingerprints[fp] {
		return fp
	}
	return ""
}

func isValidHost(host string) bool {
	return host != "" && !strings.ContainsAny(host, " \t\r\n")
}

func validSS2022Password(method, pass string) bool {
	var reqLen int
	switch method {
	case "2022-blake3-aes-128-gcm":
		reqLen = 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		reqLen = 32
	default:
		return true
	}
	for _, part := range strings.Split(pass, ":") {
		b, err := base64.StdEncoding.DecodeString(part)
		if err != nil || len(b) != reqLen {
			return false
		}
	}
	return true
}

func lastLine(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" {
			return line
		}
	}
	return fallback
}

func loadSources(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	return out, nil
}

func fetchAllSources(sources []string) []string {
	client := &http.Client{Timeout: fetchTimeout}
	sem := make(chan struct{}, 12)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var all []string

	for _, src := range sources {
		wg.Add(1)
		go func(rawURL string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			req, err := http.NewRequest(http.MethodGet, rawURL, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "v2ray-config-tester/1.0")
			resp, err := client.Do(req)
			if err != nil {
				fmt.Printf("  [skip] %s (%v)\n", rawURL, err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				fmt.Printf("  [skip] %s (HTTP %d)\n", rawURL, resp.StatusCode)
				return
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes))
			if err != nil {
				return
			}
			uris := extractURIs(string(body))
			fmt.Printf("  [ok]   %s -> %d URIs\n", rawURL, len(uris))
			mu.Lock()
			all = append(all, uris...)
			mu.Unlock()
		}(src)
	}
	wg.Wait()
	return all
}

func extractURIs(body string) []string {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil
	}
	if uris := scanLines(body); len(uris) > 0 {
		return uris
	}
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, body)
	if decoded, err := decodeBase64Flexible(compact); err == nil {
		return scanLines(string(decoded))
	}
	return nil
}

func scanLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if isSupportedScheme(line) {
			out = append(out, line)
		}
	}
	return out
}

func isSupportedScheme(s string) bool {
	return strings.HasPrefix(s, "vless://") ||
		strings.HasPrefix(s, "vmess://") ||
		strings.HasPrefix(s, "trojan://") ||
		strings.HasPrefix(s, "ss://") ||
		strings.HasPrefix(s, "hysteria2://") ||
		strings.HasPrefix(s, "hy2://") ||
		strings.HasPrefix(s, "tuic://")
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func parseAndDedup(lines []string, cfg config) []*node {
	seen := make(map[string]bool)
	var out []*node
	for _, line := range lines {
		n := parseNode(line, cfg)
		if n == nil || !isValidHost(n.host) {
			continue
		}
		if cfg.requireTLS && !n.isTLS {
			continue
		}
		if seen[n.dedupKey] {
			continue
		}
		seen[n.dedupKey] = true
		out = append(out, n)
	}
	return out
}

func parseNode(raw string, cfg config) *node {
	switch {
	case strings.HasPrefix(raw, "vless://"):
		return parseVLESS(raw, cfg)
	case strings.HasPrefix(raw, "vmess://"):
		return parseVMess(raw, cfg)
	case strings.HasPrefix(raw, "trojan://"):
		return parseTrojan(raw, cfg)
	case strings.HasPrefix(raw, "ss://"):
		return parseSS(raw)
	case strings.HasPrefix(raw, "hysteria2://"), strings.HasPrefix(raw, "hy2://"):
		return parseHysteria2(raw, cfg)
	case strings.HasPrefix(raw, "tuic://"):
		return parseTUIC(raw, cfg)
	default:
		return nil
	}
}

func parsePort(p string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(p))
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

func buildTransport(netType, path, host, serviceName string) (map[string]any, bool) {
	switch strings.ToLower(netType) {
	case "", "tcp", "raw":
		return nil, true
	case "ws":
		t := map[string]any{"type": "ws"}
		cleanPath := path
		if cleanPath != "" {
			if parsed, err := url.Parse(cleanPath); err == nil {
				q := parsed.Query()
				if edStr := q.Get("ed"); edStr != "" {
					if ed, err := strconv.Atoi(edStr); err == nil && ed > 0 {
						t["max_early_data"] = ed
						t["early_data_header_name"] = "Sec-WebSocket-Protocol"
						q.Del("ed")
						parsed.RawQuery = q.Encode()
						cleanPath = parsed.String()
					}
				}
			}
			t["path"] = cleanPath
		}
		if host != "" {
			t["headers"] = map[string]string{"Host": host}
		}
		return t, true
	case "grpc":
		t := map[string]any{"type": "grpc"}
		if serviceName != "" {
			t["service_name"] = serviceName
		}
		return t, true
	case "httpupgrade":
		t := map[string]any{"type": "httpupgrade"}
		if path != "" {
			t["path"] = path
		}
		if host != "" {
			t["host"] = host
		}
		return t, true
	case "http", "h2":
		t := map[string]any{"type": "http"}
		if path != "" {
			t["path"] = path
		}
		if host != "" {
			t["host"] = []string{host}
		}
		return t, true
	case "quic":
		return map[string]any{"type": "quic"}, true
	default:
		// Skip transports not natively supported by upstream sing-box (e.g., xhttp, mkcp).
		return nil, false
	}
}

func splitALPN(raw string) []string {
	if raw == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseVLESS(raw string, cfg config) *node {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	uuid := u.User.Username()
	host := u.Hostname()
	port, ok := parsePort(u.Port())
	if uuid == "" || !isValidHost(host) || !ok {
		return nil
	}

	q := u.Query()
	enc := strings.ToLower(q.Get("encryption"))
	if enc != "" && enc != "none" {
		return nil
	}
	sec := strings.ToLower(q.Get("security"))
	netType := strings.ToLower(q.Get("type"))
	if netType == "" {
		netType = "tcp"
	}
	path := q.Get("path")
	wsHost := q.Get("host")
	svcName := q.Get("serviceName")
	if svcName == "" {
		svcName = q.Get("service_name")
	}

	transport, ok := buildTransport(netType, path, wsHost, svcName)
	if !ok {
		return nil
	}

	ob := map[string]any{
		"type":        "vless",
		"server":      host,
		"server_port": port,
		"uuid":        uuid,
	}
	if flow := q.Get("flow"); flow == "xtls-rprx-vision" {
		ob["flow"] = flow
	}
	if transport != nil {
		ob["transport"] = transport
	}

	isTLS := false
	fp := sanitizeFP(q.Get("fp"))
	switch sec {
	case "tls":
		isTLS = true
		sni := q.Get("sni")
		if cfg.targetSNI != "" {
			sni = cfg.targetSNI
			q.Set("sni", cfg.targetSNI)
		}
		if cfg.allowInsecure {
			q.Set("allowInsecure", "1")
		}
		tlsObj := map[string]any{
			"enabled":  true,
			"insecure": cfg.allowInsecure,
		}
		if sni != "" {
			tlsObj["server_name"] = sni
		}
		if alpn := splitALPN(q.Get("alpn")); len(alpn) > 0 {
			tlsObj["alpn"] = alpn
		}
		if fp != "" {
			tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		ob["tls"] = tlsObj
	case "reality":
		isTLS = true
		pbk := q.Get("pbk")
		if pbk == "" {
			return nil
		}
		if fp == "" {
			fp = "chrome"
		}
		tlsObj := map[string]any{
			"enabled": true,
			"utls":    map[string]any{"enabled": true, "fingerprint": fp},
			"reality": map[string]any{
				"enabled":    true,
				"public_key": pbk,
				"short_id":   q.Get("sid"),
			},
		}
		// Keep original SNI for Reality; changing it breaks the handshake.
		if sni := q.Get("sni"); sni != "" {
			tlsObj["server_name"] = sni
		}
		ob["tls"] = tlsObj
	}

	u.RawQuery = q.Encode()
	copied := *u
	dedupKey := fmt.Sprintf("vless|%s|%d|%s|%s|%s|%s", strings.ToLower(host), port, uuid, sec, netType, path)
	return &node{
		proto:    "vless",
		host:     host,
		port:     port,
		isTLS:    isTLS,
		dedupKey: dedupKey,
		outbound: ob,
		rewriteURI: func(label string) string {
			c := copied
			c.Fragment = label
			return c.String()
		},
	}
}

func parseVMess(raw string, cfg config) *node {
	encoded := strings.TrimPrefix(raw, "vmess://")
	if idx := strings.Index(encoded, "#"); idx != -1 {
		encoded = encoded[:idx]
	}
	decoded, err := decodeBase64Flexible(encoded)
	if err != nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(decoded, &m); err != nil {
		return nil
	}

	host := mapStr(m, "add")
	port := mapInt(m, "port")
	uuid := mapStr(m, "id")
	if !isValidHost(host) || port < 1 || port > 65535 || uuid == "" {
		return nil
	}

	scy := strings.ToLower(mapStr(m, "scy"))
	if !validVMessSecurity[scy] {
		scy = "auto"
	}
	aid := mapInt(m, "aid")
	if aid < 0 {
		aid = 0
	}
	netType := strings.ToLower(mapStr(m, "net"))
	path := mapStr(m, "path")
	wsHost := mapStr(m, "host")
	transport, ok := buildTransport(netType, path, wsHost, path)
	if !ok {
		return nil
	}

	ob := map[string]any{
		"type":        "vmess",
		"server":      host,
		"server_port": port,
		"uuid":        uuid,
		"security":    scy,
		"alter_id":    aid,
	}
	if transport != nil {
		ob["transport"] = transport
	}

	isTLS := strings.EqualFold(mapStr(m, "tls"), "tls")
	if isTLS {
		sni := mapStr(m, "sni")
		if cfg.targetSNI != "" {
			sni = cfg.targetSNI
			m["sni"] = cfg.targetSNI
		}
		tlsObj := map[string]any{
			"enabled":  true,
			"insecure": cfg.allowInsecure,
		}
		if sni != "" {
			tlsObj["server_name"] = sni
		}
		if alpn := splitALPN(mapStr(m, "alpn")); len(alpn) > 0 {
			tlsObj["alpn"] = alpn
		}
		if fp := sanitizeFP(mapStr(m, "fp")); fp != "" {
			tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		ob["tls"] = tlsObj
	}

	snapshot := make(map[string]any, len(m))
	for k, v := range m {
		snapshot[k] = v
	}
	dedupKey := fmt.Sprintf("vmess|%s|%d|%s|%v|%s|%s", strings.ToLower(host), port, uuid, isTLS, netType, path)
	return &node{
		proto:    "vmess",
		host:     host,
		port:     port,
		isTLS:    isTLS,
		dedupKey: dedupKey,
		outbound: ob,
		rewriteURI: func(label string) string {
			c := make(map[string]any, len(snapshot)+1)
			for k, v := range snapshot {
				c[k] = v
			}
			c["ps"] = label
			b, err := json.Marshal(c)
			if err != nil {
				return raw
			}
			return "vmess://" + base64.StdEncoding.EncodeToString(b)
		},
	}
}

func parseTrojan(raw string, cfg config) *node {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	pass := u.User.String()
	host := u.Hostname()
	port, ok := parsePort(u.Port())
	if pass == "" || !isValidHost(host) || !ok {
		return nil
	}

	q := u.Query()
	netType := strings.ToLower(q.Get("type"))
	path := q.Get("path")
	wsHost := q.Get("host")
	svcName := q.Get("serviceName")
	if svcName == "" {
		svcName = q.Get("service_name")
	}
	transport, ok := buildTransport(netType, path, wsHost, svcName)
	if !ok {
		return nil
	}

	ob := map[string]any{
		"type":        "trojan",
		"server":      host,
		"server_port": port,
		"password":    pass,
	}
	if transport != nil {
		ob["transport"] = transport
	}

	isTLS := !strings.EqualFold(q.Get("security"), "none")
	if isTLS {
		sni := q.Get("sni")
		if sni == "" {
			sni = q.Get("peer")
		}
		if cfg.targetSNI != "" {
			sni = cfg.targetSNI
			q.Set("sni", cfg.targetSNI)
		}
		if cfg.allowInsecure {
			q.Set("allowInsecure", "1")
		}
		tlsObj := map[string]any{
			"enabled":  true,
			"insecure": cfg.allowInsecure,
		}
		if sni != "" {
			tlsObj["server_name"] = sni
		}
		if alpn := splitALPN(q.Get("alpn")); len(alpn) > 0 {
			tlsObj["alpn"] = alpn
		}
		if fp := sanitizeFP(q.Get("fp")); fp != "" {
			tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		ob["tls"] = tlsObj
	}

	u.RawQuery = q.Encode()
	copied := *u
	dedupKey := fmt.Sprintf("trojan|%s|%d|%s|%s|%s", strings.ToLower(host), port, pass, netType, path)
	return &node{
		proto:    "trojan",
		host:     host,
		port:     port,
		isTLS:    isTLS,
		dedupKey: dedupKey,
		outbound: ob,
		rewriteURI: func(label string) string {
			c := copied
			c.Fragment = label
			return c.String()
		},
	}
}

func parseSS(raw string) *node {
	rest := strings.TrimPrefix(raw, "ss://")
	if idx := strings.Index(rest, "#"); idx != -1 {
		rest = rest[:idx]
	}
	if idx := strings.Index(rest, "?"); idx != -1 {
		if strings.Contains(rest[idx+1:], "plugin=") {
			return nil
		}
		rest = rest[:idx]
	}

	var method, pass, host string
	var port int

	if at := strings.LastIndex(rest, "@"); at != -1 {
		userPart := rest[:at]
		hostPort := rest[at+1:]
		h, pStr, err := net.SplitHostPort(hostPort)
		if err != nil {
			return nil
		}
		p, ok := parsePort(pStr)
		if !ok {
			return nil
		}
		host, port = h, p

		creds := userPart
		if !strings.Contains(creds, ":") {
			dec, err := decodeBase64Flexible(userPart)
			if err != nil {
				return nil
			}
			creds = string(dec)
		}
		colon := strings.Index(creds, ":")
		if colon == -1 {
			return nil
		}
		method, pass = creds[:colon], creds[colon+1:]
	} else {
		dec, err := decodeBase64Flexible(rest)
		if err != nil {
			return nil
		}
		decoded := string(dec)
		at := strings.LastIndex(decoded, "@")
		if at == -1 {
			return nil
		}
		creds := decoded[:at]
		h, pStr, err := net.SplitHostPort(decoded[at+1:])
		if err != nil {
			return nil
		}
		p, ok := parsePort(pStr)
		if !ok {
			return nil
		}
		colon := strings.Index(creds, ":")
		if colon == -1 {
			return nil
		}
		method, pass, host, port = creds[:colon], creds[colon+1:], h, p
	}

	method = strings.ToLower(strings.TrimSpace(method))
	if !isValidHost(host) || pass == "" || !validSSMethods[method] || !validSS2022Password(method, pass) {
		return nil
	}

	userB64 := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + pass))
	hostPort := net.JoinHostPort(host, strconv.Itoa(port))
	dedupKey := fmt.Sprintf("ss|%s|%d|%s|%s", strings.ToLower(host), port, method, pass)
	return &node{
		proto:    "ss",
		host:     host,
		port:     port,
		isTLS:    false,
		dedupKey: dedupKey,
		outbound: map[string]any{
			"type":        "shadowsocks",
			"server":      host,
			"server_port": port,
			"method":      method,
			"password":    pass,
		},
		rewriteURI: func(label string) string {
			return fmt.Sprintf("ss://%s@%s#%s", userB64, hostPort, url.PathEscape(label))
		},
	}
}

func parseHysteria2(raw string, cfg config) *node {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	host := u.Hostname()
	port, ok := parsePort(u.Port())
	if !isValidHost(host) || !ok {
		return nil
	}
	pass := u.User.String()
	q := u.Query()

	sni := q.Get("sni")
	if cfg.targetSNI != "" {
		sni = cfg.targetSNI
		q.Set("sni", cfg.targetSNI)
	}
	if cfg.allowInsecure {
		q.Set("insecure", "1")
	}

	tlsObj := map[string]any{
		"enabled":  true,
		"insecure": cfg.allowInsecure,
	}
	if sni != "" {
		tlsObj["server_name"] = sni
	}
	if alpn := splitALPN(q.Get("alpn")); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
	}

	ob := map[string]any{
		"type":        "hysteria2",
		"server":      host,
		"server_port": port,
		"password":    pass,
		"tls":         tlsObj,
	}
	if obfsType := strings.ToLower(q.Get("obfs")); obfsType == "salamander" || obfsType == "gecko" {
		obfsPass := q.Get("obfs-password")
		if obfsPass == "" {
			return nil
		}
		ob["obfs"] = map[string]any{
			"type":     obfsType,
			"password": obfsPass,
		}
	}

	u.RawQuery = q.Encode()
	copied := *u
	dedupKey := fmt.Sprintf("hy2|%s|%d|%s", strings.ToLower(host), port, pass)
	return &node{
		proto:    "hy2",
		host:     host,
		port:     port,
		isTLS:    true,
		isUDP:    true,
		dedupKey: dedupKey,
		outbound: ob,
		rewriteURI: func(label string) string {
			c := copied
			c.Fragment = label
			return c.String()
		},
	}
}

func parseTUIC(raw string, cfg config) *node {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	uuid := u.User.Username()
	pass, _ := u.User.Password()
	host := u.Hostname()
	port, ok := parsePort(u.Port())
	if uuid == "" || !isValidHost(host) || !ok {
		return nil
	}
	q := u.Query()

	sni := q.Get("sni")
	if cfg.targetSNI != "" {
		sni = cfg.targetSNI
		q.Set("sni", cfg.targetSNI)
	}
	if cfg.allowInsecure {
		q.Set("allow_insecure", "1")
	}

	tlsObj := map[string]any{
		"enabled":  true,
		"insecure": cfg.allowInsecure,
	}
	if sni != "" {
		tlsObj["server_name"] = sni
	}
	if alpn := splitALPN(q.Get("alpn")); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
	}

	cc := strings.ToLower(q.Get("congestion_control"))
	if cc != "cubic" && cc != "new_reno" && cc != "bbr" {
		cc = "bbr"
	}
	udpMode := strings.ToLower(q.Get("udp_relay_mode"))
	if udpMode != "native" && udpMode != "quic" {
		udpMode = "native"
	}

	ob := map[string]any{
		"type":               "tuic",
		"server":             host,
		"server_port":        port,
		"uuid":               uuid,
		"password":           pass,
		"congestion_control": cc,
		"udp_relay_mode":     udpMode,
		"tls":                tlsObj,
	}

	u.RawQuery = q.Encode()
	copied := *u
	dedupKey := fmt.Sprintf("tuic|%s|%d|%s", strings.ToLower(host), port, uuid)
	return &node{
		proto:    "tuic",
		host:     host,
		port:     port,
		isTLS:    true,
		isUDP:    true,
		dedupKey: dedupKey,
		outbound: ob,
		rewriteURI: func(label string) string {
			c := copied
			c.Fragment = label
			return c.String()
		},
	}
}

func mapStr(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return strings.TrimSpace(fmt.Sprint(t))
	}
}

func mapInt(m map[string]any, key string) int {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	default:
		return 0
	}
}

func tcpPreFilter(nodes []*node, limit int) []*node {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	jobs := make(chan *node)
	go func() {
		defer close(jobs)
		for _, n := range nodes {
			select {
			case <-ctx.Done():
				return
			case jobs <- n:
			}
		}
	}()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var out []*node
	dialer := net.Dialer{Timeout: tcpTimeout}

	for i := 0; i < 350; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				if ctx.Err() != nil {
					return
				}
				if !item.isUDP {
					conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(item.host, strconv.Itoa(item.port)))
					if err != nil {
						continue
					}
					conn.Close()
				}
				mu.Lock()
				if limit <= 0 || len(out) < limit {
					out = append(out, item)
					if limit > 0 && len(out) >= limit {
						cancel()
					}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

func testAllBatches(nodes []*node, cfg config) []*node {
	var batches [][]*node
	for i := 0; i < len(nodes); i += defaultBatchSize {
		end := i + defaultBatchSize
		if end > len(nodes) {
			end = len(nodes)
		}
		batches = append(batches, nodes[i:end])
	}

	portSlots := make(chan int, portSlotCount)
	for i := 0; i < portSlotCount; i++ {
		portSlots <- i
	}

	var working []*node
	var mu sync.Mutex
	var tested atomic.Int64
	var wg sync.WaitGroup
	sem := make(chan struct{}, batchConcurrency)

	for idx, batch := range batches {
		wg.Add(1)
		go func(bIdx int, items []*node) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			slot := <-portSlots
			defer func() { portSlots <- slot }()

			portStart := baseListenPort + slot*portStride
			passed := runBatch(bIdx, len(batches), items, portStart, cfg)
			done := tested.Add(int64(len(items)))
			fmt.Printf("Progress: %d/%d tested | batch passed: %d\n", done, len(nodes), len(passed))

			if len(passed) > 0 {
				mu.Lock()
				working = append(working, passed...)
				mu.Unlock()
			}
		}(idx, batch)
	}
	wg.Wait()
	return working
}

func runBatch(batchIdx, totalBatches int, items []*node, portStart int, cfg config) []*node {
	valid, dropped := filterValidConfigs(items, portStart, cfg.singBoxBin)
	if dropped > 0 {
		fmt.Printf("  [batch %d/%d] dropped %d invalid config(s) via sing-box check\n", batchIdx+1, totalBatches, dropped)
	}
	if len(valid) == 0 {
		return nil
	}
	return execValidatedGroup(batchIdx, totalBatches, valid, portStart, cfg, 0)
}

func execValidatedGroup(batchIdx, totalBatches int, items []*node, portStart int, cfg config, depth int) []*node {
	if len(items) == 0 {
		return nil
	}
	passed, started, errMsg := runSingBoxGroup(items, portStart, cfg)
	if started {
		return passed
	}
	fmt.Printf("  [batch %d/%d] runtime start failed (%d nodes): %s\n", batchIdx+1, totalBatches, len(items), errMsg)
	// Avoid slow recursive cascades: split at most twice (150 -> 75 -> 37).
	if len(items) <= 25 || depth >= 2 {
		return nil
	}
	mid := len(items) / 2
	left := execValidatedGroup(batchIdx, totalBatches, items[:mid], portStart, cfg, depth+1)
	right := execValidatedGroup(batchIdx, totalBatches, items[mid:], portStart+mid, cfg, depth+1)
	return append(left, right...)
}

func filterValidConfigs(items []*node, portStart int, bin string) ([]*node, int) {
	if len(items) == 0 {
		return nil, 0
	}
	if ok, _ := singBoxCheck(items, portStart, bin); ok {
		return items, 0
	}
	if len(items) == 1 {
		return nil, 1
	}
	mid := len(items) / 2
	left, ld := filterValidConfigs(items[:mid], portStart, bin)
	right, rd := filterValidConfigs(items[mid:], portStart+mid, bin)
	return append(left, right...), ld + rd
}

func singBoxCheck(items []*node, portStart int, bin string) (bool, string) {
	rawJSON, err := buildSingBoxConfig(items, portStart)
	if err != nil {
		return false, err.Error()
	}
	tmpPath, err := writeTempConfig(rawJSON)
	if err != nil {
		return false, err.Error()
	}
	defer os.Remove(tmpPath)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "check", "-c", tmpPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return false, lastLine(stderr.String(), err.Error())
	}
	return true, ""
}

func buildSingBoxConfig(items []*node, portStart int) ([]byte, error) {
	inbounds := make([]map[string]any, 0, len(items))
	outbounds := make([]map[string]any, 0, len(items)+1)
	rules := make([]map[string]any, 0, len(items))

	for i, item := range items {
		inTag := fmt.Sprintf("in-%d", i)
		outTag := fmt.Sprintf("out-%d", i)
		inbounds = append(inbounds, map[string]any{
			"type":        "mixed",
			"tag":         inTag,
			"listen":      "127.0.0.1",
			"listen_port": portStart + i,
		})
		obCopy := make(map[string]any, len(item.outbound)+1)
		for k, v := range item.outbound {
			obCopy[k] = v
		}
		obCopy["tag"] = outTag
		outbounds = append(outbounds, obCopy)
		rules = append(rules, map[string]any{
			"inbound":  []string{inTag},
			"outbound": outTag,
		})
	}
	outbounds = append(outbounds, map[string]any{"type": "direct", "tag": "direct"})

	sbCfg := map[string]any{
		"log": map[string]any{"level": "fatal"},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"type": "udp", "tag": "dns-direct", "server": "1.1.1.1"},
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "dns-direct",
			"rules":                   rules,
			"final":                   "direct",
		},
	}
	return json.Marshal(sbCfg)
}

func writeTempConfig(rawJSON []byte) (string, error) {
	tmp, err := os.CreateTemp("", "singbox-*.json")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(rawJSON); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return "", err
	}
	return tmpPath, nil
}

func runSingBoxGroup(items []*node, portStart int, cfg config) ([]*node, bool, string) {
	if len(items) == 0 {
		return nil, true, ""
	}
	rawJSON, err := buildSingBoxConfig(items, portStart)
	if err != nil {
		return nil, false, err.Error()
	}
	tmpPath, err := writeTempConfig(rawJSON)
	if err != nil {
		return nil, false, err.Error()
	}
	defer os.Remove(tmpPath)

	cmd := exec.Command(cfg.singBoxBin, "run", "-c", tmpPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, false, err.Error()
	}

	// Closing `exited` allows safe non-blocking checks in both the readiness loop and defer.
	exited := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(exited)
	}()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-exited
	}()

	firstAddr := fmt.Sprintf("127.0.0.1:%d", portStart)
	lastAddr := fmt.Sprintf("127.0.0.1:%d", portStart+len(items)-1)
	ready := false
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			fallback := "process exited early"
			if waitErr != nil {
				fallback = waitErr.Error()
			}
			return nil, false, lastLine(stderr.String(), fallback)
		default:
		}
		c1, err1 := net.DialTimeout("tcp", firstAddr, 100*time.Millisecond)
		if err1 == nil {
			c1.Close()
			if firstAddr == lastAddr {
				ready = true
				break
			}
			c2, err2 := net.DialTimeout("tcp", lastAddr, 100*time.Millisecond)
			if err2 == nil {
				c2.Close()
				ready = true
				break
			}
		}
		time.Sleep(60 * time.Millisecond)
	}
	if !ready {
		return nil, false, "timed out waiting for local listener ports"
	}

	var passed []*node
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i, item := range items {
		wg.Add(1)
		go func(idx int, n *node) {
			defer wg.Done()
			latency, ok := checkHTTP204(portStart+idx, cfg.testURL)
			if !ok {
				return
			}
			n.latencyMS = latency
			mu.Lock()
			passed = append(passed, n)
			mu.Unlock()
		}(i, item)
	}
	wg.Wait()
	return passed, true, ""
}

func checkHTTP204(localPort int, testURL string) (int64, bool) {
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", localPort))
	if err != nil {
		return 0, false
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   proxyTimeout,
	}
	defer tr.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), proxyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return 0, false
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return 0, false
	}
	return time.Since(start).Milliseconds(), true
}

func resolveCountries(nodes []*node, ipinfoToken string) {
	uniqueHosts := make(map[string]string)
	var hosts []string
	for _, n := range nodes {
		if _, exists := uniqueHosts[n.host]; !exists {
			uniqueHosts[n.host] = ""
			hosts = append(hosts, n.host)
		}
	}

	var hostMu sync.Mutex
	var hostWG sync.WaitGroup
	hostSem := make(chan struct{}, 25)
	for _, h := range hosts {
		hostWG.Add(1)
		go func(host string) {
			defer hostWG.Done()
			hostSem <- struct{}{}
			defer func() { <-hostSem }()
			ip := resolveIP(host)
			hostMu.Lock()
			uniqueHosts[host] = ip
			hostMu.Unlock()
		}(h)
	}
	hostWG.Wait()

	byIP := make(map[string][]*node)
	var ips []string
	for _, n := range nodes {
		ip := uniqueHosts[n.host]
		if ip == "" {
			n.country = "UN"
			continue
		}
		if _, exists := byIP[ip]; !exists {
			ips = append(ips, ip)
		}
		byIP[ip] = append(byIP[ip], n)
	}

	client := &http.Client{Timeout: 8 * time.Second}
	results := make(map[string]string, len(ips))
	var pendingBatch []string

	if ipinfoToken != "" {
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 20)
		for _, ip := range ips {
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				cc := lookupIPInfo(client, addr, ipinfoToken)
				mu.Lock()
				if cc != "" {
					results[addr] = cc
				} else {
					pendingBatch = append(pendingBatch, addr)
				}
				mu.Unlock()
			}(ip)
		}
		wg.Wait()
	} else {
		pendingBatch = ips
	}

	// Fallback or no-token path: 100 IPs per request via ip-api.com batch endpoint.
	for i := 0; i < len(pendingBatch); i += 100 {
		end := i + 100
		if end > len(pendingBatch) {
			end = len(pendingBatch)
		}
		for ip, cc := range lookupIPAPIBatch(client, pendingBatch[i:end]) {
			results[ip] = cc
		}
	}

	for ip, group := range byIP {
		cc := results[ip]
		if cc == "" {
			cc = "UN"
		}
		for _, n := range group {
			n.country = cc
		}
	}
}

func resolveIP(host string) string {
	if parsed := net.ParseIP(host); parsed != nil {
		return parsed.String()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return ""
	}
	for _, ip := range ips {
		if ip4 := ip.IP.To4(); ip4 != nil {
			return ip4.String()
		}
	}
	return ips[0].IP.String()
}

func lookupIPInfo(client *http.Client, ip, ipinfoToken string) string {
	endpoint := fmt.Sprintf("https://api.ipinfo.io/lite/%s?token=%s", url.PathEscape(ip), url.QueryEscape(ipinfoToken))
	resp, err := client.Get(endpoint)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var res struct {
		CountryCode string `json:"country_code"`
	}
	if json.NewDecoder(resp.Body).Decode(&res) == nil && len(res.CountryCode) == 2 {
		return strings.ToUpper(res.CountryCode)
	}
	return ""
}

func lookupIPAPIBatch(client *http.Client, ips []string) map[string]string {
	out := make(map[string]string, len(ips))
	payload, err := json.Marshal(ips)
	if err != nil {
		return out
	}
	resp, err := client.Post(
		"http://ip-api.com/batch?fields=status,query,countryCode",
		"application/json",
		strings.NewReader(string(payload)),
	)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out
	}
	var rows []struct {
		Status      string `json:"status"`
		Query       string `json:"query"`
		CountryCode string `json:"countryCode"`
	}
	if json.NewDecoder(resp.Body).Decode(&rows) != nil {
		return out
	}
	for _, r := range rows {
		if r.Status == "success" && len(r.CountryCode) == 2 {
			out[r.Query] = strings.ToUpper(r.CountryCode)
		}
	}
	return out
}

func writeOutputs(nodes []*node) error {
	lines := make([]string, 0, len(nodes))
	for _, n := range nodes {
		cc := n.country
		if cc == "" {
			cc = "UN"
		}
		label := fmt.Sprintf("%s %s %dms", cc, strings.ToUpper(n.proto), n.latencyMS)
		lines = append(lines, n.rewriteURI(label))
	}
	plain := strings.Join(lines, "\n")
	if len(lines) > 0 {
		plain += "\n"
	}
	if err := os.WriteFile("working.txt", []byte(plain), 0644); err != nil {
		return err
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(plain))
	return os.WriteFile("working-base64.txt", []byte(b64), 0644)
}
