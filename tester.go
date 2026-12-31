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
	defaultYTTestURL = "https://www.youtube.com/generate_204"
	defaultPrevFile  = "working.txt"
	defaultMaxTest   = 0 // 0 = test ALL matching servers (no cap)
	defaultBatchSize = 250
	batchConcurrency = 5
	retryBatchSize   = 50
	retryConcurrency = 2
	fetchTimeout     = 10 * time.Second
	tcpTimeout       = 1000 * time.Millisecond
	defaultProxySec  = 5
	defaultRetrySec  = 8
	defaultYTSec     = 6
	maxFeedBytes     = 15 << 20 // 15 MiB per feed
	baseListenPort   = 15000
	portStride       = defaultBatchSize + 50
	portSlotCount    = 40 // keeps local ports within 15000..26949
	ytUserAgent      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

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
	netType    string
	host       string
	port       int
	isUDP      bool
	fromPrev   bool
	dedupKey   string
	outbound   map[string]any
	rewriteURI func(label string) string
	country    string
}

type failStats struct {
	passedBase   atomic.Int64
	tlsErr       atomic.Int64
	timeoutErr   atomic.Int64
	eofResetErr  atomic.Int64
	badStatusErr atomic.Int64
	otherErr     atomic.Int64
}

func (s *failStats) recordErr(err error) {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		s.timeoutErr.Add(1)
	case strings.Contains(msg, "tls") || strings.Contains(msg, "x509") || strings.Contains(msg, "handshake") || strings.Contains(msg, "unrecognized name"):
		s.tlsErr.Add(1)
	case strings.Contains(msg, "eof") || strings.Contains(msg, "reset") || strings.Contains(msg, "broken pipe"):
		s.eofResetErr.Add(1)
	default:
		s.otherErr.Add(1)
	}
}

type config struct {
	singBoxBin    string
	sourcesFile   string
	prevFile      string
	targetSNI     string
	testTargetSNI bool
	allowInsecure bool
	wsOnly        bool
	allowTrojan   bool
	retryTrojan   bool
	testURL       string
	checkYouTube  bool
	ytTestURL     string
	maxTest       int
	proxyTimeout  time.Duration
	retryTimeout  time.Duration
	ytTimeout     time.Duration
	ipinfoToken   string
}

func main() {
	startTime := time.Now()
	proxySec := envInt("PROXY_TIMEOUT_SEC", defaultProxySec)
	if proxySec <= 0 {
		proxySec = defaultProxySec
	}
	retrySec := envInt("RETRY_TIMEOUT_SEC", defaultRetrySec)
	if retrySec <= 0 {
		retrySec = defaultRetrySec
	}
	ytSec := envInt("YT_TIMEOUT_SEC", defaultYTSec)
	if ytSec <= 0 {
		ytSec = defaultYTSec
	}

	cfg := config{
		singBoxBin:    envStr("SINGBOX_BIN", "sing-box"),
		sourcesFile:   envStr("SOURCES_FILE", "sources.txt"),
		prevFile:      envStr("PREV_FILE", defaultPrevFile),
		targetSNI:     envStr("TARGET_SNI", defaultTargetSNI),
		testTargetSNI: envBool("TEST_TARGET_SNI", true),
		allowInsecure: envBool("ALLOW_INSECURE", true),
		wsOnly:        envBool("WS_ONLY", false),
		allowTrojan:   envBool("ALLOW_TROJAN", true),
		retryTrojan:   envBool("RETRY_TROJAN", false),
		testURL:       envStr("TEST_URL", defaultTestURL),
		checkYouTube:  envBool("CHECK_YOUTUBE", true),
		ytTestURL:     envStr("YT_TEST_URL", defaultYTTestURL),
		maxTest:       envInt("MAX_TEST", defaultMaxTest),
		proxyTimeout:  time.Duration(proxySec) * time.Second,
		retryTimeout:  time.Duration(retrySec) * time.Second,
		ytTimeout:     time.Duration(ytSec) * time.Second,
		ipinfoToken:   strings.TrimSpace(os.Getenv("IPINFO_TOKEN")),
	}

	sources, err := loadSources(cfg.sourcesFile)
	if err != nil || len(sources) == 0 {
		fmt.Fprintf(os.Stderr, "failed to load sources from %s: %v\n", cfg.sourcesFile, err)
		os.Exit(1)
	}
	fmt.Printf("Loaded %d feeds | prevFile=%s | wsOnly=%v | allowTrojan=%v | retryTrojan=%v | outSNI=%s | testTargetSNI=%v | checkYT=%v\n",
		len(sources), cfg.prevFile, cfg.wsOnly, cfg.allowTrojan, cfg.retryTrojan, cfg.targetSNI, cfg.testTargetSNI, cfg.checkYouTube)

	prevURIs := loadPrevURIs(cfg.prevFile)
	fmt.Printf("Loaded %d old URI lines from %s\n", len(prevURIs), cfg.prevFile)

	t := time.Now()
	rawURIs := fetchAllSources(sources)
	fmt.Printf("Fetched %d new raw URI lines in %s\n", len(rawURIs), time.Since(t).Round(time.Millisecond))

	t = time.Now()
	prevNodes, newNodes, counts := parseAndDedup(prevURIs, rawURIs, cfg)
	fmt.Printf("Parsed %d unique TLS configs (old=%d, new=%d | vless=%d, vmess=%d, trojan=%d, ws=%d) in %s\n",
		len(prevNodes)+len(newNodes), len(prevNodes), len(newNodes),
		counts["vless"], counts["vmess"], counts["trojan"], counts["ws"], time.Since(t).Round(time.Millisecond))

	if len(prevNodes) == 0 && len(newNodes) == 0 {
		if err := writeOutputs(nil); err != nil {
			fmt.Fprintf(os.Stderr, "failed writing outputs: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Keep ALL old configs (bypassing TCP pre-filter and MAX_TEST cap) so slow working nodes aren't dropped early.
	var newLimit int
	if cfg.maxTest > 0 {
		rand.Shuffle(len(newNodes), func(i, j int) { newNodes[i], newNodes[j] = newNodes[j], newNodes[i] })
		newLimit = cfg.maxTest - len(prevNodes)
		if newLimit < 0 {
			newLimit = 0
		}
	}

	var newCandidates []*node
	if len(newNodes) > 0 && (cfg.maxTest <= 0 || newLimit > 0) {
		t = time.Now()
		var uniqueEndpoints, aliveEndpoints int
		newCandidates, uniqueEndpoints, aliveEndpoints = tcpPreFilter(newNodes, newLimit)
		fmt.Printf("TCP pre-filter (new only): %d/%d unique endpoints alive -> %d new candidates in %s\n",
			aliveEndpoints, uniqueEndpoints, len(newCandidates), time.Since(t).Round(time.Millisecond))
	}

	candidates := make([]*node, 0, len(prevNodes)+len(newCandidates))
	candidates = append(candidates, prevNodes...)
	candidates = append(candidates, newCandidates...)

	if len(candidates) == 0 {
		if err := writeOutputs(nil); err != nil {
			fmt.Fprintf(os.Stderr, "failed writing outputs: %v\n", err)
			os.Exit(1)
		}
		return
	}

	t = time.Now()
	stats := &failStats{}
	ytStats := &failStats{}
	working := testAllBatches(candidates, cfg, defaultBatchSize, batchConcurrency, cfg.proxyTimeout, stats, ytStats)

	passedMap := make(map[string]bool, len(working))
	prevPassed := 0
	newPassed := 0
	for _, n := range working {
		passedMap[n.dedupKey] = true
		if n.fromPrev {
			prevPassed++
		} else {
			newPassed++
		}
	}

	var failedPrev []*node
	droppedTrojanNoRetry := 0
	for _, n := range prevNodes {
		if !passedMap[n.dedupKey] {
			if n.proto == "trojan" && !cfg.retryTrojan {
				droppedTrojanNoRetry++
				continue
			}
			failedPrev = append(failedPrev, n)
		}
	}

	fmt.Printf("Pass 1 working: %d/%d (base204=%d | old kept=%d/%d, new passed=%d/%d) in %s\n",
		len(working), len(candidates), stats.passedBase.Load(), prevPassed, len(prevNodes), newPassed, len(newCandidates),
		time.Since(t).Round(time.Millisecond))
	fmt.Printf("Pass 1 base204 failures -> eof/reset=%d | timeout=%d | tls=%d | bad_status=%d | other=%d\n",
		stats.eofResetErr.Load(), stats.timeoutErr.Load(), stats.tlsErr.Load(), stats.badStatusErr.Load(), stats.otherErr.Load())
	if cfg.checkYouTube {
		fmt.Printf("Pass 1 youtube failures -> eof/reset=%d | timeout=%d | tls=%d | bad_status=%d | other=%d\n",
			ytStats.eofResetErr.Load(), ytStats.timeoutErr.Load(), ytStats.tlsErr.Load(), ytStats.badStatusErr.Load(), ytStats.otherErr.Load())
	}
	if droppedTrojanNoRetry > 0 {
		fmt.Printf("Dropped %d failed old trojan(s) immediately (RETRY_TROJAN=false)\n", droppedTrojanNoRetry)
	}

	// Second-chance retry for non-trojan (or all if RETRY_TROJAN=true) old configs that failed Pass 1.
	prevRescued := 0
	if len(failedPrev) > 0 {
		t = time.Now()
		fmt.Printf("Retrying %d failed old config(s) with %s timeout (batch=%d, conc=%d)...\n",
			len(failedPrev), cfg.retryTimeout, retryBatchSize, retryConcurrency)
		retryStats := &failStats{}
		retryYTStats := &failStats{}
		rescued := testAllBatches(failedPrev, cfg, retryBatchSize, retryConcurrency, cfg.retryTimeout, retryStats, retryYTStats)
		prevRescued = len(rescued)
		working = append(working, rescued...)
		fmt.Printf("Retry result: rescued=%d/%d (base204=%d) in %s | base_fail(eof=%d, to=%d, tls=%d, st=%d, oth=%d) | yt_fail(eof=%d, to=%d, tls=%d, st=%d, oth=%d)\n",
			prevRescued, len(failedPrev), retryStats.passedBase.Load(), time.Since(t).Round(time.Millisecond),
			retryStats.eofResetErr.Load(), retryStats.timeoutErr.Load(), retryStats.tlsErr.Load(), retryStats.badStatusErr.Load(), retryStats.otherErr.Load(),
			retryYTStats.eofResetErr.Load(), retryYTStats.timeoutErr.Load(), retryYTStats.tlsErr.Load(), retryYTStats.badStatusErr.Load(), retryYTStats.otherErr.Load())
	}

	prevKeptTotal := prevPassed + prevRescued
	prevRemovedTotal := len(prevNodes) - prevKeptTotal
	finalCounts := make(map[string]int)
	for _, n := range working {
		finalCounts[n.proto]++
		if n.netType == "ws" {
			finalCounts["ws"]++
		}
	}
	fmt.Printf("Retention summary -> old kept: %d | old removed: %d | new added: %d | final total: %d\n",
		prevKeptTotal, prevRemovedTotal, newPassed, len(working))
	fmt.Printf("Final breakdown -> vless=%d | vmess=%d | trojan=%d | ws=%d\n",
		finalCounts["vless"], finalCounts["vmess"], finalCounts["trojan"], finalCounts["ws"])

	if len(working) > 0 {
		t = time.Now()
		fmt.Printf("Resolving country codes for %d working configs...\n", len(working))
		resolveCountries(working, cfg.ipinfoToken)
		fmt.Printf("Country lookup completed in %s\n", time.Since(t).Round(time.Millisecond))
		sort.Slice(working, func(i, j int) bool {
			if working[i].country != working[j].country {
				return working[i].country < working[j].country
			}
			iWS := working[i].netType == "ws"
			jWS := working[j].netType == "ws"
			if iWS != jWS {
				return iWS
			}
			if working[i].proto != working[j].proto {
				return working[i].proto < working[j].proto
			}
			return working[i].host < working[j].host
		})
	}

	if err := writeOutputs(working); err != nil {
		fmt.Fprintf(os.Stderr, "failed writing outputs: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Saved working.txt and working-base64.txt | total runtime: %s\n",
		time.Since(startTime).Round(time.Millisecond))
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

func isValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func sanitizeFP(fp string) string {
	fp = strings.ToLower(strings.TrimSpace(fp))
	if validUTLSFingerprints[fp] {
		return fp
	}
	return ""
}

func isValidHost(host string) bool {
	return host != "" && !strings.ContainsAny(host, " \t\r\n/\\")
}

func normalizeWSPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "\r\n") {
		return ""
	}
	if !strings.HasPrefix(raw, "/") {
		return "/" + raw
	}
	return raw
}

func resolveWSHost(wsHost, origSNI, serverHost, targetSNI string) string {
	wsHost = strings.TrimSpace(wsHost)
	if strings.ContainsAny(wsHost, " \t\r\n") {
		wsHost = ""
	}
	if wsHost != "" {
		return wsHost
	}
	origSNI = strings.TrimSpace(origSNI)
	if origSNI != "" && !strings.ContainsAny(origSNI, " \t\r\n") && !strings.EqualFold(origSNI, targetSNI) {
		return origSNI
	}
	if net.ParseIP(serverHost) == nil {
		return serverHost
	}
	return ""
}

func resolveTestSNI(origSNI, serverHost, targetSNI string, useTarget bool) string {
	if useTarget {
		return targetSNI
	}
	origSNI = strings.TrimSpace(origSNI)
	if origSNI != "" && !strings.ContainsAny(origSNI, " \t\r\n") {
		return origSNI
	}
	if net.ParseIP(serverHost) == nil {
		return serverHost
	}
	return ""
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

func loadPrevURIs(path string) []string {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			fmt.Printf("  [warn] failed reading %s: %v\n", path, err)
		}
		return nil
	}
	return extractURIs(string(data))
}

func fetchAllSources(sources []string) []string {
	client := &http.Client{Timeout: fetchTimeout}
	sem := make(chan struct{}, 24)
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
			req.Header.Set("User-Agent", "v2ray-config-tester/2.3")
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
		strings.HasPrefix(s, "trojan://")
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

func parseAndDedup(prevLines, newLines []string, cfg config) ([]*node, []*node, map[string]int) {
	seen := make(map[string]bool)
	counts := make(map[string]int)
	var prevNodes, newNodes []*node

	for _, line := range prevLines {
		n := parseNode(line, cfg)
		if n == nil || !isValidHost(n.host) {
			continue
		}
		if seen[n.dedupKey] {
			continue
		}
		seen[n.dedupKey] = true
		n.fromPrev = true
		counts[n.proto]++
		if n.netType == "ws" {
			counts["ws"]++
		}
		prevNodes = append(prevNodes, n)
	}

	for _, line := range newLines {
		n := parseNode(line, cfg)
		if n == nil || !isValidHost(n.host) {
			continue
		}
		if seen[n.dedupKey] {
			continue
		}
		seen[n.dedupKey] = true
		counts[n.proto]++
		if n.netType == "ws" {
			counts["ws"]++
		}
		newNodes = append(newNodes, n)
	}
	return prevNodes, newNodes, counts
}

func parseNode(raw string, cfg config) *node {
	switch {
	case strings.HasPrefix(raw, "vless://"):
		return parseVLESS(raw, cfg)
	case strings.HasPrefix(raw, "vmess://"):
		return parseVMess(raw, cfg)
	case strings.HasPrefix(raw, "trojan://"):
		if !cfg.allowTrojan {
			return nil
		}
		return parseTrojan(raw, cfg)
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
		cleanPath := normalizeWSPath(path)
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
		if p := normalizeWSPath(path); p != "" {
			t["path"] = p
		}
		if host != "" {
			t["host"] = host
		}
		return t, true
	case "http", "h2":
		t := map[string]any{"type": "http"}
		if p := normalizeWSPath(path); p != "" {
			t["path"] = p
		}
		if host != "" {
			t["host"] = []string{host}
		}
		return t, true
	case "quic":
		return map[string]any{"type": "quic"}, true
	default:
		return nil, false
	}
}

func splitALPN(raw string, isWS bool) []string {
	// Force http/1.1 on WebSocket configs so uTLS/h2 never breaks WS upgrades.
	if isWS {
		return []string{"http/1.1"}
	}
	if raw == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(strings.ToLower(p))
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
	var uuid string
	if u.User != nil {
		uuid = strings.TrimSpace(u.User.Username())
	}
	host := strings.TrimSpace(u.Hostname())
	port, ok := parsePort(u.Port())
	if !isValidUUID(uuid) || !isValidHost(host) || !ok {
		return nil
	}

	q := u.Query()
	enc := strings.ToLower(q.Get("encryption"))
	if enc != "" && enc != "none" {
		return nil
	}

	// Only accept standard TLS (drops non-TLS and Reality so every output link uses TARGET_SNI).
	if strings.ToLower(q.Get("security")) != "tls" {
		return nil
	}

	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if netType == "" {
		netType = "tcp"
	}
	if cfg.wsOnly && netType != "ws" {
		return nil
	}

	origSNI := q.Get("sni")
	if origSNI == "" {
		origSNI = q.Get("peer")
	}
	wsHost := q.Get("host")
	if netType == "ws" {
		wsHost = resolveWSHost(wsHost, origSNI, host, cfg.targetSNI)
		if wsHost != "" {
			q.Set("host", wsHost)
		}
	}
	path := q.Get("path")
	if netType == "ws" {
		if norm := normalizeWSPath(path); norm != "" {
			path = norm
			q.Set("path", norm)
		}
	}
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
	if flow := q.Get("flow"); flow == "xtls-rprx-vision" && netType == "tcp" {
		ob["flow"] = flow
	} else {
		q.Del("flow")
	}
	if transport != nil {
		ob["transport"] = transport
	}

	testSNI := resolveTestSNI(origSNI, host, cfg.targetSNI, cfg.testTargetSNI)
	q.Set("security", "tls")
	q.Set("sni", cfg.targetSNI)
	q.Del("peer")
	if cfg.allowInsecure {
		q.Set("allowInsecure", "1")
	}

	tlsObj := map[string]any{
		"enabled":  true,
		"insecure": cfg.allowInsecure,
	}
	if testSNI != "" {
		tlsObj["server_name"] = testSNI
	}
	if alpn := splitALPN(q.Get("alpn"), netType == "ws"); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
		q.Set("alpn", strings.Join(alpn, ","))
	}
	if fp := sanitizeFP(q.Get("fp")); fp != "" {
		tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		q.Set("fp", fp)
	}
	ob["tls"] = tlsObj

	u.RawQuery = q.Encode()
	copied := *u
	dedupKey := fmt.Sprintf("vless|%s|%d|%s|%s|%s|%s",
		strings.ToLower(host), port, strings.ToLower(uuid), netType, strings.ToLower(wsHost), path)
	return &node{
		proto:    "vless",
		netType:  netType,
		host:     host,
		port:     port,
		isUDP:    netType == "quic",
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
	if !isValidHost(host) || port < 1 || port > 65535 || !isValidUUID(uuid) {
		return nil
	}

	if !strings.EqualFold(mapStr(m, "tls"), "tls") {
		return nil
	}

	netType := strings.ToLower(mapStr(m, "net"))
	if netType == "" {
		netType = "tcp"
	}
	if cfg.wsOnly && netType != "ws" {
		return nil
	}

	origSNI := mapStr(m, "sni")
	wsHost := mapStr(m, "host")
	if netType == "ws" {
		wsHost = resolveWSHost(wsHost, origSNI, host, cfg.targetSNI)
		if wsHost != "" {
			m["host"] = wsHost
		}
	}
	path := mapStr(m, "path")
	if netType == "ws" {
		if norm := normalizeWSPath(path); norm != "" {
			path = norm
			m["path"] = norm
		}
	}

	scy := strings.ToLower(mapStr(m, "scy"))
	if !validVMessSecurity[scy] {
		scy = "auto"
	}
	aid := mapInt(m, "aid")
	if aid < 0 {
		aid = 0
	}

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

	testSNI := resolveTestSNI(origSNI, host, cfg.targetSNI, cfg.testTargetSNI)
	m["tls"] = "tls"
	m["sni"] = cfg.targetSNI
	m["scy"] = scy
	m["aid"] = aid
	m["port"] = port

	tlsObj := map[string]any{
		"enabled":  true,
		"insecure": cfg.allowInsecure,
	}
	if testSNI != "" {
		tlsObj["server_name"] = testSNI
	}
	if alpn := splitALPN(mapStr(m, "alpn"), netType == "ws"); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
		m["alpn"] = strings.Join(alpn, ",")
	}
	if fp := sanitizeFP(mapStr(m, "fp")); fp != "" {
		tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		m["fp"] = fp
	}
	ob["tls"] = tlsObj

	snapshot := make(map[string]any, len(m))
	for k, v := range m {
		snapshot[k] = v
	}
	dedupKey := fmt.Sprintf("vmess|%s|%d|%s|%s|%s|%s",
		strings.ToLower(host), port, strings.ToLower(uuid), netType, strings.ToLower(wsHost), path)
	return &node{
		proto:    "vmess",
		netType:  netType,
		host:     host,
		port:     port,
		isUDP:    netType == "quic",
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
	// Properly decode percent-encoded characters and preserve user:pass Trojan credentials.
	var pass string
	if u.User != nil {
		pass = u.User.Username()
		if p, hasColon := u.User.Password(); hasColon {
			pass = pass + ":" + p
		}
	}
	host := strings.TrimSpace(u.Hostname())
	port, ok := parsePort(u.Port())
	if pass == "" || !isValidHost(host) || !ok {
		return nil
	}

	q := u.Query()
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec != "" && sec != "tls" {
		return nil
	}

	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if netType == "" {
		netType = "tcp"
	}
	if cfg.wsOnly && netType != "ws" {
		return nil
	}

	origSNI := q.Get("sni")
	if origSNI == "" {
		origSNI = q.Get("peer")
	}
	wsHost := q.Get("host")
	if netType == "ws" {
		wsHost = resolveWSHost(wsHost, origSNI, host, cfg.targetSNI)
		if wsHost != "" {
			q.Set("host", wsHost)
		}
	}
	path := q.Get("path")
	if netType == "ws" {
		if norm := normalizeWSPath(path); norm != "" {
			path = norm
			q.Set("path", norm)
		}
	}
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

	testSNI := resolveTestSNI(origSNI, host, cfg.targetSNI, cfg.testTargetSNI)
	// Always make TLS explicit on exported Trojan links for strict client parsers.
	q.Set("security", "tls")
	q.Set("sni", cfg.targetSNI)
	q.Del("peer")
	if cfg.allowInsecure {
		q.Set("allowInsecure", "1")
	}

	tlsObj := map[string]any{
		"enabled":  true,
		"insecure": cfg.allowInsecure,
	}
	if testSNI != "" {
		tlsObj["server_name"] = testSNI
	}
	if alpn := splitALPN(q.Get("alpn"), netType == "ws"); len(alpn) > 0 {
		tlsObj["alpn"] = alpn
		q.Set("alpn", strings.Join(alpn, ","))
	}
	if fp := sanitizeFP(q.Get("fp")); fp != "" {
		tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		q.Set("fp", fp)
	}
	ob["tls"] = tlsObj

	u.RawQuery = q.Encode()
	copied := *u
	dedupKey := fmt.Sprintf("trojan|%s|%d|%s|%s|%s|%s",
		strings.ToLower(host), port, pass, netType, strings.ToLower(wsHost), path)
	return &node{
		proto:    "trojan",
		netType:  netType,
		host:     host,
		port:     port,
		isUDP:    netType == "quic",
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

func tcpPreFilter(nodes []*node, limit int) ([]*node, int, int) {
	var out []*node
	byAddr := make(map[string][]*node)
	var addrs []string

	for _, n := range nodes {
		if n.isUDP {
			out = append(out, n)
			continue
		}
		addr := net.JoinHostPort(strings.ToLower(n.host), strconv.Itoa(n.port))
		if _, exists := byAddr[addr]; !exists {
			addrs = append(addrs, addr)
		}
		byAddr[addr] = append(byAddr[addr], n)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	jobs := make(chan string)
	go func() {
		defer close(jobs)
		for _, addr := range addrs {
			select {
			case <-ctx.Done():
				return
			case jobs <- addr:
			}
		}
	}()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var aliveCount atomic.Int64
	dialer := net.Dialer{Timeout: tcpTimeout}

	for i := 0; i < 400; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for addr := range jobs {
				if ctx.Err() != nil {
					return
				}
				conn, err := dialer.DialContext(ctx, "tcp", addr)
				if err != nil {
					continue
				}
				conn.Close()
				aliveCount.Add(1)

				group := byAddr[addr]
				mu.Lock()
				if limit <= 0 || len(out) < limit {
					out = append(out, group...)
					if limit > 0 && len(out) >= limit {
						out = out[:limit]
						cancel()
					}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out, len(addrs), int(aliveCount.Load())
}

func testAllBatches(nodes []*node, cfg config, batchSize, concurrency int, timeout time.Duration, baseStats, ytStats *failStats) []*node {
	var batches [][]*node
	for i := 0; i < len(nodes); i += batchSize {
		end := i + batchSize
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
	sem := make(chan struct{}, concurrency)

	for idx, batch := range batches {
		wg.Add(1)
		go func(bIdx int, items []*node) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			slot := <-portSlots
			defer func() { portSlots <- slot }()

			portStart := baseListenPort + slot*portStride
			passed := runBatch(bIdx, len(batches), items, portStart, cfg, timeout, baseStats, ytStats)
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

func runBatch(batchIdx, totalBatches int, items []*node, portStart int, cfg config, timeout time.Duration, baseStats, ytStats *failStats) []*node {
	valid, dropped := filterValidConfigs(items, portStart, cfg.singBoxBin)
	if dropped > 0 {
		fmt.Printf("  [batch %d/%d] dropped %d invalid config(s) via sing-box check\n", batchIdx+1, totalBatches, dropped)
	}
	if len(valid) == 0 {
		return nil
	}
	return execValidatedGroup(batchIdx, totalBatches, valid, portStart, cfg, timeout, baseStats, ytStats, 0)
}

func execValidatedGroup(batchIdx, totalBatches int, items []*node, portStart int, cfg config, timeout time.Duration, baseStats, ytStats *failStats, depth int) []*node {
	if len(items) == 0 {
		return nil
	}
	passed, started, errMsg := runSingBoxGroup(items, portStart, cfg, timeout, baseStats, ytStats)
	if started {
		return passed
	}
	fmt.Printf("  [batch %d/%d] runtime start failed (%d nodes): %s\n", batchIdx+1, totalBatches, len(items), errMsg)
	if len(items) <= 25 || depth >= 2 {
		return nil
	}
	mid := len(items) / 2
	left := execValidatedGroup(batchIdx, totalBatches, items[:mid], portStart, cfg, timeout, baseStats, ytStats, depth+1)
	right := execValidatedGroup(batchIdx, totalBatches, items[mid:], portStart+mid, cfg, timeout, baseStats, ytStats, depth+1)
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

func runSingBoxGroup(items []*node, portStart int, cfg config, timeout time.Duration, baseStats, ytStats *failStats) ([]*node, bool, string) {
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
	deadline := time.Now().Add(5 * time.Second)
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
		c1, err1 := net.DialTimeout("tcp", firstAddr, 80*time.Millisecond)
		if err1 == nil {
			c1.Close()
			if firstAddr == lastAddr {
				ready = true
				break
			}
			c2, err2 := net.DialTimeout("tcp", lastAddr, 80*time.Millisecond)
			if err2 == nil {
				c2.Close()
				ready = true
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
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
			if !checkConfigWorks(portStart+idx, cfg, timeout, baseStats, ytStats) {
				return
			}
			mu.Lock()
			passed = append(passed, n)
			mu.Unlock()
		}(i, item)
	}
	wg.Wait()
	return passed, true, ""
}

func checkConfigWorks(localPort int, cfg config, timeout time.Duration, baseStats, ytStats *failStats) bool {
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", localPort))
	if err != nil {
		baseStats.otherErr.Add(1)
		return false
	}
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	// Timeout is enforced per request via context so base204 and YouTube checks have separate budgets.
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer tr.CloseIdleConnections()

	// Step 1: fast HTTP 204 connectivity check.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.testURL, nil)
	if err != nil {
		baseStats.otherErr.Add(1)
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		baseStats.recordErr(err)
		return false
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		baseStats.badStatusErr.Add(1)
		return false
	}
	baseStats.passedBase.Add(1)

	if !cfg.checkYouTube {
		return true
	}

	// Step 2: real HTTPS request to YouTube inside the same proxy tunnel (with strict TLS verification).
	ytCtx, ytCancel := context.WithTimeout(context.Background(), cfg.ytTimeout)
	defer ytCancel()
	ytReq, err := http.NewRequestWithContext(ytCtx, http.MethodGet, cfg.ytTestURL, nil)
	if err != nil {
		ytStats.otherErr.Add(1)
		return false
	}
	ytReq.Header.Set("User-Agent", ytUserAgent)
	ytResp, err := client.Do(ytReq)
	if err != nil {
		ytStats.recordErr(err)
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(ytResp.Body, 4096))
	ytResp.Body.Close()

	ytOK := ytResp.StatusCode == http.StatusNoContent
	if !strings.Contains(strings.ToLower(cfg.ytTestURL), "generate_204") {
		ytOK = ytResp.StatusCode >= 200 && ytResp.StatusCode < 300
	}
	if !ytOK {
		ytStats.badStatusErr.Add(1)
		return false
	}
	return true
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
	counts := make(map[string]int)
	for _, n := range nodes {
		cc := n.country
		if cc == "" {
			cc = "UN"
		}
		counts[cc]++
		label := fmt.Sprintf("%s %s %s %02d", cc, strings.ToUpper(n.proto), strings.ToUpper(n.netType), counts[cc])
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
